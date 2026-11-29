#!/bin/bash
# Runs as root in the test container (run.sh), which stands in for a gateway host:
#  1. applies roles/ooniapi_gateway (play.yml), then again to check nothing changes;
#  2. renders the deployer's slot units and nginx upstream with Terraform's
#     templatefile(), as tf/modules/ooniapi_service_deployer does, into a fake S3;
#  3. runs deploy.py as an unprivileged "CodeBuild" user, over SSH to the deploy
#     user, with a fake `aws` (fake_aws.py) serving S3, Secrets Manager and SSM;
#  4. deploys, redeploys and breaks things on purpose, and checks after each step
#     which slot nginx serves, what the gateway answers and what changed.
# The service images are local busybox images tagged docker.io/ooni/api-oonirun:
# test-*, tags Docker Hub doesn't have, so a deploy that pulled would fail.
#
# Differences from a real host, for the nest: UserNS=auto ranges come from root's
# /etc/subuid entry, as Podman in a user namespace takes them from there, inside
# the 65536 IDs the nest has; Valkey is a stand-in image; the certificate is
# self-signed.
set -uo pipefail

REPO=/repo
ROLE=$REPO/ansible/roles/ooniapi_gateway
TESTS=$ROLE/tests
DEPLOY_PY=$REPO/tf/modules/ooniapi_service_deployer/files/deploy.py
TEMPLATES=$REPO/tf/modules/ooniapi_service_deployer/templates
WORK=/work
FAKE=/srv/fake

SERVICE=oonirun
PORT_A=18021
PORT_B=18022
CONTAINER_PORT=80
SUBNET=10.250.0.16/28
DOMAIN=api.test.ooni.io
DIRECT_SUFFIX=test.ooni.io
HOST=gateway.test
BUCKET=test-deploy-bucket
IMAGE_REPO=docker.io/ooni/api-$SERVICE
SLICE=ooniapi-test
USERNS_RANGE=10000:50000
DRAIN_TIMEOUT=5
HEALTH_CHECK_TIMEOUT=20
SECRET_VALUE="s3cr3t with spaces = and # signs"
# a quote, a percent sign and a backslash: the template escapes all three for systemd
SETTING_VALUE='a "quoted" 100% value\ end'
SERVICE_PATH=/api/v2/$SERVICE/links
UPSTREAM=/etc/nginx/conf.d/$SERVICE-upstream.conf
STAGING=/var/lib/ooniapi/deploy-staging
CODEBUILD_USER=codebuild
JOB=/home/$CODEBUILD_USER/job
fails=0

pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
check() { # name expected actual
    if [ "$2" = "$3" ]; then pass "$1 ($3)"; else fail "$1: expected '$2', got '$3'"; fi
}
check_ne() { # name unexpected actual
    if [ "$2" != "$3" ]; then pass "$1 ($3)"; else fail "$1: got '$3'"; fi
}
check_log() { # name file pattern
    if grep -q -- "$3" "$2"; then pass "$1"; else fail "$1: no '$3' in $2"; tail -5 "$2"; fi
}

# the slot nginx has in rotation, from the upstream file
serving() {
    case $(grep -E "^\s*server 127\.0\.0\.1:[0-9]+\s*;" "$UPSTREAM" | grep -oE ':[0-9]+' | tr -d :) in
        "$PORT_A") echo a ;;
        "$PORT_B") echo b ;;
        *) echo none ;;
    esac
}
gateway() { curl -sk --max-time 5 --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN$SERVICE_PATH"; }
direct() { curl -sk --max-time 5 --resolve "$SERVICE.$DIRECT_SUFFIX:443:127.0.0.1" "https://$SERVICE.$DIRECT_SUFFIX/version"; }
slot_version() { curl -s --max-time 5 "http://127.0.0.1:$1/version"; }
# a variable in a slot's container, from env (busybox has no printenv)
container_env() { podman exec "$SERVICE-$1" env | sed -n "s/^$2=//p"; }
# systemctl reload returns before nginx's new workers take over: until then an
# old worker may answer with the previous upstream
RELOAD_TRIES=20
RELOAD_WAIT_SECONDS=0.25
eventually() { # expected command...
    local out
    for _ in $(seq "$RELOAD_TRIES"); do
        out=$("${@:2}")
        [ "$out" = "$1" ] && break
        sleep "$RELOAD_WAIT_SECONDS"
    done
    echo "$out"
}
started() { podman container inspect "$SERVICE-$1" --format '{{.State.StartedAt}}' 2>/dev/null; }

# deploy <image tag> <log name>: deploy.py as the CodeBuild job runs it; prints its exit status
deploy() {
    printf '[{"name": "%s", "imageUri": "%s:%s"}]\n' "$SERVICE" "$IMAGE_REPO" "$1" > "$JOB/imagedefinitions.json"
    (cd "$JOB" && runuser -u "$CODEBUILD_USER" -- env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="/home/$CODEBUILD_USER" \
        SERVICE_NAME="$SERVICE" HOST_PORT_A="$PORT_A" HOST_PORT_B="$PORT_B" DEPLOY_BUCKET="$BUCKET" \
        DEPLOY_HOST_PRIMARY="$HOST" DEPLOY_SSH_USER=deploy SERVICE_SECRETS_ARN="arn:test:$SERVICE" \
        DEPLOY_SSH_KEY_SECRET_ARN=arn:test:deploy-key DEPLOY_HOST_KEYS_PARAMETER_PREFIX=/test/host_keys/ \
        HEALTH_CHECK_TIMEOUT="$HEALTH_CHECK_TIMEOUT" DRAIN_TIMEOUT="$DRAIN_TIMEOUT" \
        python3 "$DEPLOY_PY") > "$WORK/deploy-$2.log" 2>&1
    echo $?
}

mkdir -p "$WORK" "$FAKE/s3/$BUCKET/$SERVICE" "$FAKE/secrets" "$FAKE/ssm/test/host_keys"
echo "127.0.0.1 $HOST" >> /etc/hosts
printf 'root:%s\n' "$USERNS_RANGE" | tee -a /etc/subuid >> /etc/subgid
useradd -m "$CODEBUILD_USER"
install -d -o "$CODEBUILD_USER" "$JOB"
install -m 755 "$TESTS/fake_aws.py" /usr/local/bin/aws
install -o "$CODEBUILD_USER" -m 644 /dev/null "$FAKE/aws.log"
mkdir -p /etc/ooni/nftables
# the nftables role's place: a ruleset the role's handler can reload. No "flush
# ruleset", which would drop netavark's rules for the slots' networks.
printf '#!/usr/sbin/nft -f\ntable inet filter {\n  chain input { type filter hook input priority 0; policy accept; }\n}\n' > /etc/nftables.conf
systemctl enable --now nftables.service >/dev/null 2>&1
chmod 755 "$FAKE"

echo "== images"
build() { # tag dir
    cp /bin/busybox "$2/busybox"
    podman build -q -t "$1" "$2" >/dev/null || { echo "image $1 failed"; exit 1; }
}
d=$(mktemp -d)
printf '#!/bin/sh\nexec httpd -f -p 6379 -h /\n' > "$d/valkey-server"
chmod 755 "$d/valkey-server"
printf 'FROM scratch\nCOPY busybox /bin/busybox\nRUN ["/bin/busybox", "--install", "-s", "/bin"]\nCOPY valkey-server /bin/valkey-server\n' > "$d/Containerfile"
build localhost/valkey-stub:test "$d"
for tag in test-v1 test-v2 test-v3 test-v4 test-sick; do
    d=$(mktemp -d)
    mkdir -p "$d/www$(dirname "$SERVICE_PATH")"
    echo "$tag" > "$d/www/version"
    echo "$tag" > "$d/www$SERVICE_PATH"
    [ "$tag" = test-sick ] || echo ok > "$d/www/health"
    printf 'FROM scratch\nCOPY busybox /bin/busybox\nRUN ["/bin/busybox", "--install", "-s", "/bin"]\nCOPY www /www\nCMD ["/bin/httpd", "-f", "-p", "%s", "-h", "/www"]\n' \
        "$CONTAINER_PORT" > "$d/Containerfile"
    build "$IMAGE_REPO:$tag" "$d"
done

echo "== certificate and keys"
cert=/var/lib/dehydrated/certs/$DOMAIN
mkdir -p "$cert"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$DOMAIN" \
    -addext "subjectAltName=DNS:$DOMAIN,DNS:$SERVICE.$DIRECT_SUFFIX" \
    -keyout "$cert/privkey.pem" -out "$cert/fullchain.pem" 2>/dev/null
cp "$cert/fullchain.pem" "$cert/chain.pem"
ssh-keygen -q -t ed25519 -N '' -C test-deploy -f "$WORK/deploy_key"
cp "$WORK/deploy_key" "$FAKE/secrets/arn:test:deploy-key"
printf '{"TEST_SECRET": "%s"}' "$SECRET_VALUE" > "$FAKE/secrets/arn:test:$SERVICE"
host_keys="$HOST $(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)"
echo "$host_keys" > "$FAKE/ssm/test/host_keys/$HOST"

cat > "$WORK/vars.yml" <<EOF
ooniapi_gateway_primary_domain: $DOMAIN
ooniapi_gateway_direct_domain_suffix: $DIRECT_SUFFIX
ooniapi_gateway_cert_ready: true
ooniapi_gateway_services:
  - {name: $SERVICE, host_port_a: $PORT_A, host_port_b: $PORT_B, subnet: $SUBNET, valkey: true}
ooniapi_gateway_slices:
  - {name: $SLICE, cpu_quota: 200%, memory_max: 1G, cpu_weight: 20}
ooniapi_gateway_valkey_slice: $SLICE.slice
ooniapi_gateway_valkey_image: localhost/valkey-stub:test
ooniapi_gateway_userns_range: "$USERNS_RANGE"
ooniapi_gateway_deploy_ssh_public_key: "$(cat "$WORK/deploy_key.pub")"
ooniapi_gateway_drain_timeout: $DRAIN_TIMEOUT
# long enough that only a new cache version can explain a new answer
ooniapi_gateway_cache_default_valid: 10m
EOF

echo "== role"
play() { ANSIBLE_ROLES_PATH=$REPO/ansible/roles ANSIBLE_NOCOLOR=1 ansible-playbook -i localhost, "$TESTS/play.yml" -e "@$WORK/vars.yml" > "$1" 2>&1; echo $?; }
check "role applies" 0 "$(play "$WORK/ansible-1.log")"
grep -A3 "PLAY RECAP" "$WORK/ansible-1.log" | tail -2
check "role applies again" 0 "$(play "$WORK/ansible-2.log")"
check "second run changes nothing" 0 "$(grep -oE 'changed=[0-9]+' "$WORK/ansible-2.log" | tail -1 | cut -d= -f2)"
check "nginx config valid" 0 "$(nginx -t >/dev/null 2>&1; echo $?)"
check "Valkey runs in the slice" "active $SLICE.slice" "$(systemctl is-active valkey.service) $(systemctl show -p Slice --value valkey.service)"
check "sshd: no TTY for deploy" "permittty no" "$(sshd -T -C user=deploy,host=$HOST,addr=127.0.0.1 | grep '^permittty ')"
check "sshd: no forwarding for deploy" "allowtcpforwarding no" "$(sshd -T -C user=deploy,host=$HOST,addr=127.0.0.1 | grep '^allowtcpforwarding ')"
check "sudo: deploy may test nginx" 0 "$(runuser -u deploy -- sudo -n /usr/sbin/nginx -t >/dev/null 2>&1; echo $?)"
check_ne "sudo: deploy may not run id" 0 "$(runuser -u deploy -- sudo -n /usr/bin/id >/dev/null 2>&1; echo $?)"
check_ne "sudo: deploy may not restart nginx" 0 "$(runuser -u deploy -- sudo -n /usr/bin/systemctl restart nginx >/dev/null 2>&1; echo $?)"
check "first deploy: slot a in rotation before it" a "$(serving)"
[ "$fails" = 0 ] || { echo "== $fails failed before any deploy"; exit 1; }

echo "== templates, rendered by Terraform"
mkdir -p "$WORK/tf"
cat > "$WORK/tf/main.tf" <<EOF
locals {
  t = "$TEMPLATES"
  common = {
    service_name   = "$SERVICE"
    container_port = $CONTAINER_PORT
    network_name   = "ooniapi-$SERVICE"
    slice          = "$SLICE.slice"
    env_vars       = { OONI_TEST_SETTING = "a \"quoted\" 100% value\\\\ end" }
    secrets        = ["TEST_SECRET"]
  }
}
output "slot_a" { value = templatefile("\${local.t}/slot.container.tftpl", merge(local.common, { slot = "a", host_port = $PORT_A })) }
output "slot_b" { value = templatefile("\${local.t}/slot.container.tftpl", merge(local.common, { slot = "b", host_port = $PORT_B })) }
output "upstream" { value = templatefile("\${local.t}/nginx_upstream.conf.tftpl", { service_name = "$SERVICE", host_port_a = $PORT_A, host_port_b = $PORT_B }) }
EOF
s3=$FAKE/s3/$BUCKET/$SERVICE
(cd "$WORK/tf" && terraform init -input=false >/dev/null && terraform apply -auto-approve -input=false >/dev/null \
    && terraform output -raw slot_a > "$s3/$SERVICE-a.container" \
    && terraform output -raw slot_b > "$s3/$SERVICE-b.container" \
    && terraform output -raw upstream > "$s3/$SERVICE-upstream.conf") || { echo "terraform failed"; exit 1; }
chmod -R a+rX "$FAKE"

echo "== 1. first deploy (test-v1)"
check "deploy succeeds" 0 "$(deploy test-v1 1)"
check "slot b in rotation" b "$(serving)"
check "slot b runs test-v1" test-v1 "$(slot_version $PORT_B)"
check "gateway serves test-v1" test-v1 "$(eventually test-v1 gateway)"
check "service's own name serves test-v1" test-v1 "$(eventually test-v1 direct)"
check "active_slot updated" b "$(cat /etc/ooniapi/$SERVICE/active_slot)"
check "env file root-only" "600 root" "$(stat -c '%a %U' /etc/ooniapi/$SERVICE/b.env)"
check "secret reaches the container" "$SECRET_VALUE" "$(container_env b TEST_SECRET)"
check "setting reaches the container verbatim" "$SETTING_VALUE" "$(container_env b OONI_TEST_SETTING)"
check "slot runs in the slice" "$SLICE.slice" "$(systemctl show -p Slice --value $SERVICE-b.service)"
check "slot has its own user namespace" 0 "$(podman container inspect $SERVICE-b --format '{{.HostConfig.UsernsMode}}' | grep -c host)"
check "no image pulled (Pull=missing)" 0 "$(journalctl -u $SERVICE-b.service --no-pager | grep -c 'Trying to pull')"
check "staging dir left empty" "" "$(ls -A $STAGING)"
check "slot starts at boot" yes "$(test -e /run/systemd/generator/multi-user.target.wants/$SERVICE-b.service && echo yes)"

echo "== 2. redeploy right away (test-v2): waits for the old slot to drain"
check "deploy succeeds" 0 "$(deploy test-v2 2)"
check_log "waited for the drain" "$WORK/deploy-2.log" "waiting"
check "slot a in rotation" a "$(serving)"
check "gateway serves test-v2, not its cached test-v1" test-v2 "$(eventually test-v2 gateway)"
check "old slot b keeps running test-v1" test-v1 "$(slot_version $PORT_B)"

echo "== 3. active_slot names the wrong slot: the upstream file decides"
echo b > /etc/ooniapi/$SERVICE/active_slot
live_started=$(started a)
check "deploy succeeds" 0 "$(deploy test-v3 3)"
check "deployed to the idle slot b" b "$(serving)"
check "live slot a not restarted" "$live_started" "$(started a)"
check "gateway serves test-v3" test-v3 "$(eventually test-v3 gateway)"

echo "== 4. an unhealthy image: the deploy stops, the live slot keeps serving"
before=$(cat "$UPSTREAM")
check_ne "deploy fails" 0 "$(deploy test-sick 4)"
check_log "says the slot isn't healthy" "$WORK/deploy-4.log" "not healthy"
check "upstream unchanged" "$before" "$(cat "$UPSTREAM")"
check "gateway still serves test-v3" test-v3 "$(gateway)"

echo "== 5. an upstream nginx rejects: the previous one is put back"
cp "$s3/$SERVICE-upstream.conf" "$WORK/upstream.good"
sed -i "s/^upstream $SERVICE {/&\n    not_a_directive;/" "$s3/$SERVICE-upstream.conf"
before=$(cat "$UPSTREAM")
check_ne "deploy fails" 0 "$(deploy test-v4 5)"
check_log "says it restored the live slot's" "$WORK/deploy-5.log" "restored slot b's"
check "upstream restored" "$before" "$(cat "$UPSTREAM")"
check "nginx config valid" 0 "$(nginx -t >/dev/null 2>&1; echo $?)"
check "gateway still serves test-v3" test-v3 "$(gateway)"
cp "$WORK/upstream.good" "$s3/$SERVICE-upstream.conf"

echo "== 6. the host's key isn't the one published: nothing happens"
ssh-keygen -q -t ed25519 -N '' -f "$WORK/other_host_key"
echo "$HOST $(cut -d' ' -f1,2 "$WORK/other_host_key.pub")" > "$FAKE/ssm/test/host_keys/$HOST"
before=$(stat -c %Y "$UPSTREAM")
check_ne "deploy fails" 0 "$(deploy test-v4 6)"
# deploy.py captures this ssh call's stderr, so the log shows only ssh's status
check_log "ssh refuses the host" "$WORK/deploy-6.log" "returned non-zero exit status 255"
check "ssh itself says why" 1 "$(runuser -u "$CODEBUILD_USER" -- ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/tmp/deploy_known_hosts \
    -i /tmp/deploy_key "deploy@$HOST" true 2>&1 | grep -c 'Host key verification failed')"
check "upstream untouched" "$before" "$(stat -c %Y "$UPSTREAM")"
check "no env file sent" "" "$(ls -A $STAGING)"

echo "== 7. no host keys published: the deploy says to run the role"
rm -f "$FAKE/ssm/test/host_keys/$HOST"
check_ne "deploy fails" 0 "$(deploy test-v4 7)"
check_log "says to run the role" "$WORK/deploy-7.log" "run it for that host"
echo "$host_keys" > "$FAKE/ssm/test/host_keys/$HOST"

echo "== 8. after all that, a deploy still works (test-v4)"
check "deploy succeeds" 0 "$(deploy test-v4 8)"
check "slot a in rotation" a "$(serving)"
check "gateway serves test-v4" test-v4 "$(eventually test-v4 gateway)"

echo "== $fails failed"
[ "$fails" = 0 ] || echo "logs: $WORK (KEEP=1 keeps the container)"
exit $((fails > 0))
