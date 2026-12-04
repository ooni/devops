#!/usr/bin/env python3
# Blue/green deploy for a single OONI API service, run by the
# ooniapi-<service>-deploy CodeBuild project (see ../main.tf and
# ./buildspec_deploy.yml). Stdlib only -- no pip installs, so the CodeBuild
# image needs nothing beyond python3, ssh/scp and the aws cli, all of which
# it already ships.
#
# For DEPLOY_HOST_PRIMARY, then DEPLOY_HOST_SECONDARY if set: find the idle
# slot (a/b) on that host, write that slot's secrets to its env file,
# install its Quadlet unit at the new image tag and restart it,
# health-check it directly on its host port, then flip nginx's upstream to it.
# The live slot is the one nginx's upstream file has in rotation, not a
# separate record that a killed deploy could leave behind. systemd keeps the slot running across
# crashes and reboots (Restart=always, WantedBy=multi-user.target).

import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time

# The hosts' keys, from SSM (see known_hosts below): a fresh CodeBuild
# container has none, and accept-new would trust whatever answered, then
# send it every secret of the service
KNOWN_HOSTS = "/tmp/deploy_known_hosts"

SSH_OPTS = [
    "-o", "StrictHostKeyChecking=yes",
    "-o", f"UserKnownHostsFile={KNOWN_HOSTS}",
    "-o", "ConnectTimeout=10",
    "-i", "/tmp/deploy_key",
]

# Private, deploy-user-owned (0700) directory files land in before being
# moved/installed into place -- not shared /tmp, so the secret files are
# never briefly world-readable on the target host. Must match
# ooniapi_gateway_staging_dir in the Ansible role.
STAGING_DIR = "/var/lib/ooniapi/deploy-staging"

log = logging.getLogger("deploy")


def require_env(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(f"missing required environment variable: {name}")
    return value


def run(cmd, **kwargs):
    # every remote and aws command goes through here; secret values are only
    # ever written to files, never passed on a command line, so this is safe
    log.info("running: %s", " ".join(cmd))
    return subprocess.run(cmd, check=True, text=True, **kwargs)


def run_output(cmd):
    """run(), returning its stdout. Only stdout is captured: stderr goes to
    the job's log as it is written, so a failure says why (ssh's "Host key
    verification failed", aws's error) instead of only its exit status. The
    output itself (a secret, for one) is never logged."""
    return run(cmd, stdout=subprocess.PIPE).stdout


def ssh(user, host, remote_cmd):
    return run(["ssh", *SSH_OPTS, f"{user}@{host}", remote_cmd])


def ssh_output(user, host, remote_cmd):
    return run_output(["ssh", *SSH_OPTS, f"{user}@{host}", remote_cmd])


def ssh_succeeds(user, host, remote_cmd):
    cmd = ["ssh", *SSH_OPTS, f"{user}@{host}", remote_cmd]
    log.info("running: %s", " ".join(cmd))
    return subprocess.run(cmd).returncode == 0


def scp(user, host, local_path, remote_path):
    # -p preserves the local file's mode, so a locally-chmod'd-600 file
    # (e.g. the env file) lands on the target host already locked down
    # instead of briefly readable at whatever the remote umask would give it.
    run(["scp", *SSH_OPTS, "-p", local_path, f"{user}@{host}:{remote_path}"])


def s3_fetch(bucket, key):
    path = os.path.join(tempfile.gettempdir(), os.path.basename(key))
    run(["aws", "s3", "cp", f"s3://{bucket}/{key}", path])
    with open(path) as f:
        return f.read()


def secretsmanager_get(secret_arn):
    return run_output(
        ["aws", "secretsmanager", "get-secret-value", "--secret-id", secret_arn,
         "--query", "SecretString", "--output", "text"],
    )


def known_hosts(hosts, prefix):
    """known_hosts lines for hosts, from the SSM parameters the
    ooniapi_gateway role publishes each host's keys to"""
    lines = []
    for host in hosts:
        name = f"{prefix}{host}"
        try:
            value = run_output(["aws", "ssm", "get-parameter", "--name", name, "--query", "Parameter.Value",
                                "--output", "text"])
        except subprocess.CalledProcessError:
            # aws's own error is in the log just above
            sys.exit(f"can't read {host}'s SSH host keys from SSM parameter {name}."
                     " The ooniapi_gateway role publishes them: run it for that host")
        entries = [l.strip() for l in value.splitlines() if l.strip()]
        if not entries or any(l.split()[0] != host for l in entries):
            sys.exit(f"SSM parameter {name} doesn't hold known_hosts lines for {host}")
        lines += entries
    return "".join(f"{l}\n" for l in lines)


def write_tmp(name, content, mode=0o644):
    path = os.path.join(tempfile.gettempdir(), name)
    with open(path, "w") as f:
        f.write(content)
    os.chmod(path, mode)
    return path


def env_file(secrets):
    # podman --env-file takes each line as KEY=VALUE, with the value literal
    # to the end of the line
    lines = []
    for key, value in secrets.items():
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or "\n" in value:
            sys.exit(f"secret {key!r} can't go in an env file")
        lines.append(f"{key}={value}\n")
    return "".join(lines)


def serving_slot(upstream, ctx):
    """The slot an upstream file (nginx_upstream.conf.tftpl, rendered) has
    in rotation, or None if it doesn't have exactly one"""
    up = set()
    for m in re.finditer(r"^\s*server\s+127\.0\.0\.1:(\d+)\s*(down)?\s*;", upstream, re.M):
        if not m.group(2):
            up.add(int(m.group(1)))
    slots = {int(ctx["host_port_a"]): "a", int(ctx["host_port_b"]): "b"}
    return slots[up.pop()] if len(up) == 1 and up <= slots.keys() else None


def deploy_host(host, ctx):
    service = ctx["service"]
    user = ctx["user"]
    log.info(f"=== {service}: deploying to {host} ===")

    upstream_file = f"{service}-upstream.conf"
    upstream_path = f"/etc/nginx/conf.d/{upstream_file}"
    # The live slot is the one the upstream file in conf.d has in rotation:
    # the file nginx loaded at the last reload. Not active_slot, which is
    # written after the reload: a deploy killed in between (e.g. by
    # CodeBuild's timeout) would leave it naming the slot out of rotation,
    # and the next deploy would restart the live one.
    previous_content = ssh_output(user, host, f"cat {upstream_path} 2>/dev/null || true")
    active_slot = serving_slot(previous_content, ctx)
    if active_slot is None:
        # first deploy: no upstream file yet
        active_slot = ssh_output(
            user, host, f"cat /etc/ooniapi/{service}/active_slot 2>/dev/null || echo a"
        ).strip() or "a"
        log.info(f"{service} on {host}: no slot in rotation in {upstream_path}, taking slot {active_slot} as active")

    # the slot about to be replaced is the one the previous deploy took out
    # of rotation: nginx workers from before that flip may still be serving
    # requests to it, for up to drain_timeout (worker_shutdown_timeout in
    # the ooniapi_gateway role). Don't restart it under them. The upstream
    # file is written at each flip (scp -p keeps the time it was rendered).
    since_flip = int(ssh_output(
        user, host,
        f"echo $(( $(date +%s) - $(stat -c %Y {upstream_path} 2>/dev/null || echo 0) ))",
    ).strip())
    wait = ctx["drain_timeout"] - since_flip
    if wait > 0:
        log.info(f"{service} on {host}: previous deploy flipped {since_flip}s ago, waiting {wait}s for its old slot to drain")
        time.sleep(wait)
    target_slot = "b" if active_slot == "a" else "a"
    target_port = ctx["host_port_b"] if target_slot == "b" else ctx["host_port_a"]
    log.info(f"{service} on {host}: active slot is {active_slot}, deploying to slot {target_slot} (port {target_port})")

    # the slot's env file, which its unit loads (EnvironmentFile=): written
    # 600 locally, so scp -p lands it locked down, then installed root-owned
    env_file = f"{service}-{target_slot}.env"
    env_local = write_tmp(env_file, ctx["env_file"], mode=0o600)
    scp(user, host, env_local, f"{STAGING_DIR}/{env_file}")
    ssh(user, host,
        f"sudo install -m 600 -o root -g root {STAGING_DIR}/{env_file} /etc/ooniapi/{service}/{target_slot}.env"
        f" && rm -f {STAGING_DIR}/{env_file}")

    # the slot's Quadlet unit, at the new image tag
    unit_file = f"{service}-{target_slot}.container"
    unit_content = s3_fetch(ctx["bucket"], f"{service}/{unit_file}")
    unit_local = write_tmp(unit_file, unit_content.replace("__IMAGE_TAG__", ctx["image_tag"]))
    scp(user, host, unit_local, f"{STAGING_DIR}/{unit_file}")
    ssh(user, host,
        f"sudo install -m 644 -o root -g root {STAGING_DIR}/{unit_file} /etc/containers/systemd/{unit_file}"
        f" && rm -f {STAGING_DIR}/{unit_file}")

    # Quadlet regenerates the slot's service from its unit on daemon-reload;
    # the restart pulls the new tag (Pull=missing: the host doesn't have it)
    ssh(user, host, "sudo systemctl daemon-reload")
    ssh(user, host, f"sudo systemctl restart {service}-{target_slot}.service")

    # like the ECS target groups' health check (ooniapi_service: timeout 5,
    # healthy_threshold 2): each check may take up to 5 s, and the slot must
    # pass twice in a row. ECS gives a new task about a minute to come up;
    # the deadline defaults to twice that, and is logged so it can be tuned
    started = time.monotonic()
    passes = 0
    while passes < 2:
        if ssh_succeeds(user, host, f"curl -sf --max-time 5 -o /dev/null http://127.0.0.1:{target_port}/health"):
            passes += 1
        else:
            passes = 0
        elapsed = time.monotonic() - started
        if passes < 2 and elapsed > ctx["health_check_timeout"]:
            sys.exit(f"{service} on {host}: slot {target_slot} not healthy after {elapsed:.0f}s, aborting deploy")
        if passes < 2:
            time.sleep(2)
    log.info(f"{service} on {host}: slot {target_slot} healthy after {time.monotonic() - started:.0f}s")

    state_a, state_b = ("", "down") if target_slot == "a" else ("down", "")
    # the image tag doubles as this service's cache version on the gateway
    # (see nginx_upstream.conf.tftpl): new tag, new cache keys
    upstream_content = (
        s3_fetch(ctx["bucket"], f"{service}/{upstream_file}")
        .replace("__STATE_A__", state_a).replace("__STATE_B__", state_b)
        .replace("__CACHE_VERSION__", ctx["image_tag"])
    )
    # previous_content (read above) is put back if nginx rejects the new one
    def install_upstream(content):
        scp(user, host, write_tmp(upstream_file, content), f"{STAGING_DIR}/{upstream_file}")
        ssh(user, host, f"sudo mv {STAGING_DIR}/{upstream_file} {upstream_path}")

    install_upstream(upstream_content)
    if not ssh_succeeds(user, host, "sudo nginx -t"):
        # nginx is still running its old config, but a config that fails
        # nginx -t must not stay in conf.d: the next reload (another
        # service's deploy, a certificate renewal) would fail, and a restart
        # would take every service on this host down. Put back the previous
        # file, slot and cache version, which nginx -t accepted before.
        log.error(f"{service} on {host}: nginx -t failed with slot {target_slot}'s upstream, restoring slot {active_slot}'s")
        install_upstream(previous_content)
        if not ssh_succeeds(user, host, "sudo nginx -t"):
            sys.exit(f"{service} on {host}: nginx -t still fails after restoring slot {active_slot}'s upstream:"
                     " the nginx config is broken independently of this deploy, fix it before reloading nginx")
        sys.exit(f"{service} on {host}: nginx -t failed with slot {target_slot}'s upstream; restored slot"
                 f" {active_slot}'s, which is still serving. Aborting deploy")
    # The reload returns before nginx's new workers take over: for a moment
    # old workers still send requests to the previous slot, which is why it
    # stays up. On a service's first deploy that slot has never run, so
    # those few requests get a 502 (seen in roles/ooniapi_gateway/tests).
    ssh(user, host, "sudo systemctl reload nginx")
    # for people looking at the host; deploys go by the upstream file
    ssh(user, host, f"echo {target_slot} | sudo tee /etc/ooniapi/{service}/active_slot > /dev/null")

    log.info(f"=== {service} on {host}: now serving from slot {target_slot} ===")


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", stream=sys.stdout)
    with open("imagedefinitions.json") as f:
        image_tag = json.load(f)[0]["imageUri"].rsplit(":", 1)[-1]
    # it ends up in an nginx string and in Quadlet units
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", image_tag):
        sys.exit(f"unexpected image tag: {image_tag!r}")

    service = require_env("SERVICE_NAME")
    log.info(f"Deploying {service} image tag {image_tag}")

    with open("/tmp/deploy_key", "w") as f:
        f.write(secretsmanager_get(require_env("DEPLOY_SSH_KEY_SECRET_ARN")))
    os.chmod("/tmp/deploy_key", 0o600)

    ctx = {
        "service": service,
        "user": require_env("DEPLOY_SSH_USER"),
        "bucket": require_env("DEPLOY_BUCKET"),
        "image_tag": image_tag,
        "host_port_a": require_env("HOST_PORT_A"),
        "host_port_b": require_env("HOST_PORT_B"),
        "health_check_timeout": int(os.environ.get("HEALTH_CHECK_TIMEOUT") or 120),
        "drain_timeout": int(os.environ.get("DRAIN_TIMEOUT") or 300),
        "env_file": env_file(json.loads(secretsmanager_get(require_env("SERVICE_SECRETS_ARN")))),
    }

    # a single host is enough where downtime while it reboots is acceptable
    hosts = [require_env("DEPLOY_HOST_PRIMARY")]
    if os.environ.get("DEPLOY_HOST_SECONDARY"):
        hosts.append(os.environ["DEPLOY_HOST_SECONDARY"])
    with open(KNOWN_HOSTS, "w") as f:
        f.write(known_hosts(hosts, require_env("DEPLOY_HOST_KEYS_PARAMETER_PREFIX")))
    for host in hosts:
        deploy_host(host, ctx)


if __name__ == "__main__":
    main()
