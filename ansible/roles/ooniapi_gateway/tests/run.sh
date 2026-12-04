#!/bin/bash
# End-to-end test of the blue/green deploy: roles/ooniapi_gateway prepares a
# host, and tf/modules/ooniapi_service_deployer's deploy.py deploys a service to
# it over SSH, as the CodeBuild deploy job does. Everything runs in one
# privileged container with systemd as init and its own Podman storage (an
# anonymous volume, removed with it), which stands in for backend-hel; the
# host's Podman only runs that container. See in_nest.sh for what is checked.
#   ansible/roles/ooniapi_gateway/tests/run.sh
#   KEEP=1 ansible/roles/ooniapi_gateway/tests/run.sh   # keep the container
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../../.." && pwd)
image=localhost/ooniapi-gateway-test:$(sha256sum "$here/Containerfile" | cut -c1-12)
name=ooniapi-gateway-test-$$
boot_tries=60

podman image exists "$image" || podman build -t "$image" -f "$here/Containerfile" "$here"

cleanup() {
    if [ -n "${KEEP:-}" ]; then
        echo "kept $name: podman exec -it $name bash; podman rm -f -v $name"
    else
        podman rm -f -v "$name" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

podman run -d --name "$name" --privileged --systemd=always \
    -v /var/lib/containers -v "$repo:/repo:ro" "$image" >/dev/null
for _ in $(seq "$boot_tries"); do
    state=$(podman exec "$name" systemctl is-system-running 2>/dev/null || true)
    case $state in running | degraded) break ;; esac
    sleep 1
done
podman exec "$name" bash /repo/ansible/roles/ooniapi_gateway/tests/in_nest.sh
