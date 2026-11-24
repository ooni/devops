#!/usr/bin/env python3
"""Publish a host's SSH host keys for the blue/green deploy jobs.

The deploy jobs (tf/modules/ooniapi_service_deployer, files/deploy.py) log in
to the hosts from fresh CodeBuild containers, which have no known_hosts: they
read each host's keys from an SSM parameter, in known_hosts format, and refuse
any other key. This role reads the keys from the host itself (Ansible's
facts, over the connection the operator already trusts) and runs this script
on the controller to write them to that parameter if it holds anything else.

Prints one JSON object: {"changed": bool, "msg": str}. With --dry-run nothing
is written, and "changed" says whether it would be.

  python3 publish_host_keys.py --profile oonidevops_user_dev \\
      --parameter /oonidevops/ooniapi/deploy_host_keys/backend-hel.ooni.org \\
      --known-hosts "backend-hel.ooni.org ssh-ed25519 AAAA..."
"""

import argparse
import json
import sys

import boto3
from botocore.exceptions import ClientError


def fail(msg):
    print(json.dumps({"failed": True, "msg": msg}))
    sys.exit(1)


def read_parameter(ssm, name):
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "ParameterNotFound":
            return None
        raise


def normalized(known_hosts):
    return sorted(line.strip() for line in known_hosts.splitlines() if line.strip())


def publish(ssm, parameter, known_hosts, dry_run=False):
    lines = normalized(known_hosts)
    if not lines or any(len(line.split()) < 3 for line in lines):
        fail(f"not known_hosts lines (host keytype key): {known_hosts!r}")
    current = read_parameter(ssm, parameter)
    if current is not None and normalized(current) == lines:
        return {"changed": False, "msg": f"{parameter} already holds the host's keys"}
    if not dry_run:
        ssm.put_parameter(Name=parameter, Value="\n".join(lines) + "\n", Type="String", Overwrite=True)
    verb = "would write" if dry_run else "wrote"
    if current is not None:
        verb += " (replacing other keys: was the host reinstalled?)"
    return {"changed": True, "msg": f"{verb} the host's keys to {parameter}"}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--profile", required=True)
    p.add_argument("--region", default="eu-central-1")
    p.add_argument("--parameter", required=True)
    p.add_argument("--known-hosts", required=True, help="the host's keys, one known_hosts line each")
    p.add_argument("--dry-run", action="store_true", help="only report what would change")
    args = p.parse_args()

    ssm = boto3.Session(profile_name=args.profile, region_name=args.region).client("ssm")
    try:
        result = publish(ssm, args.parameter, args.known_hosts, dry_run=args.dry_run)
    except ClientError as e:
        fail(f"AWS error: {e}")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
