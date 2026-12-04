#!/usr/bin/env python3
"""Make sure the blue/green deploy key exists in AWS, creating it if not.

The deploy jobs (tf/modules/ooniapi_service_deployer) log in to the hosts with
the private key in a Secrets Manager secret, which Terraform creates with a
REPLACE_ME placeholder; the hosts authorize the public key, which this role
reads from an SSM parameter. This script checks both, and:

- if the secret holds no key yet (empty, or Terraform's placeholder), or with
  --rotate, generates an Ed25519 key pair and stores the private key in it;
- if the parameter is missing or doesn't match the secret's key, writes the
  key's public half there.

The private key is generated in memory and only ever sent to Secrets Manager:
it is never written to disk or printed. Anything in the secret that is
neither a key nor the placeholder is left alone, and the script fails.

Prints one JSON object: {"changed": bool, "public_key": str, "msg": str}.
With --dry-run nothing is written, and "changed" says whether it would be.

  python3 ensure_deploy_key.py --profile oonidevops_user_dev
"""

import argparse
import json
import sys

import boto3
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

PLACEHOLDER = "REPLACE_ME"


def fail(msg):
    print(json.dumps({"failed": True, "msg": msg}))
    sys.exit(1)


def error_code(e):
    return e.response.get("Error", {}).get("Code", "")


def read_secret(sm, secret_id):
    """The secret's current value, or None if it has none yet."""
    try:
        return sm.get_secret_value(SecretId=secret_id)["SecretString"]
    except ClientError as e:
        if error_code(e) != "ResourceNotFoundException":
            raise
    # the same error for a secret without a current value, and for no secret
    try:
        sm.describe_secret(SecretId=secret_id)
    except ClientError as e:
        if error_code(e) == "ResourceNotFoundException":
            fail(f"Secrets Manager secret {secret_id} doesn't exist: Terraform creates it"
                 " (aws_secretsmanager_secret.ooniapi_deploy_ssh_key), run terraform apply first")
        raise
    return None


def load_key(text):
    """The private key in text, None if text is empty or the placeholder."""
    if not text.strip() or text.strip().startswith(PLACEHOLDER):
        return None
    data = text.encode()
    for loader in (serialization.load_ssh_private_key, serialization.load_pem_private_key):
        try:
            return loader(data, password=None)
        except (ValueError, TypeError):
            pass
    fail("the deploy key secret holds something that is neither an unencrypted private key nor the"
         " placeholder; not replacing it. Check it, or empty it to have a new key generated")


def public_line(key, comment):
    pub = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    return f"{pub.decode()} {comment}"


def read_parameter(ssm, name):
    try:
        return ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]["Value"]
    except ClientError as e:
        if error_code(e) == "ParameterNotFound":
            return None
        raise


def same_key(a, b):
    # type and key, not the comment
    return a is not None and b is not None and a.split()[:2] == b.split()[:2]


def ensure(sm, ssm, secret_id, parameter, comment, rotate=False, dry_run=False):
    changed = False
    done = []
    key = load_key(read_secret(sm, secret_id) or "")
    if key is None or rotate:
        changed = True
        if dry_run:
            return {"changed": True, "public_key": "",
                    "msg": f"would generate a new key and store it in {secret_id} and {parameter}"}
        key = ed25519.Ed25519PrivateKey.generate()
        private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                    serialization.NoEncryption()).decode()
        sm.put_secret_value(SecretId=secret_id, SecretString=private)
        done.append(f"generated a new key and stored it in {secret_id}")

    public = public_line(key, comment)
    current = read_parameter(ssm, parameter)
    if same_key(current, public):
        public = current
    else:
        changed = True
        if not dry_run:
            ssm.put_parameter(Name=parameter, Value=public, Type="String", Overwrite=True)
        done.append(f"{'would write' if dry_run else 'wrote'} its public key to {parameter}")

    return {"changed": changed, "public_key": public,
            "msg": "; ".join(done) or f"{secret_id} and {parameter} already hold the same key"}


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--profile", required=True)
    p.add_argument("--region", default="eu-central-1")
    p.add_argument("--secret-id", default="oonidevops/ooniapi/deploy_ssh_key")
    p.add_argument("--parameter", default="/oonidevops/ooniapi/deploy_ssh_public_key")
    p.add_argument("--comment", default="ooniapi-deploy")
    p.add_argument("--rotate", action="store_true", help="replace the key even if there is one")
    p.add_argument("--dry-run", action="store_true", help="only report what would change")
    args = p.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    try:
        result = ensure(session.client("secretsmanager"), session.client("ssm"), args.secret_id,
                        args.parameter, args.comment, rotate=args.rotate, dry_run=args.dry_run)
    except ClientError as e:
        fail(f"AWS error: {e}")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
