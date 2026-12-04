#!/usr/bin/env python3
"""
The test's `aws`: answers the calls deploy.py makes from files under FAKE_ROOT,
as S3, Secrets Manager and SSM would, and logs each call.

    aws s3 cp s3://<bucket>/<key> <path>          FAKE_ROOT/s3/<bucket>/<key>
    aws secretsmanager get-secret-value --secret-id <id> ...   FAKE_ROOT/secrets/<id>
    aws ssm get-parameter --name <name> ...       FAKE_ROOT/ssm/<name>
"""

import os
import shutil
import sys

FAKE_ROOT = "/srv/fake"
S3_PREFIX = "s3://"
EXIT_AWS_ERROR = 254


def arg(argv, flag):
    return argv[argv.index(flag) + 1]


def answer(path, what):
    try:
        with open(path) as f:
            sys.stdout.write(f.read())
    except FileNotFoundError:
        sys.stderr.write(f"An error occurred (NotFound): {what} not found\n")
        sys.exit(EXIT_AWS_ERROR)


def main(argv):
    with open(os.path.join(FAKE_ROOT, "aws.log"), "a") as log:
        log.write(" ".join(argv) + "\n")
    if argv[:2] == ["s3", "cp"]:
        src, dst = argv[2], argv[3]
        if not src.startswith(S3_PREFIX):
            sys.exit(f"fake aws: unexpected s3 source {src}")
        path = os.path.join(FAKE_ROOT, "s3", src[len(S3_PREFIX):])
        if not os.path.exists(path):
            sys.stderr.write(f"fatal error: An error occurred (404) when calling the HeadObject operation: {src}\n")
            sys.exit(1)
        shutil.copyfile(path, dst)
    elif argv[:2] == ["secretsmanager", "get-secret-value"]:
        secret_id = arg(argv, "--secret-id")
        answer(os.path.join(FAKE_ROOT, "secrets", secret_id), f"secret {secret_id}")
    elif argv[:2] == ["ssm", "get-parameter"]:
        name = arg(argv, "--name")
        answer(os.path.join(FAKE_ROOT, "ssm", name.lstrip("/")), f"parameter {name}")
    else:
        sys.exit(f"fake aws: unexpected call: {' '.join(argv)}")


if __name__ == "__main__":
    main(sys.argv[1:])
