#!/usr/bin/env python3
"""A KMS and STS emulator that checks signatures, for the opt-in KMS tests.

moto (pip install 'moto[server,kms,sts,iam]') answers the wire API of AWS and,
unlike most emulators, can verify Signature Version 4 with botocore and apply
IAM policies. This starts it on loopback, makes a key and two assumed-role
sessions in it (one with kms:*, one without kms:Decrypt), prints the variables
of docs/development/real-service-tests.md as shell exports, and serves until it
is stopped. Nothing here talks to AWS.

moto leaves EncryptionAlgorithm out of the answers of Encrypt and Decrypt, which
AWS always sends and the client insists on; it is added here (moto does not look at the kind of the key). With signatures
checked, moto also refuses AssumeRoleWithWebIdentity, which AWS takes unsigned:
that call is tested against another emulator.
"""
import json
import os
import sys

# the bootstrap below makes this many calls; from then on every call is
# authenticated and authorized
CALLS = 7
os.environ["INITIAL_NO_AUTH_ACTION_COUNT"] = str(CALLS)

import boto3  # noqa: E402
from botocore.config import Config  # noqa: E402
from moto.kms.responses import KmsResponse  # noqa: E402
from moto.server import ThreadedMotoServer  # noqa: E402


def as_aws(call):
    def answer(self):
        r = call(self)
        r.result["EncryptionAlgorithm"] = "SYMMETRIC_DEFAULT"
        return r
    return answer


KmsResponse.encrypt = as_aws(KmsResponse.encrypt)
KmsResponse.decrypt = as_aws(KmsResponse.decrypt)

REGION = "eu-west-1"
port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
srv = ThreadedMotoServer(ip_address="127.0.0.1", port=port, verbose=False)
srv.start()
host, port = srv.get_host_and_port()
url = f"http://{host}:{port}"
made = 0


def client(service):
    return boto3.client(service, region_name=REGION, endpoint_url=url, aws_access_key_id="x", aws_secret_access_key="x",
                        config=Config(proxies={}, retries={"max_attempts": 0}))


def call(service, action, **args):
    global made
    made += 1
    return getattr(client(service), action)(**args)


def session(name, actions):
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    allow = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    arn = call("iam", "create_role", RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    call("iam", "put_role_policy", RoleName=name, PolicyName="kms", PolicyDocument=json.dumps(allow))
    return arn, call("sts", "assume_role", RoleArn=arn, RoleSessionName="spo-test")["Credentials"]


key = call("kms", "create_key")["KeyMetadata"]["Arn"]
_, full = session("spo-unlock", ["kms:*"])
_, less = session("spo-nodecrypt", ["kms:Encrypt", "kms:DescribeKey"])
if made != CALLS:
    sys.exit(f"the bootstrap made {made} calls, not {CALLS}")
print(f"""export SPO_TEST_KMS_ENDPOINT={url}
export SPO_TEST_KMS_KEY_ARN={key}
export SPO_TEST_KMS_NODECRYPT={less['AccessKeyId']},{less['SecretAccessKey']},{less['SessionToken']}
export SPO_TEST_KMS_ACCESS_KEY={full['AccessKeyId']}
export SPO_TEST_KMS_SECRET_KEY={full['SecretAccessKey']}
export SPO_TEST_KMS_SESSION_TOKEN={full['SessionToken']}""", flush=True)
try:
    srv._thread.join()
except KeyboardInterrupt:
    pass
