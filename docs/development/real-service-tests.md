# Tests against real services

Most tests of `spo` use stand-ins inside the test process. The tests on this page talk to a real service, or to an emulator of one, that you name in environment variables. Their names contain `Real` (`TestRealS3…`, `TestRealVault…`). Without the variables they skip and say which one is missing.

Rules for every section:

* A test reaches the address you configured, and servers it started itself on loopback, and nothing else. The guard in `spo/test/netguard` refuses every other host.
* Use a throw-away server, bucket or key. The tests make and delete things on it.
* Run the commands from `spo/`.
* "Verified against an emulator" is not "verified against the service". The tables say which one it was.

## In CI

The `services` job of [`go.yml`](../../.github/workflows/go.yml) runs them, for a pull request to main only, against Vault in dev mode, Vault binaries of two releases, the KMS and STS emulator `spo/test/realsvc/moto_kms.py`, and two S3 servers: SeaweedFS (the project's release binary, checked against its sum) with every S3 test, and LocalStack (a service container pinned by digest) without the long races. It fails when none of `TestRealS3…` or `TestRealVault…` passed. None of this is AWS or a production Vault.

## Vault and KMS (unlock factors)

| Variable | Meaning |
| --- | --- |
| `SPO_TEST_VAULT_ADDR`, `SPO_TEST_VAULT_TOKEN` | A running Vault or OpenBao and a token for it |
| `SPO_TEST_VAULT_BIN` | A `vault` or `bao` binary: the tests start servers of their own |

`spo/test/realsvc` lists the optional ones.

## S3: workspace in a bucket, lease, backup sink

| Variable | Meaning |
| --- | --- |
| `SPO_TEST_S3_ENDPOINT` | `https://host[:port]`, or `http://` to a loopback address |
| `SPO_TEST_S3_ACCESS_KEY`, `SPO_TEST_S3_SECRET_KEY` | The key pair |
| `SPO_TEST_S3_BUCKET` | A bucket for tests, without versioning. On a loopback server it is made when it is absent |
| `SPO_TEST_S3_REGION` | The region to sign for; `us-east-1` when unset |
| `SPO_TEST_S3_SESSION_TOKEN` | The session token of the key pair. Required for a server that is not on loopback: `spo` takes short-lived credentials only. On loopback the tests ask the server's STS for a session, and send a token of no meaning when it has none |
| `SPO_TEST_S3_LOCK_BUCKET` | A bucket with versioning, Object Lock and a default COMPLIANCE rule, for the backup tests. On loopback the tests make `<bucket>-lock`. **What they put there stays until its retention ends** |
| `SPO_TEST_S3_CA_BUNDLE` | A PEM file that replaces the system roots |
| `SPO_TEST_S3_DOMAIN` | The domain of virtual-host addressing (`s3.eu-west-1.amazonaws.com`), to test that form too. For a plain-http server on loopback, configure the server for `example.com` and name that |

`spo` speaks https only. For a plain-http server on loopback the tests stand a TLS front before it, which changes no byte and cuts connections when a test asks for lost answers. Every test works under a random prefix `spo-test/<hex>` and removes it.

**On your own bucket, at AWS, R2 or GCS.** No such bucket has been tested: there were no credentials. Make two throw-away buckets (the second with Object Lock and a default COMPLIANCE rule of one day), log in, and run:

```
eval "$(aws configure export-credentials --format env)"; \
SPO_TEST_S3_ENDPOINT=https://s3.eu-west-1.amazonaws.com SPO_TEST_S3_REGION=eu-west-1 SPO_TEST_S3_DOMAIN=s3.eu-west-1.amazonaws.com \
SPO_TEST_S3_ACCESS_KEY="$AWS_ACCESS_KEY_ID" SPO_TEST_S3_SECRET_KEY="$AWS_SECRET_ACCESS_KEY" SPO_TEST_S3_SESSION_TOKEN="$AWS_SESSION_TOKEN" \
SPO_TEST_S3_BUCKET=<bucket> SPO_TEST_S3_LOCK_BUCKET=<locked bucket> \
go test -p 1 -count=1 -v -timeout 60m -run TestRealS3 ./internal/adapters/objstore/... ./internal/adapters/objlease/ ./cmd/spo/
```

It makes some tens of thousands of small requests. For R2, use the account's endpoint, the region `auto`, temporary credentials, and no `SPO_TEST_S3_DOMAIN`. Google's XML API has, as far as we know, preconditions on generations and no `If-Match` on a put; expect `spo` to refuse GCS.

**SeaweedFS** (its release binary; `s3.json` holds one identity with the key pair and the actions Admin, Read, Write, List and Tagging):

```
weed server -dir=./data -ip=127.0.0.1 -ip.bind=127.0.0.1 -filer -s3 -s3.port=8333 -s3.config=s3.json -s3.domainName=example.com -volume.max=100 &
SPO_TEST_S3_ENDPOINT=http://127.0.0.1:8333 SPO_TEST_S3_ACCESS_KEY=weedkey SPO_TEST_S3_SECRET_KEY=weedsecret SPO_TEST_S3_BUCKET=spo-test SPO_TEST_S3_REGION=us-east-1 \
go test -p 1 -count=1 -v -timeout 60m -run TestRealS3 ./internal/adapters/objstore/... ./internal/adapters/objlease/ ./cmd/spo/
```

**LocalStack:** `docker run -d -e SERVICES=s3,sts -p 127.0.0.1:4566:4566 localstack/localstack:4`, then the same command with the endpoint `http://127.0.0.1:4566` and the key pair `test`, `test`.

### Results, 2026-12-22

@@TABLE@@
