# Tests against real services

The default suite runs against stand-ins and dials loopback only. The tests whose names contain `Real` (`TestRealS3…`, `TestRealVault…`) ask a server that is not ours. Each is skipped unless its variables name one.

## Variables

| Variable | Meaning |
| --- | --- |
| `SPO_TEST_S3_ENDPOINT` | `https://host[:port]`, or `http://` to a loopback address |
| `SPO_TEST_S3_ACCESS_KEY`, `SPO_TEST_S3_SECRET_KEY` | the access key and its secret |
| `SPO_TEST_S3_BUCKET` | a bucket for tests |
| `SPO_TEST_S3_REGION` | the region to sign for (default `us-east-1`) |
| `SPO_TEST_VAULT_ADDR`, `SPO_TEST_VAULT_TOKEN` | a running Vault or OpenBao and a token for it |
| `SPO_TEST_VAULT_BIN` | a `vault` or `bao` binary: the tests start servers of their own |

Each package of helpers (`spo/test/s3real`, `spo/test/realsvc`) lists the optional ones.

## In CI

The `services` job of [`go.yml`](../../.github/workflows/go.yml) runs them against Vault in dev mode, Vault binaries of two releases, MinIO built from its source tag, and the KMS and STS emulator `spo/test/realsvc/moto_kms.py`. It runs the `Real` tests of every package that imports one of the helpers, and fails when none of `TestRealS3…` or `TestRealVault…` passed.

None of this is AWS or a production Vault.

## Hardware wallets

There is no opt-in test here. The released `cardano-hw-cli` reaches a Ledger over USB only, so an emulator cannot stand in without building the tool and the app from source. What ran once on the real Ledger app, what only the stand-in has seen, and what to try on a device are in the [device checklist](./hardware-device-checklist.md#what-ran-on-real-firmware).
