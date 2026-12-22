status: interim
commit: 6fc37d5 (branch `claude/w-vault`, feature tip de3d4a3 merged in)

vault: the work is finished; the full test suite is still running (final report follows).

## Done
* `execx` move compiled and run; archtest passes (also with `-tags plainlayout`).
* `TestRealVaultThroughTheCommandLayer` passes end to end, `spo serve` included.
* Result tables, register rows (E25, E30, VLT-1 to VLT-3) and spec ids are in step. HANDOVER.md is deleted.

## Real services, on the merged code, 0 failures
| Service | vaultkms adapter tests | cmd/spo tests |
| --- | --- | --- |
| Vault 2.2.3, own server (raft, TLS) | 10 passed (1.12.11 refused, as it must be) | 2 passed |
| Vault 2.2.3, dev container | 6 passed, 4 skipped (need an own server or an old binary) | 2 passed |
| Vault 1.13.0, own server | 9 passed, 1 skipped (old binary) | not run |
| OpenBao 2.7.4, own server | 9 passed, 1 skipped (old binary) | 2 passed |
| moto 5.2.7 (emulator) | 3 passed, 2 skipped (key states, web identity) | - |
| LocalStack 4.14.0 (emulator) | 4 passed, 1 skipped (refused credentials) | - |

Namespaces ran on OpenBao only (Enterprise feature in Vault).

**KMS ran on emulators only, never against AWS.** The owner's one line, in `spo/`, logged in to AWS, with a symmetric key:

    eval "$(aws configure export-credentials --format env)"; SPO_TEST_KMS_ENDPOINT=https://kms.<region>.amazonaws.com SPO_TEST_KMS_KEY_ARN=arn:aws:kms:<region>:<account>:key/<id> go test -count=1 -v -run 'TestRealKMSPassesTheContract|TestRealKMSRefusesCredentials' ./internal/adapters/vaultkms/

## Other checks
gofmt, build (linux, darwin/arm64), vet, releasetags: pass. Spec coverage 0 errors, linkcheck 0 broken. go.mod unchanged.

## Needs a change by the owner of `.github/workflows/go.yml` (not mine to touch)
The step "Start the KMS and STS emulator" (about line 280) waits for `^export AWS_SESSION_TOKEN=`. `moto_kms.py` prints `SPO_TEST_KMS_SESSION_TOKEN` (an emulator never gets `AWS_*`), so the step will time out and fail. Change the pattern to `^export SPO_TEST_KMS_SESSION_TOKEN=`.
