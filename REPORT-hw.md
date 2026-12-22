status: final
commit: 364a6d8

hw: done

Branch `claude/w-hw`, code tip 364a6d8 (contains the feature tip 48b2f55, so also 77a1ecce). The only commit after it adds this file.

**Done**
- One device call per transaction, carrying every key the transaction names. The real Ledger app had refused DRep registration, DRep update and votes because `spo` gave the tool one key per call. A lone signature (`pool witness sign`, multi-party) also shows the device its other named keys.
- A device payer of a pool registration without the pool's cold key on that device is refused in the plan, before any prompt. A Trezor is no longer offered as payer of a pool registration or retirement.
- The stand-in now refuses what the source of cardano-hw-cli 1.20.0 refuses. With the old one-key-per-call behaviour put back for a check, 11 scenarios in `test/hardware` failed.
- Emulator driver dropped: the released tool speaks USB only, so it needed the tool and the Ledger app built from source. It is in the history at f32437d; the checklist has the owner's one-line app build command (not run in that form) and what it would prove.
- Spec SPO-Xcustody-INV-760 to 764, register rows HW-1 to HW-4, checklist with the table "real firmware or stand-in", real-service-tests, handoff. Stale waiver SPO-21b-PRE-009 removed. HANDOVER.md deleted.

**Tests on 364a6d8**
- Full `go test ./...` (run as cmd/spo plus the rest, in parallel): 137 packages passed, 0 failed.
- `go vet`, `gofmt -l`, linux and darwin/arm64 builds: clean. archtest with `plainlayout`, and releasetags: ok.
- specctl coverage 0 errors, linkcheck 0 broken. CLI reference regenerated, no change.
- The fake-hardware tests in cmd/spo were run with -v one merge earlier (9c1e4d3) and really ran. Skipped: `TestCheckpointHardwareS3RoundTrip` (no ssh-keygen here); in hwcli `TestTheRealToolReportsItsVersion...` (SPO_TOOLCHAIN not set).

**Real firmware or stand-in**

| Flow | Real Ledger app 8.0.11 (emulator, before the fix) | Stand-in |
| --- | --- | --- |
| DRep registration, DRep update, vote | refused; the fix was never run on firmware | sign |
| Unrestricted mode with expert mode off | refused | refused, explained |
| Payment key export, version line | worked | work |
| Payment, stake, delegation, withdrawal, retirement, committee | not run to the end | sign |
| Pool registration as operator or owner | not run | sign |
| Opcert, message signing, CIP-36, policy id, declining | not run | work |
| Any Trezor or Keystone flow | not run | follows the tool's source |

**Decisions**
- When one signature is asked for, the device signs with its other named keys too; those witnesses are deleted, never stored or shown. Worth a reviewer's eye (HW-2).
- The payer refusal is a rule of tool 1.20.0. Its 1.21.0-beta.1 source has payer modes: relax the refusal when the pin is raised (HW-3).
- Retirement and votes built elsewhere are tested at the adapter, through the same single-key call the multi-party signer makes, not in a multi-party scenario.

**Limits and other notes**
- The Trezor emulator was not tried. The released tool should reach one through the bridge on 127.0.0.1:21325; the earlier machine's proxy refused the downloads.
- `wallet/send_lovelaces.go` still signs key by key. Its only second key is a poll answer's cold key, which a device is refused anyway. Left alone.
- `witness_ops.go`, `poolwitness.go`, workflows, go.mod and go.sum are untouched.

**Only a real device can confirm:** USB and unplugging, screen texts, app versions in the field, the packaged tool, everything on a Keystone, and that the fix is accepted. Shortest check, on preview with throw-away keys: register a DRep, vote, and register a pool with cold and paying key on the Ledger.

**Issue #18:** stays open, since it asks for a real device. Settled: the one-key-per-call bug as far as the stand-in shows, and the stand-in's leniency.
