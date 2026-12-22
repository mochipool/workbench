# Handover: worker `hw`

## Task

Verbatim brief:

> Read /home/user/ws/WORKER.md first and follow it. Your name: `hw`. Workspace: /home/user/ws/hw. Spec id block: 760-779. Register prefix: HW.
>
> Project: `spo`, a single-binary Cardano stake-pool-operator tool in Go (spo/). It supports hardware wallets (Ledger, Trezor, Keystone as upstream's gitmachtl/scripts do through `cardano-hw-cli`; find how `spo` talks to a device: grep `hardware`, `hw-cli`, `hwsfile`, `ledger`, `trezor` under spo/internal and spo/test/hardware; read docs/development/hardware-device-checklist.md and the spec corpus for the hardware requirements). So far only a shim (stand-in) has been tested. Task (GitHub issue #18 "Hardware wallet signing on a real device"): no physical device exists here, and this kernel has no UHID (no virtual USB HID device can be created: `/dev/uhid` is absent, `CONFIG_UHID` is not set) — so go as far as real device FIRMWARE in an emulator allows, time-boxed, and report honestly.
> 1. Ledger: Speculos (LedgerHQ/speculos; `pip install speculos` from PyPI or the `ghcr.io/ledgerhq/speculos` image — Docker works; it needs qemu-user for ARM, available from Ubuntu packages) running the real Cardano app (`app-cardano` ELF: look for a built ELF in the LedgerHQ/app-cardano GitHub releases or in the Speculos repo's `apps/`; building it needs the Ledger SDK builder image `ghcr.io/ledgerhq/ledger-app-builder/ledger-app-builder` — try if no prebuilt ELF exists). Speculos speaks APDU over TCP/HTTP, not HID. Then find how to connect what `spo` uses: if `spo` executes `cardano-hw-cli` (vacuumlabs/cardano-hw-cli GitHub releases), check whether it can be pointed at Speculos (its Ledger transport is node-hid; there is `@ledgerhq/hw-transport-node-speculos`: a small patched build or an environment switch may exist — npm registry is allowed); if `spo` speaks to devices itself, add a TCP transport for tests only.
> 2. Trezor: the Trezor emulator (trezor-firmware `trezor-emu` builds are published as release assets / in the `trezor-user-env` Docker image `ghcr.io/trezor/trezor-user-env`) with trezord/bridge, which cardano-hw-cli's Trezor path can use.
> 3. With whichever emulator you get working: run the real signing flows end to end with the real binary — a payment, a stake delegation, a pool registration as OWNER (a hardware stake key witnessing a registration built on another computer — the checklist's most important row), a pool cold key on the device (operational certificate issue with the device's KES counter rules), a vote and a retirement built elsewhere, a multi-signature witness, and what the device REFUSES (transactions mixing things the firmware forbids, unsupported certificates, wrong network) — every difference between the shim's behaviour and the firmware's is a finding: fix the shim to match the firmware (so the default suite stays truthful) and fix the product where it relied on the shim's leniency. Automate approvals through the emulator's button API. Make it an opt-in test (`SPO_TEST_LEDGER_SPECULOS=host:port`, `SPO_TEST_TREZOR_EMU=...`; skip with a clear message otherwise) plus a script `tools/hw-emulators.sh up|down` (containers named `spo-hw-*`).
> 4. If neither emulator can be made to work here in reasonable time (say so after a real attempt, with the exact obstacle: missing ELF, transport, licence, architecture), deliver the next best thing: the opt-in tests and script written against the emulator's documented interface so the owner can run them where it works, and the checklist updated with exactly which rows an emulator run would settle and which only a physical device can (screen text shown to a human, button timing, USB transport, firmware versions in the field).
> Update docs/development/hardware-device-checklist.md and docs/development/real-service-tests.md (create or add a "Hardware wallets" section; check /home/user/ws/ci, /home/user/ws/s3real, /home/user/ws/vault, /home/user/ws/devnet read-only for an existing file and keep one layout). Remove containers at the end. Do not touch .github/workflows, `adapters/cli/party*.go`, `app/multisig`, `app/mail`; other workers edit `app/poolops/witness_ops.go` and `adapters/cli/poolwitness.go` — keep any change there minimal and list the lines.
>
> (Final report through SubagentHandback, once, as the last step.)

Later instruction 1 from the coordinator (verbatim):

> New rule from the owner, effective now: do NOT build third-party software from source because a prebuilt artefact is unavailable — that includes the Ledger Cardano app ELF with the SDK builder image, the Trezor emulator, cardano-hw-cli, and anything else. Your containers `spo-hw-build` and image `spo-hw-tmp:1` (4.3 GB) suggest a build is under way: stop it and remove those images, containers and /tmp/hw (2.7 GB) now — the shared disk (a ~70 GB allowance for all workers) filled up a few minutes ago. Use only prebuilt, maintained artefacts: a published Cardano app ELF (Speculos' own apps directory, LedgerHQ release assets), the published Speculos image or PyPI package, published Trezor emulator builds, the published cardano-hw-cli release. If the firmware in an emulator cannot be had prebuilt, STOP that line and deliver the fallback of your task's point 4: the opt-in tests and `tools/hw-emulators.sh` written against the emulators' documented interfaces so the owner can run them where the artefacts exist, the checklist updated with which rows an emulator run would settle and which need a physical device, and a plain statement of what you tried and what was missing. Keep under about 3 GB in Docker and /tmp together. Re-read the new section "No building other people's software from source" in /home/user/ws/WORKER.md. If a command of yours failed with "no space left on device" in the last half hour, re-run it.

Later instruction 2: the owner moves every worker to a machine of its own; hand over with this file.

## State

Everything is in the one `wip(hw)` commit that carries this file. **None of it has been compiled since the product change** (every build was still queued); only the first version of `test/world/speculos.go` was built and run.

Evidence from the real firmware, gathered BEFORE the no-source-builds rule, with a Cardano app 8.0.11 (Nano S Plus, tag `nanos+_1.7.0_8.0.11_sdk_v27.1.7`, SDK v27.1.7) that I had built from Ledger's source, Speculos 0.27.8 from PyPI, and cardano-hw-cli v1.20.0 compiled from source with only its transport replaced. All of that is deleted. The product fixes below came after it and were NOT run against firmware. The run covered 9 of the tests of `test/hardware` and then stopped in `TestAPayerWithBothFilesIsSignedOnTheDevice` (the test driver did not know the page `Reject transaction`; fixed since, not re-run):
- FAIL: DRep registration, vote, DRep update: "This transaction can only be signed in unrestricted signing mode ... Re-run with --allow-unrestricted-mode". `spo` asks one key per call; the tool gives the device a credential as its own only when that key's file is in the same call.
- FAIL: the two tests that use unrestricted mode: "DeviceStatusError: Action denied b..." (classified by the word SECURITY), with the app's expert mode off (its default).
- PASS: kept refusals, wrong account, one registration through vault/device/remote planning. SKIP: unplugged device.
- Checklist item 1 seen: `Ledger app version 8.0.11`. Item 2: the signing file's `path` is ONE TEXT (`"1852H/1815H/0H/0/0"`), not a list as the shim wrote; `cborXPubKeyHex` is `5840`+key+chain code. A usual payment key is exported with no prompt; the cold key asks.
- Not observed at all: opcert, message signing, CIP-36, policy id, pool registration, retirement, a rejection by the user, wrong network, any Trezor or Keystone.

Done in code, unbuilt:
- `domain/custody/bodykeys.go`: `BodyKeys`, `DeviceCalls` (one call per device; an owner of a pool registration alone; 1854H keys apart).
- `adapters/native/bodykeys.go`: `TxViewer.BodyKeys`.
- `adapters/hwcli`: `Config.BodyKeys`; `sign.go` `witnessKeys` splits calls and adds "companion" signing files of keys the body names (their witnesses are dropped); `ErrColdKeyNeeded`; "unrestricted signing mode" is classified as `ErrExpertModeRequired`.
- `app/txflow/txflow.go`: all device slots in one `WitnessMany`; `ErrDevicePayer` refuses at the plan a device payer of a pool registration without the cold key on the device. Messages in `cmd/spo/hardware.go` and `adapters/cli/explain.go`. Wired in `cmd/spo/hardware.go` and `test/world`.
- Shim: `test/hardware/fakehw/rules.go` (`signable`) refuses what the tool refuses; `path` is one text; `expert` setting.
- `test/world/speculos.go`: driver over Speculos' REST API; with `SPO_TEST_LEDGER_SPECULOS` and `SPO_TEST_LEDGER_HWCLI` set, `UseHardware("Ledger", ...)` uses the emulator, so the existing suite runs against it. `tools/hw-emulators/speculos-transport.js`: node preload that replaces the HID transport.

`app/poolops/witness_ops.go` and `adapters/cli/poolwitness.go` are untouched.

Not started: `tools/hw-emulators.sh`, the Trezor opt-in test, new scenario tests, spec text, register rows, the docs.

## Next steps

1. Build, vet, fix. Run `./internal/adapters/hwcli ./internal/domain/custody ./internal/adapters/native ./internal/app/txflow ./test/hardware`, then `cmd/spo` tests by name (`-run Hardware`). Expect tests that count witness calls per key (`pool_test.go` expects 3) or have a device payer with the cold key elsewhere (`TestPoolRegistrationWithALedgerColdKeyElsewhere`) to need changing: the real tool refuses that second case.
2. Correct the shim: comment in `rules.go` overstates what was observed (say: read in the tool's source, and only the two refusals above seen); "Missing signing file for certificate" for a retirement is the Ledger provider only; Trezor answers "Transaction contains a certificate type that is not supported by HW wallets (see CIP-21)" for retirement, DRep and committee certificates and "Trezor does not support voting procedures" for votes; let stake certificates through the switch.
3. Profile table (`domain/custody/hardware.go`): take pool registration as operator and pool retirement from the Trezor payment key (move both features to the Ledger|Keystone payment grant); source: cardano-hw-cli 1.20.0 `trezorCryptoProvider.ts`.
4. Tests on the shim: owner-only registration built elsewhere; retirement and vote built elsewhere; a payer slot signed alone with the cold key on the same device (companion); device payer without the cold key refused before the confirmation; expert mode off; multi-signature key; one call per transaction.
5. `tools/hw-emulators.sh up|down`: published images only (`ghcr.io/ledgerhq/speculos`, `ghcr.io/trezor/trezor-user-env`), the Cardano ELF as a path the owner gives, names `spo-hw-*`; it builds nothing. Opt-in Trezor test (`SPO_TEST_TREZOR_EMU`): the published cardano-hw-cli reaches it through the bridge on 127.0.0.1:21325.
6. Spec: write SPO-Xcustody-INV-760 (a device is shown every named key it holds), -761 (pool registration modes), -762 (one call), -763 (companion witness dropped), -764 (Trezor); they are already cited in code. Index and coverage. Register rows `HW-n`.
7. Checklist (items 1, 2, 3, 9, 11, 19 change; state which rows an emulator settles and which need a device) and a "Hardware wallets" section in `real-service-tests.md` (exists in the ci, s3real, vault, blink, grpc and tip workspaces; keep that layout).

## Decisions and traps

- No prebuilt firmware was found: ghcr.io blobs (`pkg-containers.githubusercontent.com`) and `data.trezor.io` are refused by the proxy; the GitHub release pages and API of LedgerHQ and trezor answer 403; no Cardano ELF in the history of app-cardano or in Speculos' `apps/` (only `boil`). A machine with other network settings may differ. `add_repo` was not tried.
- cardano-hw-cli release archives download from `github.com/.../releases/download/...`. The released binary speaks HID only; its source has a commented-out Speculos line and the transport as a dev dependency. So `SPO_TEST_LEDGER_HWCLI` needs a node checkout plus the preload; there is no prebuilt one.
- Speculos: PyPI wheel holds the launcher and OS libraries; it looks for `qemu-arm-static`. One APDU connection at a time. On a Nano the approval is always the page before the last, which starts with `Reject`.
- Signing rules (tool source): ordinary mode wants every certificate, withdrawal and voter credential as a path; pool registration is operator mode if the cold OR a payment file is present, and then the cold file is required and stake files are refused; owner mode wants exactly one stake file. Unrestricted mode is Ledger 8+ with expert mode on.
- The companion mechanism is there so that single-key callers (`pool witness sign`, multi-party) work without touching them. The device signs with the extra key too; that witness is discarded. Worth a reviewer's eye.
- "Action rejected by user (0x6e09)" and "(0x6e10)" in the shim are from memory, not observed.
- Do not weaken the shim to make old tests pass.

## Verification still owed

Everything: build (linux, darwin arm64), vet, gofmt, archtest with and without `-tags plainlayout`, the touched packages, named `cmd/spo` tests, specctl index and coverage, linkcheck. The product fix against real firmware or a device: not done, and not possible with what is available here.
