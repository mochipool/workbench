status: final
commit: 05ddbe5 (branch claude/w-blink, merged with the feature tip 84bafd0; this file is the only later change)

# Report of worker blink (issue #80)

**blink: done** for steps (a) to (c); the transaction builder (d) is designed, not migrated.

Three merges landed on the feature branch afterwards (0ae65ae). A trial merge conflicts only in the generated `spec/domain/use-cases.md`: take either side and run `specctl.py index`.

## go.mod changed

- gouroboros v0.219.0 -> v0.227.3, bursa v0.26.0 -> v0.32.0, plutigo (indirect) v0.12.1 -> v0.13.3, and indirect modules they raise.
- `vendorHash` is `sha256-E3LWdM38Evooq7KssOqol6GPpnisJDXHNp4zbgb40nQ=` (`go mod vendor` and `nix hash path`; no Nix build was run).
- The old pin was already stale on the feature branch: new imports of `tailscale.com/net/pktinfo` and `net/stunserver` changed the vendor tree without a go.mod change. A later merge that imports a new package of a module needs it computed again.

## Done

- (a) Golden record of every Cardano encoding, taken before any change.
- (b) ADR 0019, `docs/development/blinklabs-inventory.md`, archtest rule `TestCardanoEncodingsAreNotWrittenByHand`, upstream drafts in `blinklabs-upstream.md` (nothing sent), spec Xledger (940-943), BLK1-BLK5.
- (c) On the library's types: DRep, committee and pool certificates, vote files, governance actions, parameter updates, opcert encoding. Keys, derivation and addresses already were. Kept ours, with reasons and differential tests both ways: bech32, ids, native scripts, COSE/CIP-36/88, opcert reading.

## Not done

- (d) The builder: `tx.go`, metadata, script data hash, votes and proposals inside a body. Exported surface unchanged.
- Plutigo for guardrails scripts: not assessed.

## IPv4 pool relay: settled, our writer was wrong, fixed (BLK1)

- The CDDL says only "4 bytes". The ledger source reads and writes network order; cardano-ledger-binary 1.9.0.0 and 1.10.0.0 swapped the bytes by mistake, 1.9.1.0 fixes it.
- Our corrected certificate was submitted on a local cardano-testnet (node 11.1.3); the node's pool state shows 203.0.113.7. Regression test added.
- **Owner:** a pool registered with an IPv4 relay by an earlier `spo` announces it reversed. Check it and register again.
- `flake.nix:34` pins cardano-cli-11.2.3.0. The release-page binary of that tag has the bug, so the Bash workbench probably does too (its Nix build was not run). The cardano-cli of the cardano-node 11.1.3 release is correct.

## Tests on 05ddbe5

- Full suite: 139 packages passed, 0 failed. gofmt, build, darwin/arm64 build and vet clean. plainlayout archtest and releasetags pass.
- `-race` passes: native, n2c, hotkeys, cose, chain, poolops (all of `domain/` on the merge before).
- Spec coverage 0 errors, links 0 broken.
- Parity, *oracle* tests only, cardano-cli 11.2.3.0: 20 pass; 4 skipped (no cardano-signer); `TestBLSKeyScriptAgainstThePort` fails, it needs the Bash workbench. The *scripts* parity tests were not run.
- Client against a real node 11.1.3 (local network): every read answered. Run before the merges, not repeated; values not compared with cardano-cli.
- Binary: 59.55 -> 60.80 MB from the bump alone; 61.42 MB at this commit. govulncheck not run.

## Bugs of ours fixed

- Goldens changed: IPv4 relays; cost models of up to 23 values (were indefinite length).
- An action index was cut to 32 bits, so a vote file could show action 5 and carry 4294967301. Vote files with non-canonical bytes and COSE text that is not UTF-8 were accepted. A data race in n2c `Submit`.
- With v0.219.0 the constitution, committee and last enacted actions came back Unknown from a real node.

Behaviour changes: non-canonical certificate and vote files are refused; a hard-fork major version above 12 is refused (library limit).

## Decisions

- The library stays behind the ports; the domain keeps plain types.
- `owner-decisions.md` said gouroboros stays until a release needs a change; the brief asked for the bump, so that row was edited. **To be confirmed.**
- The branch was force-pushed once, to add missing trailers; trees identical. A fetch from before 15:15 is out of date.

## Open

- BLK4 (a cost-model value above 2^62 is refused late), BLK5 (a cardano-cli certificate with more than 23 owners is refused).
- Needs the real thing: a public network, a Nix build, hardware wallets with the new encodings, the order of previous action ids.
- Unpacking the node archive filled the old shared machine's disk at about 14:29 on 2026-12-22; another worker's build or jj operation at that moment may have failed.
