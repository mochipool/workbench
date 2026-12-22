status: final
commit: 8914aa6 (merge of the feature tip b1f3d66; the report itself is the next commit)

# blink: done (issue #80: a, b, c and d)

Branch `claude/w-blink`. This one report covers both things you asked for: the merge with script credentials, and (d).

## Merge with the script-credential certificates (503813b, tip 1e414ead)
- `encodeCertificate` and the read-back carry `spec.Script`; `decodeCertificate(env, script)` checks the credential type and that writing it again gives the same bytes.
- Golden record 1316 -> 1392 entries, no old value changed: script certificates (registration, deregistration, delegation, vote delegation to key, script, abstain, no confidence), bodies with more than 23 of each entry, Plutus with votes and proposals, 13 refusals of the builder.

## (d) the transaction builder
- 356858c votes of a body; 4048bfd metadata; 7cb9f0b body, witness set, script data hash; 5f0be9f docs and one differential test. Golden green and unchanged after each. The body is ONE commit, not one for each field as the design said: the fields share the helpers that go.
- `domain/txbuild` and the ports: exported surface unchanged. go.mod and go.sum: (d) changes nothing; against the tip they differ by the Blink Labs bump of phase (c). `vendorHash` recomputed, matches the pin on this branch.
- The values are gouroboros' types. The body MAP stays ours, because cardano-cli's key order, tag 258 on inputs and array outputs are not what `ConwayTransactionBody` writes.
- `ParseScriptFile` keeps its small head reader in the domain (moving it would change the surface); held to gouroboros by `TestPlutusScriptFileAgainstGouroboros`.
- archtest list: `govcbor.go`, `metadata.go` and `opcert.go` are off it, no number went up. BLK3 closed; ADR 0019, inventory, coverage and handoff updated.
- A vote attached to a body is now also refused there if it is not canonical (the file reader refused it already).

## Evidence
- Old against new builder, a temporary test, not committed: two runs, 4962 random bodies byte-identical, 3405 refused by both, none by one only.
- cardano-cli 11.2.3.0 (prebuilt release), the oracle parity tests: 20 pass, 4 skip (no cardano-signer), 1 fail: `TestBLSKeyScriptAgainstThePort`, which needs the Bash workbench and failed the same way before (d).
- On 8914aa6: full suite 141 packages pass, 0 failed (the same on 503813b before (d)); gofmt clean; build, vet, darwin/arm64 build, plainlayout archtest and releasetags pass.
- `-race` on adapters/native and domain/txbuild: pass. Spec coverage 89 specs, 3380 requirements, 0 errors; links 0 broken; CLI reference regenerated, no change.
- Release binary 61.76 MB.

## To know
- A body of 300 inputs and 300 outputs takes 5.8 ms to build, 3.2 ms before.
- Not compared with cardano-cli: script-credential certificates (golden record and gouroboros' read-back only).
- Only real things can confirm: a node accepting a body from the new builder. The bytes equal cardano-cli's in the parity cases; none was submitted.
- Still open from before: BLK1's pinned cardano-cli (issue #81), BLK4, BLK5. The pinned Nix build itself was not run, only the vendor hash.
