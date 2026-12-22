# Cardano primitives: ours and Blink Labs'

Date: 2026-12-22. For [ADR 0019](../explanation/adr/0019-cardano-primitives-from-blink-labs.md). Versions are those of `spo/go.mod`: gouroboros v0.227.3, bursa v0.32.0, go-bip39 v0.2.1, plutigo v0.13.3 (indirect). Lines are non-test lines of the whole file. "Adopted" means that the bytes come from the library's types; a mapping from our plain types remains.

## Modules

| Module | Before | In use | Newest (date) | Licence |
| --- | --- | --- | --- | --- |
| `gouroboros` | v0.219.0 | v0.227.3 | same (2026-12-22) | Apache-2.0 |
| `bursa` | v0.26.0 | v0.32.0 | same (2026-12-21) | Apache-2.0 |
| `go-bip39` | v0.2.1 | v0.2.1 | same (2026-10-20) | MIT |
| `plutigo` (indirect) | v0.12.1 | v0.13.3, what gouroboros asks for | v0.13.5 (2026-12-21) | Apache-2.0 |
| `cardano-models` | not used | not used | v0.7.2 (2026-06-09) | Apache-2.0 |

`adder`, `cardano-node-api` and `tx-submit-api` are services, not primitives. Whether a repository is archived could not be read (the GitHub API refused repositories outside the session); the release dates are the evidence of maintenance.

**Cost.** The release binary (release tags, linux/amd64, `-trimpath -ldflags "-s -w"`) grew from 59.55 MB to 60.80 MB (+2.1%) and links 75 modules before and after. `cmd/spo` links 45 gouroboros packages and 8 of plutigo; protobuf and gnark-crypto come with them. The bump raised indirect modules that `spo` does not link (the AWS SDK, through tailscale's test helpers), and `klauspost/compress`, `mdlayher/socket` and `smithy-go`.

## Primitives

| Primitive | Ours (lines) | Blink Labs | Decision | Reason, or what the tests found |
| --- | --- | --- | --- | --- |
| Address parsing and building | `native/address.go` | `common.Address`, `NewAddressFromParts` | adopted before | |
| Stake address from a key hash | was in `app/poolops/owner_accounts.go`; now `chain.KeyStakeAddress` | `common.Address` | ours, one function | One header byte and bech32. Equal over random ids (`TestIDsAgainstGouroboros`) |
| Bech32, any prefix | `domain/chain/bech32.go` (163) | typed forms only, on btcd's | keep | No generic API. Equal both ways, mutations included (`TestBech32AgainstGouroboros`) |
| Bech32 of age keys | `platform/bech32` | none | keep | Not Cardano; wipes its copy of a secret |
| Pool, DRep, action and committee ids, fingerprint | `domain/chain`, `domain/governance/ids.go` (225) | `PoolId`, `Drep`, `GovActionId`, `NewAssetFingerprint` | keep | Text rules of the domain. Equal (`TestIDsAgainstGouroboros`) |
| Key files, CIP-1852, KES, VRF, BLS | `native/software_keys.go` (250), `keygen.go` (114), `vkeyderive.go` (204) and others | `bursa`, `gouroboros/kes`, `vrf` | adopted before | Guarded memory and exact-form checks around them are ours |
| Mnemonic | `native/software_keys.go` | `go-bip39` word list | wrap | Library strings cannot be wiped |
| Operational certificate, writing | `native/opcert.go` (151) | `bursa.CreateOperationalCertificate`, gouroboros `cbor` | **adopted now** | bursa has no encoder; the array goes through gouroboros' `cbor` |
| Operational certificate and counter, reading | `domain/pool/opcert_read.go` (132), `envelope.go` | `bursa.DecodeOpCert` | keep | The domain decides with it. bursa reads non-canonical forms: 56 of 2588 readable mutations (`TestOpCertAgainstBursa`) |
| Native scripts | `domain/nativescript` (346) | `common.NativeScript` | keep | The domain decides with it; gouroboros reads forms the ledger refuses (`TestNativeScriptsAgainstGouroboros`). We refuse a negative count of signatures, which the ledger allows and which locks nothing |
| COSE, CIP-8 | `domain/cose` (`cose.go` 300, `cbor.go` 221) | `bursa.SignData`, `VerifyData` | keep | No hashed payloads there. Equal for the rest (`TestCOSEAgainstBursa`). Found and fixed: ours read text that is not UTF-8 |
| CIP-36, CIP-88, Calidus | `domain/cose` | none | keep | No types |
| Stake certificates | `native/certificates.go` (247) | `common.*Certificate` | adopted before | |
| DRep and committee certificates | was `native/govcert.go` | the same | **adopted now** | |
| Pool registration and retirement | `native/poolcert.go` (345, mapping) | `PoolRegistrationCertificate`, `PoolRetirementCertificate` | **adopted now** | `SetRewardAccountCredential` before encoding. IPv4 order fixed (BLK1) |
| Votes, as files | `native/govvote.go` (287, mapping) | `VotingProcedures`, `Voter` | **adopted now** | Index cut to 32 bits, fixed (BLK2) |
| Governance actions | `native/govaction.go` (341, mapping) | `common.*GovAction`, `conway.ConwayProposalProcedure` | **adopted now** | Hard fork above major 12 refused |
| Protocol parameter update | `native/govparams.go` (294, mapping) | `conway.ConwayProtocolParameterUpdate` | **adopted now** | Cost models of up to 23 values were indefinite, now definite as cardano-cli writes them |
| Hashes | `golang.org/x/crypto/blake2b` | `common.Blake2b224Hash`, `256` | keep | One call of the same function; the domain cannot import gouroboros |
| Node-to-client queries | `native/n2c` | `protocol/localstatequery` and others | adopted before | v0.227.3 read constitution, committee and last enacted actions from a real node; v0.219.0 could not |
| Transaction body, witness set, fee | `native/tx.go` (525) | gouroboros' input, output, value and set types; `bursa.AssembleTransaction`, `MinFee` | **adopted now** | The body map is ours, in cardano-cli's key order; below |
| Metadata | `native/metadata.go` (574) | `common.DecodeMetadatumRaw`, gouroboros `cbor` | **adopted now** | cardano-cli's no-schema rules for JSON are ours, and so are the limits (64 bytes, 100 levels, a label once) |
| Script data hash | `native/plutus.go` (71) | `common.RedeemerKey`, `common.EncodeLangViews` | **adopted now** | The redeemer data keeps its bytes |
| `.plutus` file | `domain/txbuild/plutus.go` | `common.PlutusV3Script` | keep | The domain's exported surface; equal (`TestPlutusScriptFileAgainstGouroboros`) |
| Body view for a signer | `native/txview.go` (1102), `cborview.go` (164) | decoding by gouroboros | wrap | The strict pass over the bytes is ours: definite lengths, shortest heads, no duplicate keys |
| Poll and token metadata | `domain/poll`, `domain/tokenmeta` | none | keep | No types |
| Execution units of a guardrails script | none: a provider answers | `conway.EvaluatePlutusScripts` (plutigo) | not assessed | It takes a transaction, a ledger state and cost models. It would remove the need for a provider offline; it needs its own comparison with a node's units and a bound on work for a hostile script |

## Hostile input

`hostile_test.go` changes every byte of real files, cuts them, and adds bytes: 70 certificate files, 43 pool certificates, 64 vote files, 88 action files. Every mutation is refused or is written back byte for byte. No panic was seen in gouroboros or bursa. gouroboros' own limits are wide (16384 nesting levels, up to 131072 entries), so the size limit on what we read is what bounds memory.

## The transaction builder

What gouroboros v0.227.3 does, checked by running it, and what the builder does about it:

| Point | Behaviour | The builder |
| --- | --- | --- |
| Input set | `NewConwayTransactionInputSet` writes a plain array; the tag 258 comes only from a decoded set | Writes the set with `cbor.SetType`, tagged, as cardano-cli does |
| Input index | above 65535 is refused at decode | Refuses the same: the ledger's index has 16 bits |
| Outputs | `BabbageTransactionOutput` writes the map form; the array form only when decoded from it (`legacyOutput` is unexported) | cardano-cli writes the array form for an output without inline datum or script, and the ledger sizes that form (SPO-Cutxo-INV-007): writes `alonzo.AlonzoTransactionOutput` |
| Zero values | fee 0 and an empty output list are written; a ttl, start or total collateral of 0 is left out | Does not use the body type, so the TTL is always written |
| Key order | ascending (0, 1, 2, 3 ...) | cardano-cli writes 0, 13, 1, 16, 17, 2, 3, 4, 5, 14, 9, 11, 7, 19, 20. The order changes the transaction id, not its validity. Ours is an ordered list of keys and values |
| Long lists | indefinite above 23 entries | Hardware wallets (CIP-21) need definite: `encodeLedger` |

What guards it: the golden record holds bodies, refusals, signed transactions, fees, minimum outputs and a seeded sweep of 120 cases; the parity tests compare with cardano-cli; `TestJourney*` and the hardware stand-in read the result. The old and the new builder were compared once over random bodies (more than 23 of each entry, all fields, damaged metadata) before the old one went.

**Cost.** A body with 300 inputs and 300 outputs takes 5.8 ms to build, 3.2 ms before.
