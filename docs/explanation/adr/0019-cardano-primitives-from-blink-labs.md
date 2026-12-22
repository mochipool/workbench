# ADR 0019: Cardano primitives come from Blink Labs' modules

Status: accepted, 2026-12-22 (GitHub issue #80). Every phase is done; the last was [the transaction builder](#the-transaction-builder). Extends [ADR 0007](./0007-native-first-with-blink-labs.md). The evidence, primitive by primitive, is in the [inventory](../../development/blinklabs-inventory.md).

## Context

ADR 0007 put operations on keys and ledger data in process, on `gouroboros` and `bursa`. In practice only key files, derivation, addresses and stake certificates used them. Pool, DRep and committee certificates, votes, governance actions, parameter updates and operational certificates were CBOR written by hand, each with a reader of its own.

Hand-written codecs had cost us real defects, all found while replacing them:

* an IPv4 pool relay was published with its four bytes reversed (BLK1 of the [register](../../development/go-reference-implementation-concerns.md));
* the index of a governance action was cut to 32 bits, so a vote file could show action 5 and carry action 4294967301 (BLK2);
* a vote file was not compared with its re-encoding, so longer forms of an integer passed (BLK2);
* a cost model of 23 values or fewer was written with an indefinite length, which cardano-cli does not do.

## Decision

1. **A Cardano encoding is written and read with gouroboros' types, or bursa's.** This is the default. A primitive of our own needs a concrete, tested reason, recorded in the inventory.
2. **The modules stay behind the ports.** `github.com/blinklabs-io` is imported by `adapters/native` and below it only, as before. The domain keeps plain types of its own.
3. **What is shown is what is carried.** A certificate, vote or action file is accepted only when writing the decoded value again gives the same bytes. The library's decoder is lenient (indefinite lengths, longer integers), and the file is often another operator's.
4. **What stays ours is held to the library** by differential tests in both directions, with hostile input (`adapters/native/differential_test.go`, `hostile_test.go`). `testdata/golden/encodings.txt` records the bytes of every primitive; a change to it needs a reason.
5. **The hand-written codecs are a counted list that only shrinks**: `TestCardanoEncodingsAreNotWrittenByHand` in `internal/archtest`.

### Why the domain does not import the library

The alternative was to admit one library into the domain by a counted exception, because ledger types are the language of this tool. Rejected:

* gouroboros is before 1.0 and releases often; between v0.219.0 and v0.227.3 the shape of three query replies and the signature of `Connection.Close` changed. Behind the ports that touched one adapter.
* Its ledger types hold more than values: cached CBOR and unexported flags decide how a value is written again (an input set is tagged only if it was decoded with the tag). Two equal values can encode differently.
* `ledger/common` brings protobuf, gnark and plutigo, and runs code at start-up, into every package that imports the domain.
* The [architecture audit](../../development/architecture-audit.md) found the layers intact; the exception would be the first.

The price is a mapping between two sets of types in `adapters/native`.

## Security note for each module

"Maintenance" is the release history on the Go module proxy. Whether a repository is archived could not be read from the environment this was written in.

| Module | Maintenance | Licence | What it parses that we do not trust | Notes |
| --- | --- | --- | --- | --- |
| `gouroboros` v0.227.3 | released 2026-12-22; several releases a month, before 1.0 | Apache-2.0 | transaction, certificate, vote and action files from other operators; a node's replies; addresses | Its CBOR limits are wide (16384 levels, 131072 entries in an array or map in the strict mode). Our files are size-limited before it sees them. It accepts non-canonical forms, hence decision 3. It has fuzz tests. No panic in our mutation tests. |
| `bursa` v0.32.0 | released 2026-12-21; before 1.0 | Apache-2.0 | key files, operational certificates | On the signing path. Its functions take and return hex strings and ordinary slices, which cannot all be wiped (ADR 0007). Exact-form checks are ours. |
| `plutigo` v0.13.3 (indirect) | v0.13.5 on 2026-12-21 | Apache-2.0 | nothing today: linked through gouroboros' ledger packages, not called | Would parse and run scripts if we evaluated a guardrails script ourselves. Not assessed for that. |
| `go-bip39` v0.2.1 | released 2026-10-20 | MIT | a mnemonic typed by the operator | We use its word list; entropy and checksum are ours, because its strings cannot be wiped. |

`cardano-models` (v0.7.2, 2026-06-09) has off-chain metadata types and is not used.

**`govulncheck` was not run** for this decision: vuln.go.dev was not reachable. CI runs it.

## What stays ours

| Primitive | Reason |
| --- | --- |
| Bech32 with any prefix (`domain/chain`) | gouroboros has only typed forms; the domain needs it for ids |
| Native scripts (`domain/nativescript`) | the domain decides with them (who must sign, by when); gouroboros' reader accepts forms the ledger refuses ([drafts](../../development/blinklabs-upstream.md)) |
| COSE and CIP-8, CIP-36, CIP-88 (`domain/cose`, `domain/walletproof`) | `bursa.SignData` cannot write a hashed payload and `VerifyData` cannot check one; there are no CIP-36 or CIP-88 types |
| Reading an operational certificate and its counter (`domain/pool`) | the domain decides with it; `bursa.DecodeOpCert` accepts non-canonical forms |
| Poll and token metadata (`domain/poll`, `domain/tokenmeta`) | no types for them |

## Consequences

* Certificates, votes and actions have one encoder each and no reader of our own.
* **A file that is not in canonical form is refused** where it was read before: certificate, pool certificate and vote files (SPO-Xledger-PRE-940). cardano-cli's own files pass, with one old exception: it writes a set of more than 23 pool owners with an indefinite length, which we refused before and still refuse.
* A hard-fork action to a major version above 12 is refused, because gouroboros' Conway type does not hold it. A later era needs a later gouroboros.
* gouroboros writes sets, maps and lists of more than 23 entries with an indefinite length. Hardware wallets need definite ones, so `encodeLedger` rewrites the lengths. That is the one place that touches the library's output.
* An upgrade re-runs the golden, differential and parity tests, and the opt-in test against a real node (`SPO_N2C_SOCKET`).

## The transaction builder

Done on 2026-12-22, last, because other work was changing its callers. The surface of `domain/txbuild` and of the ports is unchanged, and so is every value of the golden record.

* The values of a body are gouroboros' types: inputs, collateral, outputs, mint, reward addresses, required signers, votes, redeemers, the language view, metadata. Certificates, proposals, native scripts and redeemer data go in as the bytes they already have.
* **The body map is ours** (`orderedMap`). cardano-cli does not write the keys ascending, and `ConwayTransactionBody` does. `ConwayTransactionBody` also writes inputs without tag 258 and outputs in the map form.
* Each body is decoded with gouroboros and its id compared with bursa's before it is returned, as before.
* Before the old builder was removed, about 5000 random bodies were built with both: the same bytes, the same refusals.

Still written by hand, and on the archtest list: the strict reader of a body somebody else made (`cborview.go`); one function that writes a head (`ledgercbor.go`), for definite lengths, `orderedMap` and key files written straight into guarded memory; and the byte string of a `.plutus` file (`domain/txbuild/plutus.go`), which stays in the domain because `ParseScriptFile` is part of its surface, and is held to gouroboros by `TestPlutusScriptFileAgainstGouroboros`.

The reasons in detail are in the [inventory](../../development/blinklabs-inventory.md#the-transaction-builder).
