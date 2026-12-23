# Fuzzing the parsers of untrusted input

Every parser of bytes that somebody else chose (a peer, the bucket, a provider,
a file handed over) has a Go fuzz target or is named below as not having one.
The seeds, and any crasher committed under `testdata/fuzz/`, run as unit tests
with `go test`.

## Running longer

```sh
tools/fuzz.sh            # every target under spo/, 10 minutes each
tools/fuzz.sh 60         # an hour each
tools/fuzz.sh 30 native  # 30 minutes each, targets matching "native"
```

One target at a time with `-parallel 1`; set `FUZZ_PARALLEL` on a free machine.
The first run of a package builds its dependencies with coverage
instrumentation, which takes minutes for the tunnel and ledger packages. A
crasher is written to the package's `testdata/fuzz/<Target>/`: commit it with
the fix.

## Targets added in the December 2026 round

Run time and executions are of one short run on a loaded 4-core machine with
`-parallel 1`. They show that a target works; they are not a claim of depth.
Packages are under `spo/internal/`.

| Target (package) | Entry points | What is asserted (besides no panic) | Run | Execs | Findings |
|---|---|---|---|---|---|
| `FuzzDecodeBody` (adapters/envelope) | `decodeBody`, all 20 message types | accepted body is valid, of its type, and re-encodes to the signed bytes | 60s | 555k | none |
| `FuzzOpenSignedPayload` (adapters/envelope) | `Open`, `Admit` | payload signed by an enrolled peer: refusal is a `Refusal` with no message; no body of another type | 60s | 66k | none |
| `FuzzOpenEnvelope` (adapters/envelope) | `Open` | a message or an error, never both | 30s | 236k | none |
| `FuzzParseIdentityFiles` (adapters/envelope) | `ParseDocument`, `ParseRotation`, both `DecodeWitness` | one encoding only; the two witness decoders agree | 31s | 215k | none |
| `FuzzReadCard` (adapters/envelope) | `peerlink.ReadCard` | size first; accepted card is signed and within its bounds, also with a really signed hostile body | 31s | 42k | none |
| `FuzzReadHello` (adapters/grpcwire) | `ReadHello` | never asks for more than the limit at once; the sealed bytes of an accepted hello are within the limit and are bytes of the input | 30s | 178k | none |
| `FuzzPeerMessages` (adapters/peerlink) | the strict codec, `takeEnvelope`, `takeReceipt` | an envelope is taken exactly when its size is allowed, under the hash of its bytes; a receipt of nothing is refused | 30s | 177k | none |
| `FuzzCheckPeerAddress` (adapters/tailcat/stream) | `CheckPeerAddress*`, `PinOfAddress`, `AddressNodeKey`, `parsePeer` | strict accepts nothing the lenient one refuses; pins check | 60s | 81k | none |
| `FuzzViewBody` (adapters/native) | `TxViewer.View`, `BodyOf` | nothing shown twice; shown addresses are bytes of the body; no active runes; viewed bytes are the signed bytes | 60s | 94k | F1 |
| `FuzzTransactionParts` (adapters/native) | `BodyOf`, `AuxOf`, `Witnesses`, `ViewAux` | parts are sub-slices; no label twice; clean text | 30s | 31k | F1 |
| `FuzzReviewNamesEveryPart` (adapters/cli) | decoder, `reviewAlerts`, `printReview`, `printSummary`, `printTxView` | every certificate, withdrawal, vote, mint entry and required signer of a displayable body is named; no active runes | 60s | 51k | none |
| `FuzzParseSealedParts` (platform/seal) | `ParseSealed`, `DecodeColdHeader`, `parseColdBlob`, `DecodeOwnerRef`, `DecodeFactors` | one encoding only; factor count bounded | 30s | 292k | none |
| `FuzzDecodeHead` (adapters/sqlitestore) | `decodeHead` | one encoding only | 30s | 166k | none |
| `FuzzReadBounded` (adapters/objstore/s3client) | `readBounded` | bytes and capacity bounded for any stated length | 30s | 69k | none |
| `FuzzKoiosAnswers` (adapters/koios) | 26 read, submit and evaluate calls | returns, for any body and status | 60s | 92k | none |
| `FuzzOgmiosAnswers` (adapters/ogmios) | 17 read, submit and evaluate calls | returns, for any body or result | 30s | 5k | none |
| `FuzzResolveHandle` (adapters/adahandle) | `ResolveHandle` | a record only from a 200 with both members | 31s | 62k | none |
| `FuzzBech32Decode` (domain/chain) | `Bech32Decode`, `ParsePoolBech32` | accepted text is the one encoding | 30s | 220k | none |
| `FuzzParseCOSE` (domain/cose) | `ParseKey`, `ParseSign1`, `VerifyCip8/36/88`, `ParseCalidusID` | key is 32 bytes; parts no larger than the message | 31s | 172k | none |
| `FuzzParsePoolFiles` (domain/pool) | witness, body and key envelopes, transfer file, opcert, counters, descriptor | accepted witness and envelope survive rewriting | 30s | 137k | none |
| `FuzzKeyFiles` (domain/keyfile) | `ParsePlain`, `ParseEncrypted`, `CborHexSpan`, `CheckSymmetricMessage` | accepted is JSON, never both plain and encrypted; no copy of the key | 30s | 310k | none |
| `FuzzParse` (platform/tomlsubset) | `Parse` | a document or an error | 31s | 247k | none |
| `FuzzParseConfig` (adapters/config) | `config.Parse` | returns | 30s | 209k | none |
| `FuzzParseBundle` (domain/transfer) | offline transfer file `Parse` | the written form reads back to itself | 30s | 156k | none |
| `FuzzCheckLimits` (domain/transfer) | the bounds of the transfer file | agrees with a JSON decoder on depth and entries | 46s | 188k | none |
| `FuzzCarriedWitness` (app/airgap) | a witness file attached to the transfer file | "signed" only with a signature that verifies over the transaction shown | 46s | 279k | none |
| `FuzzNothingActiveSurvives` (platform/textsafe) | `Text`, `Quote` | only visible runes; `Quote` is one word | 31s | 86k | none |
| `FuzzCleanAndWrap` (adapters/tui) | `Clean`, `CleanLine`, `wrap`, `wrapUnder`, `wrapWords` | no control or format runes; rows fit; continuation rows are set in | 30s | 60k | none |
| `FuzzPeerText` (adapters/cli) | `printNote`, `preview`, `shown`, `safeText`, `SafeMessage`, `layout` | every note row has the bar; no active runes | 31s | 18k | none |
| `FuzzVerifyAnchor` (adapters/cip100) | `VerifyAnchor` | "verified" only with authors that are all valid and a body that is all covered; otherwise a reason and no title | 60s | 930k | none |
| `FuzzCanonicalBody` (adapters/cip100) | `parse`, `bodyHash` | one statement a line, in order; the order of the fields changes nothing | 40s | 624k | none |

The two `cip100` figures are with `-fuzzminimizetime 10x`: their seeds are large, and
Go otherwise spends its default 60 seconds on making the first interesting input
smaller, so that a run of a minute tests next to nothing.

Targets that existed before (`tools/fuzz.sh` runs them too): strict JSON, STS
answers, binding files and own proofs, wallet-proof statements and COSE keys,
peer proofs, native scripts, layout objects, the state pointer (`wsstate`),
lease records (`objlease`), S3 XML, Vault and KMS answers, the party store,
config backend sections and canonical-encoding agreement. Re-run in this round:
`FuzzParseListPage` (44k), `objlease FuzzDecode` (208k), `wsstate FuzzDecode`
(639k).

## Findings

**F1 (low, fixed).** `TxViewer` compared map keys and set members by their
bytes. A member written again with a longer integer or length head (a
withdrawal, policy, asset name, voter, action, required signer, input or
metadata label) was accepted and shown twice, where a ledger keeps one or
refuses the transaction. Nothing was hidden, but a review could state two
amounts or two votes. Repeats are now compared by value (`cborItem.identity`);
`TestViewRefusesDuplicatesInAnotherEncoding` holds the cases.

A body is not required to be canonical CBOR: it is reviewed, hashed and signed
as the bytes carried, never re-encoded.

## Size caps

Not bounded before the whole input is read (all local files the operator names
or owns; none of them comes from a peer or the bucket unasked):

* the Shelley genesis file (`adapters/genesisfile`), the toolchain manifest,
  `AWS_CA_BUNDLE`, and the upstream-layout and export directory readers.

The offline transfer file comes back from another machine and has bounds
(SPO-Xparty-SEC-585, `domain/transfer/limits.go`): 64 MiB by `stat` and a limited
reader, then nesting, entries and entry sizes in one pass that allocates nothing,
before the document is decoded. The largest legitimate file is a snapshot of
addresses with many UTxOs, so an `address` entry may be as large as the file.

`pool import-key`, info files, witness files, checkpoints and import manifests
check the size by `stat` or a limited reader. Provider bodies are capped (Koios
and Ogmios 32 MiB, handle API 1 MiB, token registry and metadata fetch by their
own limits, the DERP map 8 MiB inside tailcat).

## Not covered

The CLI readers of files as commands (only their parsers are fuzzed), the
SQLite file itself (parsed by the SQLite library), and the age and tunnel
libraries beyond the calls above.
