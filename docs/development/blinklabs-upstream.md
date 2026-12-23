# Upstream reports for Blink Labs: drafts

**These are drafts. None has been sent, filed or shared anywhere.** They describe `github.com/blinklabs-io/gouroboros` v0.227.3 and `github.com/blinklabs-io/bursa` v0.32.0, as run on 2026-12-22. Check each against the current version before filing. They contain no detail of this project.

None is a memory-safety problem and no panic was found.

## B1. gouroboros: a native script decodes from forms the ledger refuses

**Description.** `common.NativeScript` decodes an integer written as an unassigned simple value or inside a CBOR tag. The count of `atLeast` is checked ("threshold must be an integer"); the script type and the slots of `before` and `after` are not. The underlying decoder does it for any integer: `cbor.Decode([]byte{0xe5}, &u)` with `var u uint64` gives 5.

**Reproduction.** `cbor.DecodeExact(raw, &script)` returns no error for:

| Bytes | Form |
| --- | --- |
| `82 e0 581c 00…00` (28 zero bytes) | the type `0` as simple value 0 |
| `82 04 e5` | the slot 5 as simple value 5 |
| `82 04 d90100 18fa` | the slot 250 inside tag 256 |

**Effect.** A program that decodes a script from another party and shows it can show something that no node accepts. The hash is over the original bytes, so it is not the hash of the script shown.

**Suggested fix.** Require major type 0 for the type and the slots, as is done for the count; or set the decoder to refuse simple values for integers.

**Not checked:** the ledger's refusal was read from its decoder's use of `decodeWord` and `decodeInt`, not run against a node.

## B2. bursa: `VerifyData` cannot verify a hashed CIP-8 message

**Description.** CIP-8 allows the payload to be the blake2b-224 hash of the message, with `"hashed": true` in the unprotected header. Tools write such messages with the hash as the embedded payload. `VerifyData` expects the full message to be embedded, and refuses them. `SignData` always writes `"hashed": false`, so the pair is consistent with itself but not with other signers.

**Suggested fix.** When `hashed` is true, compare the embedded payload with the hash of the message the caller expects, and give `SignData` an option to hash.

## B3. bursa: `DecodeOpCert` accepts non-canonical encodings

**Description.** Integers in a longer form than needed and indefinite-length arrays are read. A caller that shows the certificate and passes the original bytes on is not affected; one that compares files by bytes is. This may be intended, as the ledger accepts them too.

**Suggested fix.** Say so in the documentation, or offer a strict variant.

## B4. bursa: no encoder for an operational certificate

`CreateOperationalCertificate` returns the parts. An `Encode` next to `DecodeOpCert` would save each caller from writing the nested array. A request, not a defect.
