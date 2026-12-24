# Upstream reports for Blink Labs

**Nothing here has been sent, filed or shared anywhere.** These are findings about `github.com/blinklabs-io/gouroboros` and `github.com/blinklabs-io/bursa`. They contain no detail of this project. The owner sends what is to be sent ([owner decisions](./owner-decisions.md)); issue #31 tracks it.

None is a memory-safety problem and no panic was found.

## Where each stands (2026-12-24)

Each reproduction below was run in a virtual machine against the versions this repository builds with (gouroboros v0.227.3, bursa v0.32.0), against the newest release (gouroboros v0.229.0; bursa v0.32.0 is the newest) and against `main` (gouroboros `ffff016ab1`, 2026-12-24; bursa `2cb9ab36a2`, 2026-12-23). The results were the same on all of them. Neither tracker has an issue or a pull request about any of the four; the nearest are gouroboros [#2455](https://github.com/blinklabs-io/gouroboros/issues/2455) (which constructors an era allows, closed) and bursa [#1202](https://github.com/blinklabs-io/bursa/issues/1202) (an unsigned `hashed` header changed what a signature covered, closed), which are different faults.

| Report | In upstream's code now | Left to send |
| --- | --- | --- |
| B1 gouroboros: integers of a native script as simple values or inside a tag | **Present** (run) | [One issue](#b1-issue-for-gouroboros) |
| B2 bursa: a hashed CIP-8 message as other signers write it does not verify | **Present** (run) | [One issue](#b2-issue-for-bursa) |
| B3 bursa: `DecodeOpCert` reads non-canonical encodings | **Present** (run) | With B4, [one issue](#b3-and-b4-issue-for-bursa) |
| B4 bursa: no exported encoder for an operational certificate | **Present** (source) | With B3 |

**To walk through each one:** [upstream-proofs](./upstream-proofs/README.md) has the commands, the versions and the output of every step, and the two proofs on preprod: for B1 the transactions the network refused and the ones it accepted (ids and bytes), for B3 and B4 the certificate of a pool registered there. The transaction ids are left out of the bodies below; they lead to the wallet that paid for the test, so add them only if that is wanted.

**A fix for each, ready to review:** each change is written to upstream's own rules on a branch of the owner's fork, and an issue in the fork holds the problem, the steps to reproduce it with versions and output, the checks that were run and the text for a pull request. Nothing has been sent upstream: the owner reviews and opens the pull requests.

| Report | Branch (commit) | Review page |
| --- | --- | --- |
| B1 | [`fix/native-script-integer-fields`](https://github.com/rezarajan/gouroboros/tree/fix/native-script-integer-fields) (`58a2cdc3`) | [gouroboros fork, issue 1](https://github.com/rezarajan/gouroboros/issues/1) |
| B2 | [`fix/verify-hashed-payload-as-hash`](https://github.com/rezarajan/bursa/tree/fix/verify-hashed-payload-as-hash) (`7860e44`) | [bursa fork, issue 1](https://github.com/rezarajan/bursa/issues/1) |
| B3 and B4 | [`feat/export-opcert-encoder`](https://github.com/rezarajan/bursa/tree/feat/export-opcert-encoder) (`d126b64`) | [bursa fork, issue 2](https://github.com/rezarajan/bursa/issues/2) |

The fork pages name no project and no wallet. Their reproduction for B1 uses a made-up transaction, so the preprod transaction ids of the earlier proof are not in them. Keep links to the fork out of issues, comments and commit messages of this repository: GitHub would show a back-reference with this repository's name on the fork's page. Links in files such as this one leave no trace there.

Both repositories take private vulnerability reports. None of these needs that way: B1 and B3 are a decoder that is more lenient than the ledger, B2 is two programs that do not understand each other, B4 is a request.

## B1: issue for gouroboros

**Title:** `common.NativeScript` decodes integers written as simple values or inside a tag

**Body:**

> `common.NativeScript` takes the script type and the slot of `invalid_before` and `invalid_hereafter` from any CBOR item that the underlying decoder turns into an unsigned integer. That includes an unassigned simple value and an integer inside a tag: `cbor.Decode([]byte{0xe5}, &u)` with `var u uint64` gives 5 and no error. The threshold of n-of-k is checked ("native script n-of-k threshold must be an integer"); the type and the slots are not.
>
> `cbor.DecodeExact(raw, &script)` returns no error for:
>
> | Bytes | Form |
> | --- | --- |
> | `82 e0 581c 00…00` (28 zero bytes) | `[simple(0), h'00…00']`: the type 0 as simple value 0 |
> | `82 04 e5` | `[4, simple(5)]`: the slot 5 as simple value 5 |
> | `82 04 d90100 18fa` | `[4, 256(250)]`: the slot 250 inside tag 256 |
>
> Same result on v0.227.3, v0.229.0 and `main` at `ffff016ab1`.
>
> Why it matters: a program that decodes a script it was given and shows it to a person shows a script that the network does not accept in that encoding, and the script hash is over the original bytes.
>
> What a node says: I put each of the three into the witness set of a transaction that mints one token under it and submitted that to preprod through a public submit endpoint (2026-12-24). `conway.NewConwayTransactionFromCbor` reads each transaction without an error. The network refuses each while it reads it (`TxCmdTxReadError`), with `DeserialiseFailure 270 "expected word"` (303 for the first), which is the offset of the simple value or of the tag. The same three transactions with the integer written as an integer were accepted and are in blocks. The ledger's decoders for these fields are `decodeWord` and `decodeInt`, which take an integer and neither a simple value nor a tag.
>
> Suggestion: require major type 0 for the type and the slots, as is done for the threshold, or have the decoder refuse simple values and tags where an integer is asked for.

<details><summary>Reproduction (a Go test)</summary>

```go
package repro

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/common"
)

func TestNativeScriptIntegerForms(t *testing.T) {
	zeros := bytes.Repeat([]byte{0}, 28)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"control: [0, h'00..00']", append([]byte{0x82, 0x00, 0x58, 0x1c}, zeros...)},
		{"type 0 as simple value 0: [simple(0), h'00..00']", append([]byte{0x82, 0xe0, 0x58, 0x1c}, zeros...)},
		{"control: [4, 5]", []byte{0x82, 0x04, 0x05}},
		{"slot 5 as simple value 5: [4, simple(5)]", []byte{0x82, 0x04, 0xe5}},
		{"slot 250 inside tag 256: [4, 256(250)]", []byte{0x82, 0x04, 0xd9, 0x01, 0x00, 0x18, 0xfa}},
	}
	for _, c := range cases {
		var s common.NativeScript
		_, err := cbor.DecodeExact(c.raw, &s)
		t.Logf("%-52s %s -> err = %v", c.name, hex.EncodeToString(c.raw[:min(len(c.raw), 8)]), err)
	}
	var u uint64
	_, err := cbor.Decode([]byte{0xe5}, &u)
	t.Logf("cbor.Decode(e5) into uint64: value %d, err = %v", u, err)
}
```

Output at `ffff016ab1`:

```
control: [0, h'00..00']                              8200581c00000000 -> err = <nil>
type 0 as simple value 0: [simple(0), h'00..00']     82e0581c00000000 -> err = <nil>
control: [4, 5]                                      820405 -> err = <nil>
slot 5 as simple value 5: [4, simple(5)]             8204e5 -> err = <nil>
slot 250 inside tag 256: [4, 256(250)]               8204d9010018fa -> err = <nil>
cbor.Decode(e5) into uint64: value 5, err = <nil>
```

</details>

## B2: issue for bursa

**Title:** `VerifyData` does not verify a CIP-8 message with `hashed: true` whose payload is the hash

**Body:**

> With `"hashed": true`, a CIP-8 signer signs a `Sig_structure` that holds the blake2b-224 hash of the message. CIP-8 does not say what the payload field of the COSE_Sign1 holds then, and signers differ: bursa's hardware-wallet path (`ui/web/src/hw/cose.ts`) writes the message there, `cardano-signer sign --cip8 --hashed` (1.35.0) writes the hash.
>
> `VerifyDataWithAddress` reads `hashed`, but treats the payload field as the whole message and hashes it before it builds the `Sig_structure` (`payloadToVerify`). For a message with the hash in the field it therefore verifies against the hash of the hash, and it compares the payload field with the expected message before that. No argument makes such a message verify:
>
> | `expectedPayload` | Result |
> | --- | --- |
> | the message | `false, nil` (the payload field is not the message) |
> | its hash | `false, nil` (hash of the hash) |
> | nil | `false, nil` (hash of the hash) |
>
> `SignData` in Go always writes `"hashed": false`, and the hardware-wallet path writes the form the verifier expects, so bursa agrees with itself.
>
> Same result on v0.32.0 and `main` at `2cb9ab36a2`.
>
> Suggestion: with `hashed` true, read the payload field both ways. When it equals `expectedPayload`, check the signature over its hash, as today. When it is 28 bytes and equals blake2b-224 of `expectedPayload`, check the signature over the field as it is. `expectedPayload` stays the message in both.

An earlier draft of this report said that CIP-8 defines the hash-in-the-field form and proposed to switch to it. That was wrong on both counts and would have broken the signatures bursa's own hardware-wallet path writes (`TestVerifyData_HashedPayload` asserts that form).

<details><summary>Reproduction (a Go test)</summary>

```go
package repro

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"testing"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/cbor"
	"golang.org/x/crypto/blake2b"
)

func blake224(b []byte) []byte {
	h, _ := blake2b.New(28, nil)
	h.Write(b)
	return h.Sum(nil)
}

func TestVerifyHashedMessage(t *testing.T) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	pub := priv.Public().(ed25519.PublicKey)
	addr := append([]byte{0x61}, blake224(pub)...)
	msg := []byte("the message")
	sign := func(b []byte) ([]byte, error) { return ed25519.Sign(priv, b), nil }

	// control: bursa's own message, not hashed
	sigHex, keyHex, err := bursa.SignDataWith(addr, msg, pub, sign)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := bursa.VerifyData(sigHex, keyHex, msg)
	t.Logf("control, hashed=false, written by SignDataWith: ok = %v, err = %v", ok, err)

	// the same key and address, hashed
	enc := func(v any) []byte {
		b, err := cbor.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	protected := enc(map[any]any{int64(1): int64(-8), "address": addr})
	hash := blake224(msg)
	sig := ed25519.Sign(priv, enc([]any{"Signature1", protected, []byte{}, hash}))
	hashed := hex.EncodeToString(enc([]any{protected, map[any]any{"hashed": true}, hash, sig}))

	for _, c := range []struct {
		name     string
		expected []byte
	}{
		{"expected = the message", msg},
		{"expected = its hash", hash},
		{"expected = nil", nil},
	} {
		ok, err := bursa.VerifyData(hashed, keyHex, c.expected)
		t.Logf("hashed=true, %-24s ok = %v, err = %v", c.name+":", ok, err)
	}
}
```

Output at `2cb9ab36a2`:

```
control, hashed=false, written by SignDataWith: ok = true, err = <nil>
hashed=true, expected = the message:  ok = false, err = <nil>
hashed=true, expected = its hash:     ok = false, err = <nil>
hashed=true, expected = nil:          ok = false, err = <nil>
```

</details>

## B3 and B4: issue for bursa

**Title:** Operational certificates: export the encoder, and say that `DecodeOpCert` is lenient

**Body:**

> Two small things about operational certificates for callers of the library.
>
> 1. `CreateOperationalCertificate` returns the parts, and `DecodeOpCert` reads the CBOR, but the function that writes it, `encodeOpCertCBOR`, is in `internal/cli`. A caller of the library writes the nested array itself. An exported `Encode` next to `DecodeOpCert` would save that and keep the two in step.
> 2. `DecodeOpCert` reads integers in a longer form than needed (the counter 5 as `18 05`, the period 10 as `19 00 0a`) and indefinite-length arrays, outer and inner. That may be meant; I have not checked what `cardano-node` or `cardano-cli` does with such a file. With the certificate of a pool registered on preprod, the five encodings are five different files, `DecodeOpCert` returns the same parts for each, and the cold key's signature is valid for each, since it covers the parts and not the bytes. A caller that shows the certificate and passes the original bytes on is not affected; one that decodes, encodes again and compares, or that takes two files with the same content for the same bytes, is. A sentence in the documentation, or a strict variant, would settle it.
>
> Seen on v0.32.0 and `main` at `2cb9ab36a2`.

<details><summary>Reproduction of the second point (a Go test)</summary>

```go
package repro

import (
	"bytes"
	"testing"

	"github.com/blinklabs-io/bursa"
)

func TestOpCertNonCanonical(t *testing.T) {
	kes, sig, cold := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 64), bytes.Repeat([]byte{5}, 32)
	b := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	bstr := func(x []byte) []byte { return append([]byte{0x58, byte(len(x))}, x...) }
	cases := []struct {
		name string
		raw  []byte
	}{
		{"canonical", b([]byte{0x82, 0x84}, bstr(kes), []byte{0x05, 0x0a}, bstr(sig), bstr(cold))},
		{"counter 5 as 18 05", b([]byte{0x82, 0x84}, bstr(kes), []byte{0x18, 0x05, 0x0a}, bstr(sig), bstr(cold))},
		{"period 10 as 19 00 0a", b([]byte{0x82, 0x84}, bstr(kes), []byte{0x05, 0x19, 0x00, 0x0a}, bstr(sig), bstr(cold))},
		{"indefinite outer array", b([]byte{0x9f, 0x84}, bstr(kes), []byte{0x05, 0x0a}, bstr(sig), bstr(cold), []byte{0xff})},
		{"indefinite inner array", b([]byte{0x82, 0x9f}, bstr(kes), []byte{0x05, 0x0a}, bstr(sig), []byte{0xff}, bstr(cold))},
	}
	for _, c := range cases {
		d, err := bursa.DecodeOpCert(c.raw)
		if err == nil {
			t.Logf("%-24s accepted: counter %d, period %d", c.name, d.IssueNumber, d.KESPeriod)
		} else {
			t.Logf("%-24s refused: %v", c.name, err)
		}
	}
}
```

Output at `2cb9ab36a2`:

```
canonical                accepted: counter 5, period 10
counter 5 as 18 05       accepted: counter 5, period 10
period 10 as 19 00 0a    accepted: counter 5, period 10
indefinite outer array   accepted: counter 5, period 10
indefinite inner array   accepted: counter 5, period 10
```

</details>

## What `spo` does meanwhile

* B1: the domain reads native scripts with its own strict reader; a differential test runs both readers over mutated scripts and counts what only gouroboros accepts (`spo/internal/adapters/native/differential_test.go`).
* B2: the COSE structures are written and verified by `domain/cose`, and compared with `cardano-signer` in `spo/test/parity`. `bursa.SignData` is not used.
* B3, B4: an operational certificate is read by the strict reader of `domain/pool`, and written by four lines in `spo/internal/adapters/native/opcert.go`.
