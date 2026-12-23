package native

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/common"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/nativescript"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/sharedwallet"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
)

// ADR 0019 keeps a few primitives in the domain, which imports no library:
// bech32 and the text of ids, native scripts, COSE, and the reader of
// operational certificates. These tests hold each of them to Blink Labs'
// implementation in both directions: what we write they read as the same thing,
// and what we accept from hostile input they accept as the same thing. Where they
// accept more, the test names why we refuse it.

func randHash(rng *rand.Rand) (h [28]byte) {
	for i := range h {
		h[i] = byte(rng.Uint32())
	}
	return h
}

// spec: SPO-Xledger-INV-940
func TestBech32AgainstGouroboros(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	refused := 0
	for i := range 300 {
		h := randHash(rng)
		network := uint8(i % 2)
		stake, err := common.NewAddressFromParts(common.AddressTypeNoneKey, network, nil, h[:])
		if err != nil {
			t.Fatal(err)
		}
		if ours, err := chain.KeyStakeAddress(network, h); err != nil || string(ours) != stake.String() {
			t.Fatalf("stake address %s, %v; gouroboros %s", ours, err, stake.String())
		}
		script := nativescript.Script{Kind: nativescript.Sig, Key: h}
		sh := nativescript.Hash(0, script.Encode())
		payment, err := common.NewAddressFromParts(common.AddressTypeScriptNone, network, sh[:], nil)
		if err != nil {
			t.Fatal(err)
		}
		if ours, err := sharedwallet.AddressOf(script, network); err != nil || string(ours) != payment.String() {
			t.Fatalf("script address %s, %v; gouroboros %s", ours, err, payment.String())
		}
		text := stake.String()
		for range 40 { // one to four changed characters, upper case, a cut
			m := []byte(text)
			for range 1 + rng.IntN(4) {
				m[rng.IntN(len(m))] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l1bioQ -"[rng.IntN(39)]
			}
			in := string(m[:len(m)-rng.IntN(2)])
			switch rng.IntN(8) {
			case 0:
				in = strings.ToUpper(text)
			case 1:
				in = strings.ToUpper(text[:3]) + text[3:]
			}
			_, data, ourErr := chain.Bech32Decode(in)
			lib, libErr := common.NewAddress(in)
			if ourErr != nil {
				refused++
			}
			if ourErr == nil {
				if libErr != nil {
					t.Fatalf("%q: we read %x, gouroboros refuses: %v", in, data, libErr)
				}
				if b, err := lib.Bytes(); err != nil || !bytes.Equal(b, data) {
					t.Fatalf("%q: we read %x, gouroboros %x", in, data, b)
				}
			}
			if libErr == nil && ourErr != nil && in != strings.ToUpper(in) {
				t.Fatalf("%q: gouroboros reads it, we refuse: %v", in, ourErr)
			}
		}
	}
	if refused < 1000 {
		t.Fatalf("only %d refusals: the test proves nothing", refused)
	}
}

// spec: SPO-Xledger-INV-940
func TestIDsAgainstGouroboros(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for i := range 300 {
		h := randHash(rng)
		if ours, lib := chain.PoolID(h).Bech32(), common.PoolId(h).String(); ours != lib {
			t.Fatalf("pool id %s, gouroboros %s", ours, lib)
		}
		if back, err := common.NewPoolIdFromBech32(chain.PoolID(h).Bech32()); err != nil || back != common.PoolId(h) {
			t.Fatalf("pool id does not read back: %v", err)
		}
		script := i%2 == 1
		ids, err := governance.DRepIDsOf(governance.Credential{Script: script, Hash: h})
		if err != nil {
			t.Fatal(err)
		}
		d := common.Drep{Type: common.DrepTypeAddrKeyHash, Credential: h[:]}
		if script {
			d.Type = common.DrepTypeScriptHash
		}
		if ids.CIP129 != d.String() {
			t.Fatalf("DRep id %s, gouroboros %s", ids.CIP129, d.String())
		}
		var tx [32]byte
		copy(tx[:], h[:])
		act := governance.ActionID{TxID: tx, Index: uint32(rng.IntN(256))}
		lib := common.GovActionId{TransactionId: tx, GovActionIdx: act.Index}
		if ours, err := act.CIP129(); err != nil || ours != lib.String() {
			t.Fatalf("action id %s, %v; gouroboros %s", ours, err, lib.String())
		}
		a := chain.AssetID{Policy: h, Name: tx[:rng.IntN(33)]}
		if ours, lib := chain.AssetFingerprint(a), common.NewAssetFingerprint(a.Policy[:], a.Name).String(); ours != lib {
			t.Fatalf("asset fingerprint %s, gouroboros %s", ours, lib)
		}
	}
}

func randScript(rng *rand.Rand, depth int) nativescript.Script {
	k := nativescript.Kind(rng.IntN(6))
	if depth == 0 && k >= nativescript.All && k <= nativescript.AtLeast {
		k = nativescript.Sig
	}
	s := nativescript.Script{Kind: k}
	switch k {
	case nativescript.Sig:
		s.Key = randHash(rng)
	case nativescript.After, nativescript.Before:
		s.Slot = rng.Uint64() >> rng.IntN(64)
	default:
		for range rng.IntN(5) {
			s.Subs = append(s.Subs, randScript(rng, depth-1))
		}
		if k == nativescript.AtLeast {
			s.Required = uint64(rng.IntN(len(s.Subs) + 1))
		}
	}
	return s
}

// spec: SPO-Xledger-INV-940
func TestNativeScriptsAgainstGouroboros(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	both, stricter := 0, 0
	for range 250 {
		raw := randScript(rng, 4).Encode()
		for i, m := range append([][]byte{raw}, mutations(raw, rng)...) {
			ours, ourErr := nativescript.Parse(m)
			var lib common.NativeScript
			_, libErr := cbor.DecodeExact(m, &lib)
			if i == 0 && (ourErr != nil || libErr != nil) {
				t.Fatalf("%x: ours %v, gouroboros %v", m, ourErr, libErr)
			}
			switch {
			case ourErr == nil && libErr != nil:
				t.Fatalf("%x: we accept it, gouroboros refuses: %v", m, libErr)
			case ourErr == nil:
				both++
				if h := nativescript.Hash(0, m); common.ScriptHash(h) != lib.Hash() {
					t.Fatalf("%x: hash %x, gouroboros %x", m, h, lib.Hash())
				}
				signed := map[nativescript.KeyHash]bool{}
				keys := map[common.Blake2b224]bool{}
				for j, k := range ours.Keys() {
					if j%2 == 0 && !signed[k] {
						signed[k] = true
						keys[common.Blake2b224(k)] = true
					}
				}
				slot := rng.Uint64() >> (1 + rng.IntN(63))
				if o, l := ours.Satisfied(slot, signed), lib.Evaluate(slot, slot, slot+1, keys); o != l {
					t.Fatalf("%x at %d: satisfied %v, gouroboros %v", m, slot, o, l)
				}
			case libErr == nil:
				// Their reader takes longer heads and indefinite lengths, as the
				// ledger does, and a tag or a simple value for an integer, which the
				// ledger does not (docs/development/blinklabs-upstream.md); and a negative number of
				// required scripts, which is valid and always satisfied. We refuse them all:
				// we write the script again from what we read, and the hash is over
				// the bytes.
				stricter++
				if isCanonical(m) && len(m) <= 16384 {
					t.Fatalf("%x: a canonical script is refused: %v", m, ourErr)
				}
			}
		}
	}
	if both == 0 || stricter == 0 {
		t.Fatalf("%d read by both, %d by gouroboros only", both, stricter)
	}
	t.Logf("%d scripts read by both alike, %d by gouroboros only", both, stricter)
}

// spec: SPO-Xledger-INV-940
func TestCOSEAgainstBursa(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	pub := key.Public().(ed25519.PublicKey)
	h := cose.Blake2b224(pub)
	sign := func(b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }
	for _, hdr := range []byte{0x60, 0x61, 0xe0, 0xe1} {
		addr := append([]byte{hdr}, h[:]...)
		for _, n := range []int{0, 1, 23, 24, 300} {
			payload := bytes.Repeat([]byte{'x'}, n)
			// Theirs, read by us.
			sigHex, keyHex, err := bursa.SignDataWith(addr, payload, pub, sign)
			if err != nil {
				t.Fatal(err)
			}
			sig, _ := hex.DecodeString(sigHex)
			ck, _ := hex.DecodeString(keyHex)
			if _, err := cose.VerifyCip8(sig, ck, payload, true); err != nil {
				t.Errorf("bursa's signature of %d bytes: %v", n, err)
			}
			// Ours, read by them, and the same bytes for the form both write.
			for _, hashed := range []bool{false, true} {
				p, prot := cose.PayloadFor(payload, hashed), cose.ProtectedHeader(addr)
				s := cose.Sign1{Protected: prot, Hashed: hashed, Payload: p, Signature: ed25519.Sign(key, cose.SigStructure(prot, p))}
				ours := s.Encode()
				if !hashed && !bytes.Equal(ours, sig) {
					t.Errorf("sign1 %x, bursa %x", ours, sig)
				}
				ok, err := bursa.VerifyData(hex.EncodeToString(ours), hex.EncodeToString(cose.EncodeKey(pub)), payload)
				// With hashed, our payload field is the hash of the data, as
				// cardano-signer writes it (spo/test/parity). bursa expects the
				// whole data there and hashes it, so it cannot verify such a
				// message. When this changes, revisit "keep ours" in ADR 0019.
				if err != nil || ok == hashed {
					t.Errorf("our signature (hashed %v, %d bytes): %v, %v", hashed, n, ok, err)
				}
				if hashed {
					continue
				}
				for _, m := range mutations(ours, rng) {
					if _, err := cose.VerifyCip8(m, cose.EncodeKey(pub), payload, true); err != nil {
						continue
					}
					if ok, err := bursa.VerifyData(hex.EncodeToString(m), hex.EncodeToString(cose.EncodeKey(pub)), payload); err != nil || !ok {
						t.Errorf("%x: we accept it, bursa does not: %v", m, err)
					}
				}
			}
		}
	}
}

// spec: SPO-Xledger-INV-940
func TestOpCertAgainstBursa(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 10))
	both, stricter := 0, 0
	for _, n := range goldenInts {
		oc, err := bursa.CreateOperationalCertificate(bytes.Repeat([]byte{3}, 32), n, n/3, bytes.Repeat([]byte{4}, 32))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := encodeOpCert(oc)
		if err != nil {
			t.Fatal(err)
		}
		for i, m := range append([][]byte{raw}, mutations(raw, rng)...) {
			env := keyfile.MarshalEnvelope(keyfile.Envelope{Type: pool.TypeOpCert, CborHex: hex.EncodeToString(m)})
			ours, ourErr := pool.ParseOpCert(env)
			lib, libErr := bursa.DecodeOpCert(m)
			if i == 0 && (ourErr != nil || libErr != nil) {
				t.Fatalf("%x: ours %v, bursa %v", m, ourErr, libErr)
			}
			switch {
			case ourErr == nil && libErr != nil:
				t.Fatalf("%x: we accept it, bursa refuses: %v", m, libErr)
			case ourErr == nil:
				both++
				if ours.Counter != lib.IssueNumber || ours.KesPeriod != lib.KESPeriod || !bytes.Equal(ours.ColdVKey[:], lib.ColdVKey) || !bytes.Equal(ours.KesVKey[:], lib.KESVKey) {
					t.Fatalf("%x: we read %+v, bursa %+v", m, ours, lib)
				}
			case libErr == nil:
				stricter++
			}
		}
	}
	t.Logf("%d certificates read by both alike, %d by bursa only", both, stricter)
}

// The content and the hash of a .plutus file, which the domain reads.
//
// spec: SPO-Xledger-INV-940
func TestPlutusScriptFileAgainstGouroboros(t *testing.T) {
	r := rand.New(rand.NewPCG(80, 7))
	same, refused := 0, 0
	for range 3000 {
		flat := make([]byte, r.IntN(400))
		for i := range flat {
			flat[i] = byte(r.Uint32())
		}
		inner := cborBytes(nil, flat)
		file := cborBytes(nil, inner)
		if r.IntN(2) == 0 {
			file[r.IntN(min(len(file), 8))] ^= 1 << r.IntN(8)
		}
		ours, err := txbuild.ParseScriptFile(fmt.Appendf(nil, `{"type":"PlutusScriptV3","cborHex":"%x"}`, file))
		if err != nil {
			refused++
			continue
		}
		var lib common.PlutusV3Script
		if n, err := cbor.Decode(file, &lib); err != nil || n != len(file) {
			t.Fatalf("%x: we read it, gouroboros: %d, %v", file, n, err)
		}
		if !bytes.Equal(ours.Bytes, lib) || ours.Hash != [28]byte(lib.Hash()) {
			t.Fatalf("%x: we read %x, gouroboros %x", file, ours.Bytes, []byte(lib))
		}
		same++
	}
	if same < 1000 || refused < 100 {
		t.Errorf("%d read, %d refused", same, refused)
	}
}

// isCanonical reports definite lengths, shortest heads and no tag,
// simple value or negative number throughout.
func isCanonical(b []byte) bool {
	d, err := definite(b)
	if err != nil || !bytes.Equal(d, b) {
		return false
	}
	for len(b) > 0 {
		major, arg, n, err := ghead(b)
		if err != nil || major == 1 || major > 5 || len(cborHead(nil, major, arg)) != n {
			return false
		}
		if major == 2 || major == 3 {
			n += int(arg)
		}
		b = b[n:]
	}
	return true
}
