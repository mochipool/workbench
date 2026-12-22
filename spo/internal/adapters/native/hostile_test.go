package native

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/governance"
)

// goldenEnvelopes are the text envelopes of the golden record with this type.
func goldenEnvelopes(t *testing.T, typ string) map[string][]byte {
	t.Helper()
	b, err := os.ReadFile("testdata/golden/encodings.txt")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, l := range strings.Split(string(b), "\n") {
		at := strings.Index(l, "{")
		if at < 0 {
			continue
		}
		var e struct{ Type, CborHex string }
		env := []byte(strings.ReplaceAll(l[at:], `\n`, " "))
		if json.Unmarshal(env, &e) != nil || e.Type != typ || e.CborHex == "" {
			continue
		}
		raw, err := hex.DecodeString(e.CborHex)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimSpace(l[:at])] = raw
	}
	if len(out) == 0 {
		t.Fatalf("no golden record of the type %q", typ)
	}
	return out
}

// mutations are the encodings a careless or hostile tool could write for raw:
// trailing bytes, every head in a longer form, every array and map with an
// indefinite length, every truncation, and random changes of one to three bytes.
func mutations(raw []byte, rng *rand.Rand) [][]byte {
	out := [][]byte{append(bytes.Clone(raw), 0), append(bytes.Clone(raw), raw...)}
	var heads func(at int) int
	heads = func(at int) int {
		if raw[at] == 0x9f { // a cost model
			for at++; raw[at] != 0xff; {
				at = heads(at)
			}
			return at + 1
		}
		major, arg, n, err := ghead(raw[at:])
		if err != nil {
			panic(err)
		}
		long := append([]byte{major<<5 | 27}, 0, 0, 0, 0, byte(arg>>24), byte(arg>>16), byte(arg>>8), byte(arg))
		if major != 7 && arg < 1<<32 && n < 9 {
			out = append(out, bytes.Join([][]byte{raw[:at], long, raw[at+n:]}, nil))
		}
		end, items := at+n, uint64(0)
		switch major {
		case 2, 3:
			return end + int(arg)
		case 4:
			items = arg
		case 5:
			items = 2 * arg
		case 6:
			items = 1
		}
		for ; items > 0; items-- {
			end = heads(end)
		}
		if major == 4 || major == 5 {
			out = append(out, bytes.Join([][]byte{raw[:at], {major<<5 | 31}, raw[at+n : end], {0xff}, raw[end:]}, nil))
		}
		return end
	}
	heads(0)
	for i := 0; i < len(raw); i += 1 + len(raw)/64 {
		out = append(out, raw[:i])
	}
	for range 200 {
		m := bytes.Clone(raw)
		for range 1 + rng.IntN(3) {
			m[rng.IntN(len(m))] = byte(rng.Uint32())
		}
		out = append(out, m)
	}
	return out
}

// hostile feeds a decoder every mutation of the golden files of one type. What
// it accepts must be written again as the very bytes it was given: then what is
// shown is what is carried. A decoder must not panic on any of them.
func hostile(t *testing.T, typ string, again func(envelope []byte) (cbor []byte, ours bool, err error)) {
	t.Helper()
	rng := rand.New(rand.NewPCG(940, 979))
	tried, accepted, files := 0, 0, 0
	golden := goldenEnvelopes(t, typ)
	for _, name := range slices.Sorted(maps.Keys(golden)) {
		raw := golden[name]
		env := func(b []byte) []byte {
			e, err := textEnvelope(typ, "", hex.EncodeToString(b), "    ")
			if err != nil {
				t.Fatal(err)
			}
			return e
		}
		if _, ours, _ := again(env(raw)); !ours {
			continue // another decoder's certificate
		}
		files++
		if back, _, err := again(env(raw)); err != nil || !bytes.Equal(back, raw) {
			t.Fatalf("%s: the golden file does not pass: %x, %v", name, back, err)
		}
		for _, m := range mutations(raw, rng) {
			tried++
			back, _, err := again(env(m))
			if err != nil {
				continue
			}
			accepted++
			if !bytes.Equal(back, m) {
				t.Fatalf("%s: accepted %x but it is written as %x", name, m, back)
			}
		}
	}
	if files == 0 || accepted == 0 || accepted == tried {
		t.Fatalf("%d files, %d of %d mutations accepted: the test proves nothing", files, accepted, tried)
	}
	t.Logf("%d files, %d of %d mutations accepted, each written back byte for byte", files, accepted, tried)
}

// spec: SPO-Xledger-PRE-940
func TestHostileCertificates(t *testing.T) {
	hostile(t, certEnvelopeType, func(env []byte) ([]byte, bool, error) {
		c, err := Ledger{}.DecodeCertificate(env)
		if err != nil {
			return nil, false, err
		}
		b, err := encodeCertificate(c.Spec)
		return b, true, err
	})
}

// spec: SPO-Xledger-PRE-940
func TestHostilePoolCertificates(t *testing.T) {
	hostile(t, certEnvelopeType, func(env []byte) ([]byte, bool, error) {
		c, err := Ledger{}.DecodePoolCertificate(env)
		if err != nil {
			return nil, false, err
		}
		if c.Retirement != nil {
			b, err := encodePoolRetirement(*c.Retirement)
			return b, true, err
		}
		b, err := encodePoolRegistration(*c.Registration)
		return b, true, err
	})
}

// spec: SPO-Xledger-PRE-940
func TestHostileVotes(t *testing.T) {
	hostile(t, voteEnvelopeType, func(env []byte) ([]byte, bool, error) {
		f, err := Ledger{}.DecodeVoteFile(env)
		if err != nil {
			return nil, false, err
		}
		b, err := encodeVote(f.Vote)
		return b, true, err
	})
}

// The index of an action was cut to 32 bits: 2^32+5 was shown as 5. The ledger
// holds 16 bits.
//
// spec: SPO-Xledger-PRE-941
func TestVoteOnAnActionIndexTheLedgerDoesNotHold(t *testing.T) {
	head := "a1" + "8202" + "581c" + strings.Repeat("11", 28) + "a1" + "825820" + strings.Repeat("22", 32)
	for index, ok := range map[string]bool{"05": true, "19ffff": true, "1a00010000": false, "1b0000000100000005": false} {
		f, err := Ledger{}.DecodeVoteFile(voteEnv(t, head+index+"8201f6"))
		if (err == nil) != ok {
			t.Errorf("index %s: %+v, %v", index, f.Vote.Action, err)
		}
	}
	for name, in := range map[string]string{
		"null voter": "a1f6a1825820" + strings.Repeat("22", 32) + "058201f6", "null action": head[:62] + "a1f68201f6",
		"null actions": head[:62] + "f6", "no voter": "a0", "null": "f6",
	} {
		if _, err := (Ledger{}).DecodeVoteFile(voteEnv(t, in)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func voteEnv(t *testing.T, cborHex string) []byte {
	t.Helper()
	env, err := textEnvelope(voteEnvelopeType, "", cborHex, "    ")
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// spec: SPO-Xledger-PRE-940
func TestHostileActions(t *testing.T) {
	hostile(t, actionEnvelopeType, func(env []byte) ([]byte, bool, error) {
		f, err := Ledger{}.DecodeActionFile(env)
		if err != nil {
			return nil, false, err
		}
		b, err := encodeAction(f.Action)
		return b, true, err
	})
}

// The Conway ledger reads major versions up to 12. A file that names 13 is the
// one for 12 with that byte changed.
//
// spec: SPO-Xledger-PRE-942
func TestHardForkAboveWhatTheLedgerReads(t *testing.T) {
	a := goldenActionCases()["hard-fork-first"]
	a.Version = governance.Version{Major: 12}
	raw, err := encodeAction(a)
	if err != nil {
		t.Fatal(err)
	}
	file := func(b []byte) error {
		env, err := textEnvelope(actionEnvelopeType, "", hex.EncodeToString(b), "    ")
		if err != nil {
			t.Fatal(err)
		}
		_, err = Ledger{}.DecodeActionFile(env)
		return err
	}
	if err := file(raw); err != nil {
		t.Fatal(err)
	}
	version := []byte{0x82, 12, 0}
	if bytes.Count(raw, version) != 1 {
		t.Fatalf("%x", raw)
	}
	if err := file(bytes.Replace(raw, version, []byte{0x82, 13, 0}, 1)); err == nil {
		t.Error("a file for major version 13 was read")
	}
	a.Version.Major = 13
	if _, err := encodeAction(a); err == nil {
		t.Error("an action for major version 13 was built")
	}
}
