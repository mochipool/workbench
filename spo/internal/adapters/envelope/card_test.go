package envelope

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// A link card is untrusted input: it is bounded, parsed strictly and signed by
// the identity it carries, and a card of version 1 is still read.
//
// spec: SPO-Xpeerlink-INV-207, SPO-Xpeerlink-IF-202
func TestLinkCardFilesAreUntrustedInput(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	p, err := Generate("alice", nil, now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Destroy()
	doc, err := EncodeDocument(p)
	if err != nil {
		t.Fatal(err)
	}
	card := func(body map[string]any) []byte {
		b, _ := json.Marshal(body)
		sig, err := (&Local{p: p}).SignCard(b)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(map[string]any{"spoLinkCard": 2, "identity": doc, "body": b, "sig": sig[:]})
		return out
	}
	stake := func(names ...string) []any {
		var out []any
		for _, n := range names {
			out = append(out, map[string]any{"name": n, "key": []byte("k")})
		}
		return out
	}
	read := func(b []byte) error {
		_, err := peerlink.ReadCard(Kit{}, b, now)
		return err
	}
	if err := read(card(map[string]any{"created": now.Unix(), "stake": stake("owner-1")})); err != nil {
		t.Fatal(err)
	}
	old, _ := json.Marshal(map[string]any{"spoLinkCard": 1, "identity": doc, "card": []byte("sealed")})
	if c, err := peerlink.ReadCard(Kit{}, old, now); err != nil || !c.Sealed() {
		t.Fatalf("a card of version 1: %v", err)
	}
	for name, body := range map[string]map[string]any{
		"an escape sequence in a name": {"created": now.Unix(), "stake": stake("a\x1b[2J")},
		"a path as a name":             {"created": now.Unix(), "stake": stake("../x")},
		"a name twice":                 {"created": now.Unix(), "stake": stake("a", "a")},
		"nine keys":                    {"created": now.Unix(), "stake": stake("a", "b", "c", "d", "e", "f", "g", "h", "i")},
		"an unknown field":             {"created": now.Unix(), "note": "x"},
		"a long address":               {"created": now.Unix(), "address": strings.Repeat("a", party.MaxAddressBytes+1)},
		"a large proof":                {"created": now.Unix(), "proof": make([]byte, 4096)},
		"an old date":                  {"created": now.Add(-party.MaxCardLifetime - time.Hour).Unix()},
		"a future date":                {"created": now.Add(party.ClockSkew + time.Hour).Unix()},
		"an envelope it does not have": {"created": now.Unix(), "sealed": "00"},
	} {
		if err := read(card(body)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	good := card(map[string]any{"created": now.Unix()})
	var f map[string]any
	if err := json.Unmarshal(good, &f); err != nil {
		t.Fatal(err)
	}
	f["card"] = []byte("an envelope put in on the way")
	added, _ := json.Marshal(f)
	if err := read(added); !errors.Is(err, party.ErrCardSignature) {
		t.Errorf("an added envelope: %v", err)
	}
	for name, b := range map[string][]byte{
		"too large":       append(good, make([]byte, peerlink.MaxCardFile)...),
		"another version": []byte(strings.Replace(string(good), `"spoLinkCard":2`, `"spoLinkCard":3`, 1)),
		"a key twice":     []byte(strings.Replace(string(good), `"spoLinkCard":2`, `"spoLinkCard":2,"spoLinkCard":2`, 1)),
		"a document":      doc,
	} {
		if err := read(b); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// A card says how long it is good; dates that cannot be, and an access card that is
// sealed to nobody, are refused whoever signed them.
//
// spec: SPO-Xpeerlink-INV-210, SPO-Xpeerlink-OUT-211
func TestTheDatesOfACard(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	p, err := Generate("alice", nil, now, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Destroy()
	doc, err := EncodeDocument(p)
	if err != nil {
		t.Fatal(err)
	}
	at := func(d time.Duration) int64 { return now.Add(d).Unix() }
	const day = 24 * time.Hour
	for name, c := range map[string]struct {
		body   map[string]any
		sealed bool
		want   error
	}{
		"a picture half a year on":    {map[string]any{"created": at(-180 * day), "validUntil": at(185 * day)}, false, nil},
		"a picture after its year":    {map[string]any{"created": at(-366 * day), "validUntil": at(-day)}, false, peerlink.ErrCardOver},
		"a plain card after 8 days":   {map[string]any{"created": at(-8 * day)}, false, peerlink.ErrCardExpired},
		"longer than a year":          {map[string]any{"created": at(0), "validUntil": at(400 * day)}, false, peerlink.ErrNotCard},
		"over before it began":        {map[string]any{"created": at(0), "validUntil": at(-day)}, false, peerlink.ErrNotCard},
		"made in the future":          {map[string]any{"created": at(day), "validUntil": at(9 * day)}, false, peerlink.ErrCardExpired},
		"an access card":              {map[string]any{"created": at(0), "validUntil": at(time.Hour), "accessUntil": at(time.Hour)}, true, nil},
		"an access card that is over": {map[string]any{"created": at(-2 * time.Hour), "validUntil": at(-time.Hour), "accessUntil": at(-time.Hour)}, true, peerlink.ErrCardOver},
		"access that is not sealed":   {map[string]any{"created": at(0), "validUntil": at(time.Hour), "accessUntil": at(time.Hour)}, false, peerlink.ErrNotCard},
		"access longer than its card": {map[string]any{"created": at(0), "validUntil": at(time.Hour), "accessUntil": at(day)}, true, peerlink.ErrNotCard},
	} {
		file := map[string]any{"spoLinkCard": 2, "identity": doc}
		if c.sealed {
			env := []byte("sealed")
			sum := sha256.Sum256(env)
			file["card"], c.body["sealed"] = env, hex.EncodeToString(sum[:])
		}
		b, _ := json.Marshal(c.body)
		sig, err := (&Local{p: p}).SignCard(b)
		if err != nil {
			t.Fatal(err)
		}
		file["body"], file["sig"] = b, sig[:]
		raw, _ := json.Marshal(file)
		if _, err := peerlink.ReadCard(Kit{}, raw, now); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}
