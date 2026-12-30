package pool

import (
	"errors"
	"strings"
	"testing"
)

// Only a KES verification key in its exact form is taken; a signing key is refused
// without a word of it.
//
// spec: SPO-Xcustody-PRE-036
func TestParseKesVKey(t *testing.T) {
	key := strings.Repeat("ab", 32)
	env := func(typ, hex string) string {
		return `{"type":"` + typ + `","description":"KES Verification Key","cborHex":"` + hex + `"}`
	}
	k, err := ParseKesVKey([]byte(env(TypeKesVKey, "5820"+key)))
	if err != nil || len(k) != 32 || k[0] != 0xab {
		t.Fatalf("%x %v", k, err)
	}
	if again, err := ParseKesVKey(KesVKeyEnvelope(k)); err != nil || string(again) != string(k) {
		t.Errorf("the envelope written is not read back: %v", err)
	}
	for name, c := range map[string]struct {
		file string
		want error
	}{
		"a KES signing key":            {env("KesSigningKey_ed25519_kes_2^6", "590260"+strings.Repeat("ab", 608)), ErrKesSigningKeyGiven},
		"a cold signing key":           {env("StakePoolSigningKey_ed25519", "5820"+key), ErrKesSigningKeyGiven},
		"a signing key with a comment": {`{"type":"KesSigningKey_ed25519_kes_2^6","description":"","cborHex":"","note":"x"}`, ErrKesSigningKeyGiven},
		"a cold verification key":      {env("StakePoolVerificationKey_ed25519", "5820"+key), ErrNotKesVKey},
		"another KES depth":            {env("KesVerificationKey_ed25519_kes_2^7", "5820"+key), ErrNotKesVKey},
		"a short key":                  {env(TypeKesVKey, "581f"+key[2:]), ErrNotKesVKey},
		"a long key":                   {env(TypeKesVKey, "5820"+key+"00"), ErrNotKesVKey},
		"two types":                    {`{"type":"KesSigningKey_ed25519_kes_2^6","type":"` + TypeKesVKey + `","description":"","cborHex":"5820` + key + `"}`, ErrNotKesVKey},
		"one more member":              {`{"type":"` + TypeKesVKey + `","description":"","cborHex":"5820` + key + `","x":1}`, ErrNotKesVKey},
		"trailing text":                {env(TypeKesVKey, "5820"+key) + "{}", ErrNotKesVKey},
		"no JSON":                      {"5820" + key, ErrNotKesVKey},
		"nothing":                      {"", ErrNotKesVKey},
		"a large file":                 {env(TypeKesVKey, "5820"+key) + strings.Repeat(" ", MaxKesVKeyFile), ErrNotKesVKey},
	} {
		_, err := ParseKesVKey([]byte(c.file))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "abab") {
			t.Errorf("%s: the refusal shows the file: %v", name, err)
		}
	}
}

// A key made elsewhere takes the next free number and leaves the counters as a
// generated and certified key does.
//
// spec: SPO-Xcustody-IF-020
func TestIssueElsewhere(t *testing.T) {
	n := func(i int) *int { return &i }
	for _, c := range []struct {
		cur, next *int
		number    int
		passed    *int
	}{
		{nil, nil, 0, nil},      // no KES key yet
		{n(2), n(3), 3, nil},    // the newest key has its certificate
		{n(2), nil, 3, nil},     // no next counter stored
		{n(2), n(2), 3, n(2)},   // key 002 waits
		{n(0), n(0), 1, n(0)},   // the first key waits
		{n(17), n(18), 18, nil}, // an imported pool
	} {
		s, num, passed := NewKesState(c.cur, c.next).IssueElsewhere()
		cur, ok := s.Current()
		if num != c.number || !ok || cur != c.number || s.NextNumber() != c.number+1 {
			t.Errorf("%+v: number %d, then current %d next %d", c, num, cur, s.NextNumber())
		}
		if (passed == nil) != (c.passed == nil) || passed != nil && *passed != *c.passed {
			t.Errorf("%+v: passed over %v", c, passed)
		}
		// the workspace can make the next key again
		if _, g, err := s.Generate(); err != nil || g != c.number+1 {
			t.Errorf("%+v: the next key is %d, %v", c, g, err)
		}
	}
}
