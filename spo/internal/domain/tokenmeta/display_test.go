package tokenmeta

import (
	"strings"
	"testing"
	"unicode"
)

// spec: SPO-Xtokens-SEC-500
func TestCleanLabel(t *testing.T) {
	cases := []struct {
		in, want                string
		removed, cut, likeAnAda bool
	}{
		{in: "HOSKY", want: "HOSKY"},
		{in: "", want: ""},
		{in: "Cardano", want: "Cardano"},
		{in: "CANADA", want: "CANADA"},
		{in: "ADA", want: "ADA", likeAnAda: true},
		{in: "ada", want: "ada", likeAnAda: true},
		{in: " A D A ", want: "A D A", likeAnAda: true},
		{in: "A.D.A", want: "A.D.A", likeAnAda: true},
		{in: "tADA", want: "tADA", likeAnAda: true},
		{in: "4DA", want: "4DA", likeAnAda: true},
		{in: "lovelace", want: "lovelace", likeAnAda: true},
		{in: "L0VELACE", want: "L0VELACE", likeAnAda: true},
		{in: "my ADA", want: "my ADA", likeAnAda: true},
		{in: "₳", want: `\u{20b3}`, likeAnAda: true},
		{in: "АDА", want: `\u{410}D\u{410}`, likeAnAda: true}, // Cyrillic
		{in: "ＡＤＡ", want: `\u{ff21}\u{ff24}\u{ff21}`, likeAnAda: true},
		{in: "A\u202eDA", want: "ADA", removed: true, likeAnAda: true},
		{in: "A\u200bD\x00A", want: "ADA", removed: true, likeAnAda: true},
		{in: "TOK\n  fee 0", want: "TOK fee 0", removed: true},
		{in: "\x1b[2Jx", want: "[2Jx", removed: true},
		{in: "\u2066abc\u2069", want: "abc", removed: true},
		{in: "a\ufe0fb\u3164", want: "ab", removed: true},
		{in: `a" (6 decimals)`, want: `a\" (6 dec`, cut: true},
		{in: strings.Repeat("x", 4096), want: strings.Repeat("x", 9), cut: true},
		{in: "日本", want: `\u{65e5}\u{672c}`},
		{in: "a\xffb", want: "ab", removed: true},
	}
	for _, c := range cases {
		got := CleanLabel(c.in, 9)
		want := Label{Text: c.want, Removed: c.removed, Cut: c.cut, LikeADA: c.likeAnAda}
		if got != want {
			t.Errorf("%q: %+v, want %+v", c.in, got, want)
		}
		for _, r := range got.Text {
			if r > unicode.MaxASCII || unicode.IsControl(r) {
				t.Errorf("%q: raw U+%04X in %q", c.in, r, got.Text)
			}
		}
	}
}

// spec: SPO-Xtokens-SEC-501
func TestScale(t *testing.T) {
	cases := []struct {
		q, d uint64
		neg  bool
		want string
	}{
		{0, 0, false, "0"}, {0, 6, true, "0.000000"}, {1, 0, false, "1"}, {1, 6, false, "0.000001"},
		{1500, 3, false, "1.500"}, {1500, 3, true, "-1.500"}, {123456, 2, false, "1234.56"},
		{18446744073709551615, 19, false, "1.8446744073709551615"}, {18446744073709551615, 0, false, "18446744073709551615"},
		{7, 19, false, "0.0000000000000000007"},
	}
	for _, c := range cases {
		got, err := Scale(c.q, c.neg, c.d)
		if err != nil || got != c.want {
			t.Errorf("Scale(%d,%v,%d) = %q %v, want %q", c.q, c.neg, c.d, got, err, c.want)
		}
	}
	for _, d := range []uint64{20, 255, 1 << 63} {
		if got, err := Scale(1, false, d); err == nil {
			t.Errorf("decimals %d accepted: %q", d, got)
		}
	}
}

// spec: SPO-Xtokens-SEC-501
func TestDisplayClaimRefusesDecimals(t *testing.T) {
	c := Entry{Props: map[Property]Attested{PropDecimals: {Value: Number(20)}, PropTicker: {Value: Text("TOK")}}}.DisplayClaim()
	if c.HasDecimals || !c.BadDecimals || c.Ticker.Text != "TOK" {
		t.Errorf("%+v", c)
	}
	c = Entry{Props: map[Property]Attested{PropDecimals: {Value: Number(19)}}}.DisplayClaim()
	if !c.HasDecimals || c.BadDecimals {
		t.Errorf("%+v", c)
	}
}
