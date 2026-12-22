package tokenmeta

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What a registry says of a token, made fit to print beside the raw units in a
// confirmation. The registry is an unauthenticated third party: nothing here
// replaces the policy id, the asset name or the raw quantity.

// Label is a ticker or a name of the registry, made fit to print.
type Label struct {
	// Text holds printable ASCII and \u{hex} escapes only, without controls,
	// bidirectional or invisible characters; empty when nothing is left.
	Text string
	// Removed and Cut say that characters were taken out or the end cut off.
	Removed, Cut bool
	// LikeADA says that the text reads as ADA or lovelace.
	LikeADA bool
}

// CleanLabel makes the text of a third party fit to print, at most max
// characters of it. Control, bidirectional and invisible characters are
// removed, a run of spaces is one space, and every character outside printable
// ASCII is escaped, so no letter of another script passes for a Latin one.
//
// spec: SPO-Xtokens-SEC-500
func CleanLabel(s string, max int) Label {
	var l Label
	var kept []rune
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r) && visible(r):
			space = len(kept) > 0
		case !visible(r):
			l.Removed = true
		default:
			if space {
				kept = append(kept, ' ')
				space = false
			}
			kept = append(kept, r)
		}
	}
	l.LikeADA = likeADA(kept)
	if len(kept) > max {
		kept, l.Cut = kept[:max], true
	}
	var b strings.Builder
	for _, r := range kept {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x7f:
			b.WriteRune(r)
		default:
			fmt.Fprintf(&b, `\u{%x}`, r)
		}
	}
	l.Text = b.String()
	return l
}

// visible reports a printable rune that draws something. It is the rule of
// platform/textsafe, which the domain does not import; a test keeps the two
// the same. utf8.RuneError stands for bytes that are not UTF-8.
func visible(r rune) bool {
	switch {
	case r == utf8.RuneError || !strconv.IsPrint(r):
		return false
	case r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF:
		return false
	}
	switch r {
	case 0x3164, 0x115F, 0x1160, 0xFFA0, 0x034F, 0x2800:
		return false
	}
	return true
}

// lookAlikes are the characters that are drawn as a letter of "ADA" or
// "LOVELACE".
var lookAlikes = map[rune]rune{
	'4': 'A', '@': 'A', '0': 'O', '1': 'L', '|': 'L',
	'Α': 'A', 'α': 'A', 'Δ': 'A', 'Λ': 'A', 'А': 'A', 'а': 'A', 'Ꭺ': 'A', 'ᗅ': 'A', 'ꓮ': 'A',
	'Ꭰ': 'D', 'ᗞ': 'D', 'Ԁ': 'D', 'ԁ': 'D', 'ⅾ': 'D', 'Ⅾ': 'D', 'ꓓ': 'D',
	'Ꮮ': 'L', 'ᒪ': 'L', 'Ⅼ': 'L', 'ⅼ': 'L', 'ꓡ': 'L',
	'Ο': 'O', 'ο': 'O', 'О': 'O', 'о': 'O', 'ꓳ': 'O',
	'Ε': 'E', 'Е': 'E', 'е': 'E', 'Ꭼ': 'E', 'ꓰ': 'E',
	'С': 'C', 'с': 'C', 'Ϲ': 'C', 'Ꮯ': 'C', 'ꓚ': 'C',
	'ν': 'V', 'ѵ': 'V', 'Ѵ': 'V', 'Ꮩ': 'V', 'ꓦ': 'V',
}

// skeleton is the Latin capital a character is read as, or 0 for one that
// separates words.
func skeleton(r rune) rune {
	switch {
	case r >= 0xFF01 && r <= 0xFF5E: // full width
		r -= 0xFEE0
	case r >= 0x1D400 && r <= 0x1D6A3: // mathematical letters
		r = 'A' + (r-0x1D400)%26
	}
	if m, ok := lookAlikes[r]; ok {
		return m
	}
	if unicode.IsLetter(r) || unicode.IsDigit(r) {
		return unicode.ToUpper(r)
	}
	return 0
}

// likeADA: the ada sign, or a word (or all the letters together, "A.D.A")
// that reads ADA, lovelace or a prefixed ADA such as tADA.
func likeADA(rs []rune) bool {
	var words []string
	var word, all strings.Builder
	for _, r := range append(rs[:len(rs):len(rs)], ' ') {
		if r == '₳' {
			return true
		}
		if k := skeleton(r); k != 0 {
			word.WriteRune(k)
			all.WriteRune(k)
		} else if word.Len() > 0 {
			words = append(words, word.String())
			word.Reset()
		}
	}
	for _, w := range append(words, all.String()) {
		if len(w) <= 4 && strings.HasSuffix(w, "ADA") || w == "LOVELACE" || w == "LOVELACES" {
			return true
		}
	}
	return false
}

// Scale writes quantity raw units as a number with decimals places, in full:
// no rounding, no float. decimals must be 0 to MaxDecimals.
//
// spec: SPO-Xtokens-SEC-501
func Scale(quantity uint64, negative bool, decimals uint64) (string, error) {
	if decimals > MaxDecimals {
		return "", fmt.Errorf("decimals %d are outside 0..%d", decimals, MaxDecimals)
	}
	s := strconv.FormatUint(quantity, 10)
	if d := int(decimals); d > 0 {
		if len(s) <= d {
			s = strings.Repeat("0", d-len(s)+1) + s
		}
		s = s[:len(s)-d] + "." + s[len(s)-d:]
	}
	if negative && quantity != 0 {
		s = "-" + s
	}
	return s, nil
}

// Claim is what an entry says of a token's display.
type Claim struct {
	Ticker, Name Label
	// Decimals is meaningful when HasDecimals. BadDecimals says that the entry
	// states a number outside 0..MaxDecimals, which is then in Decimals.
	Decimals                 uint64
	HasDecimals, BadDecimals bool
}

// DisplayClaim reads the display properties of an entry.
func (e Entry) DisplayClaim() Claim {
	var c Claim
	if a, ok := e.Props[PropTicker]; ok {
		c.Ticker = CleanLabel(a.Value.Text(), MaxTicker)
	}
	if a, ok := e.Props[PropName]; ok {
		c.Name = CleanLabel(a.Value.Text(), MaxName)
	}
	if a, ok := e.Props[PropDecimals]; ok {
		c.Decimals = a.Value.Number()
		c.BadDecimals = c.Decimals > MaxDecimals
		c.HasDecimals = !c.BadDecimals
	}
	return c
}
