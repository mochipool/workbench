package cip100

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var (
	quadRE = regexp.MustCompile(`^\s*(<[^>]*>|_:\S+)\s*<([^>]*)>\s*(<[^>]*>|_:\S+|"(?:[^"\\]|\\.)*"(?:@[A-Za-z0-9-]+|\^\^<[^>]*>)?)\s*(<[^>]*>|_:[^\s.]+)?\s*\.\s*(?:#.*)?$`)
	escRE  = regexp.MustCompile(`\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)`)
)

func unescape(s string) string {
	return escRE.ReplaceAllStringFunc(s, func(e string) string {
		if len(e) > 2 {
			n, _ := strconv.ParseUint(e[2:], 16, 32)
			return string(rune(n))
		}
		return map[string]string{`\t`: "\t", `\b`: "\b", `\n`: "\n", `\r`: "\r", `\f`: "\f"}[e] + strings.Trim(e[1:], "tbnrf")
	})
}

func readTerm(s string) node {
	switch {
	case s == "":
		return node{}
	case s[0] == '<':
		return node{kind: iriNode, value: unescape(s[1 : len(s)-1])}
	case s[0] == '_':
		return node{kind: blankNode, value: s[2:]}
	}
	end := strings.LastIndexByte(s, '"')
	n := node{kind: literalNode, value: unescape(s[1:end])}
	if dt, ok := strings.CutPrefix(s[end+1:], "^^<"); ok {
		n.dtype = unescape(strings.TrimSuffix(dt, ">"))
	} else {
		n.lang = strings.TrimPrefix(s[end+1:], "@")
	}
	return n
}

func readQuads(t *testing.T, in string) []quad {
	var out []quad
	seen := map[string]bool{}
	for _, l := range strings.Split(in, "\n") {
		if l = strings.TrimSpace(l); l == "" || l[0] == '#' {
			continue
		}
		m := quadRE.FindStringSubmatch(l)
		if m == nil {
			t.Fatalf("the test cannot read the line %q", l)
		}
		q := quad{s: readTerm(m[1]), p: unescape(m[2]), o: readTerm(m[3]), g: readTerm(m[4])}
		if k := q.text(nil); !seen[k] {
			seen[k] = true
			out = append(out, q)
		}
	}
	return out
}

// The canonicaliser passes the W3C test suite of RDFC-1.0, and refuses the graph
// that suite says must be refused.
//
// spec: SPO-Xanchor-INV-526, SPO-Xanchor-SEC-524
func TestW3CSuite(t *testing.T) {
	var suite []struct {
		ID, Name, In string
		Out          *string
	}
	if err := json.Unmarshal(read(t, "w3c-rdfc10.json"), &suite); err != nil {
		t.Fatal(err)
	}
	if len(suite) < 60 {
		t.Fatalf("%d tests", len(suite))
	}
	for _, c := range suite {
		t.Run(c.ID, func(t *testing.T) {
			got, work, err := canonicalise(readQuads(t, c.In))
			if c.Out == nil {
				if !errors.Is(err, errWork) {
					t.Errorf("%s: %v", c.Name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			want := *c.Out
			if c.ID == "test060c" {
				// The one difference between RDFC-1.0 and URDNA2015: which control
				// characters a literal escapes. The signing tools use the older rule.
				lines := strings.SplitAfter(want, "\n")
				for i, l := range lines {
					if l != "" {
						lines[i] = readQuads(t, l)[0].text(nil)
					}
				}
				want = strings.Join(lines, "")
			}
			if got != want {
				t.Errorf("%s:\n%s\nwant\n%s", c.Name, got, want)
			}
			if work > maxWork/2 {
				t.Errorf("%s: %d units of work", c.Name, work)
			}
		})
	}
}

func TestOrderOfUTF16(t *testing.T) {
	got := []string{"\U0001f600", "\ufe0f", "a", "\uffff", "\ud7ff", "", "\U0001f600b", "\U0001f601", "\ue000", "é", "è"}
	slices.SortFunc(got, less16)
	want := []string{"", "a", "è", "é", "\ud7ff", "\U0001f600", "\U0001f600b", "\U0001f601", "\ue000", "\ufe0f", "\uffff"}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}
