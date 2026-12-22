package transfer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// Each bound is met, and one more is refused with the section named. A section
// cannot hide behind an escaped name, and what only looks like structure (a brace in
// a string) does not count.
//
// spec: SPO-Xparty-SEC-585
func TestLimits(t *testing.T) {
	items := func(n int, item string) string { return strings.TrimSuffix(strings.Repeat(item+",", n), ",") }
	keyed := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, `"f%d":{},`, i)
		}
		return strings.TrimSuffix(b.String(), ",")
	}
	nest := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	big := strings.Repeat("A", 2<<20)
	for name, c := range map[string]struct{ doc, want string }{
		"an empty document":      {`{}`, ""},
		"empty sections":         {`{"files":{},"transactions":[ ]}`, ""},
		"1000 transactions":      {`{"transactions":[` + items(1000, `{}`) + `]}`, ""},
		"1001 transactions":      {`{"transactions":[` + items(1001, `{}`) + `]}`, `"transactions" has more than 1000 entries`},
		"1001 numbers":           {`{"transactions":[` + items(1001, `1`) + `]}`, `"transactions" has more than 1000 entries`},
		"an escaped name":        {`{"\u0074ransactions" : [` + items(1001, `{}`) + `]}`, `"transactions" has more than 1000 entries`},
		"twice the section":      {`{"files":{},"files":{` + keyed(257) + `}}`, `"files" has more than 256 entries`},
		"256 files":              {`{"files":{` + keyed(256) + `}}`, ""},
		"a large attachment":     {`{"files":{"a":{},"b":{"base64":"` + big + `"}}}`, `entry 2 of "files"`},
		"a large name":           {`{"files":{"` + big + `":1}}`, `entry 1 of "files"`},
		"a snapshot of 2 MiB":    {`{"address":{"addr1":{"utxoJSON":"` + big + `"}}}`, ""},
		"braces in strings":      {`{"files":{"a":"` + strings.Repeat(`{[,\"\\`, 3000) + `"}}`, ""},
		"as deep as allowed":     {`{"a":` + nest(MaxDepth-1) + `}`, ""},
		"deeper":                 {`{"a":` + nest(MaxDepth) + `}`, `"a" nests deeper than 1000`},
		"a very deep one, open":  {`{"a":` + strings.Repeat("[", 1<<20), "nests deeper"},
		"many sections":          {`{` + keyed(65) + `}`, "more than 64 sections"},
		"a large section name":   {`{"` + strings.Repeat("x", 300) + `":1}`, "name of a section"},
		"a history of 100000":    {`{"history":[` + items(100_000, `{}`) + `]}`, ""},
		"a history of 100001":    {`{"history":[` + items(100_001, `{}`) + `]}`, "more than 100000"},
		"not closed":             {`{"files":{"a":"`, ""},
		"closed more than twice": {`{}}}}`, ""},
	} {
		err := CheckLimits([]byte(c.doc))
		if (err == nil) != (c.want == "") || err != nil && (!errors.Is(err, ErrOverLimit) || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", name, err)
		}
		if _, perr := Parse([]byte(c.doc)); err != nil && !errors.Is(perr, ErrOverLimit) {
			t.Errorf("%s: Parse says %v", name, perr)
		}
	}
	if err := CheckSize(MaxFileBytes); err != nil {
		t.Error(err)
	}
	if err := CheckLimits(make([]byte, MaxFileBytes+1)); !errors.Is(err, ErrOverLimit) {
		t.Errorf("a file over the bound: %v", err)
	}
	// Nothing is copied before the refusal.
	doc := []byte(`{"files":{` + keyed(200_000) + `}}`)
	if n := testing.AllocsPerRun(3, func() { _ = CheckLimits(doc) }); n > 20 {
		t.Errorf("%v allocations to refuse a file", n)
	}
}

// What upstream wrote, and what this port wrote before there were bounds, still
// loads: a transfer file with the largest attachment of `offline attach`.
//
// spec: SPO-Xparty-SEC-585
func TestLimitsLeaveRoomForWhatIsWritten(t *testing.T) {
	b := Empty()
	if err := b.StartNew(Context{OnlineCLI: "x", OnlineNode: "y", Era: "conway", Parameters: json.RawMessage(`{"a":1}`)}, "online", "d"); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := b.Attach(fmt.Sprintf("f%d", i), bytes.Repeat([]byte{0xff}, 1<<20), "d"); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := b.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err != nil {
		t.Error(err)
	}
}

// The scan and a real JSON decoder count the same: depth, sections, entries.
//
// spec: SPO-Xparty-SEC-585
func FuzzCheckLimits(f *testing.F) {
	f.Add([]byte(`{"files":{"a":{"base64":"eA=="},"b":[1,2,{"c":"}"}]},"history":[ ],"x":1}`))
	f.Add([]byte(`{"a\"b":[[[]]],"c":{"d":"\\"}, "e" : [ "x" , -1.5e3 , null ]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<14 || !json.Valid(raw) {
			_ = CheckLimits(raw)
			return
		}
		const maxDepth, maxEntries = 4, 3
		got := check(raw, maxDepth, func(string) bound { return bound{maxEntries, 1 << 20} })
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var stack []*int // the values in each open container
		over := false
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return
			}
			d, _ := tok.(json.Delim)
			if d == '}' || d == ']' {
				if n := *stack[len(stack)-1]; len(stack) == 2 {
					if d == '}' {
						n /= 2 // keys are tokens too
					}
					over = over || n > maxEntries
				}
				stack = stack[:len(stack)-1]
				continue
			}
			if len(stack) > 0 {
				*stack[len(stack)-1]++
			}
			if d != 0 {
				stack = append(stack, new(int))
				over = over || len(stack) > maxDepth
			}
		}
		if trimmed := bytes.TrimSpace(raw); trimmed[0] != '{' {
			return // the parser refuses it
		}
		if got != nil && !strings.Contains(got.Error(), "section") && !over {
			t.Fatalf("refused: %v\n%q", got, raw)
		}
		if got == nil && over {
			t.Fatalf("let through: %q", raw)
		}
	})
}
