package transfer

import (
	"bytes"
	"testing"
)

// The offline transfer file crosses between machines: no panic, and a file that
// is read writes a form that reads back to itself.
//
// spec: SPO-Ptransfer-IN-001
func FuzzParseBundle(f *testing.F) {
	f.Add([]byte(`{"general":{"onlineCLI":"x","onlineNODE":"light"},"protocol":{"parameters":{"a":1},"era":"conway"},"history":[{"date":"d","action":"a"}]}`))
	f.Add([]byte(`{"transactions":[{"type":"Transaction","date":"d","txJson":{}}],"files":{"a":{"base64":"eA==","size":1}}}`))
	f.Add([]byte(`{"a":1,"a":{"a":[[[[1e400]]]]}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<16 {
			return
		}
		b, err := Parse(raw)
		if err != nil {
			return
		}
		_ = b.Usable()
		_, _, _ = b.Protocol()
		out, err := b.Marshal()
		if err != nil {
			return // a value nested too deeply to indent is refused
		}
		again, err := Parse(out)
		if err != nil {
			t.Fatalf("what was written does not read: %v\n%q", err, raw)
		}
		out2, err := again.Marshal()
		if err != nil || !bytes.Equal(out, out2) {
			t.Fatalf("the written form is not stable: %q", raw)
		}
	})
}
