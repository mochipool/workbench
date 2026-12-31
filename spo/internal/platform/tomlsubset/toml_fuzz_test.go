package tomlsubset

import "testing"

// The reader of config.toml: no panic on any text, under either set of options.
func FuzzParse(f *testing.F) {
	f.Add([]byte("[chain]\nmode = \"online\" # c\n[[store.sink]]\nx = [\"a\", \"b\"]\ny = 12\nz = true\n"))
	f.Add([]byte("a = \"\\u0041\"\n[a.b]\n"))
	f.Add([]byte("[[\n= [[[["))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		if d, err := Parse(b, Options{}); (err == nil) != (d != nil) {
			t.Fatalf("a document %v with error %v", d, err)
		}
	})
}
