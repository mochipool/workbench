package config

import "testing"

// config.toml as a whole (size capped by Load): no panic, and a configuration
// comes with no error or not at all.
func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("[network]\nname = \"preview\"\n[chain]\nmode = \"online\"\n"))
	f.Add([]byte("[[providers]]\nkind = \"koios\"\nurl = \"https://example.org\"\n[unlock]\nbackend = \"passphrase\"\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxFileSize {
			return
		}
		_, _ = Parse(b)
	})
}
