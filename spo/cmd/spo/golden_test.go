package main

import (
	"os"
	"path/filepath"
	"testing"
)

// golden compares got with testdata/name. SPO_WRITE_GOLDEN=1 writes the file: that is
// for a change of what the operator sees that is meant, and its diff is the review.
func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if os.Getenv("SPO_WRITE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if got == string(want) {
		return
	}
	g, w, line := []byte(got), want, 1
	for i := 0; i < len(g) && i < len(w) && g[i] == w[i]; i++ {
		if g[i] == '\n' {
			line++
		}
	}
	t.Errorf("%s differs from line %d on; what was made:\n%s", p, line, got)
}
