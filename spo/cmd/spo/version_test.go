//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
)

// spo version says what the binary was built from and with; it opens nothing.
func TestVersionSaysWhatWasBuilt(t *testing.T) {
	var out bytes.Buffer
	d := newDeps(&out, io.Discard, nil)
	d.Version, d.Commit, d.BuildTags = "9.8.7", "0123abc", "ts_omit_a,ts_omit_b"
	if err := cli.Execute(context.Background(), buildRoot(d), []string{"version", "-C", t.TempDir()}, &out); err != nil {
		t.Fatal(err)
	}
	want := []string{"spo 9.8.7 (release set none)", "commit: 0123abc", "go: " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH, "build tags: ts_omit_a,ts_omit_b"}
	if got := strings.TrimSpace(out.String()); got != strings.Join(want, "\n") {
		t.Errorf("spo version printed:\n%s", got)
	}
}
