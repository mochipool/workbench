package transferfile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/transfer"
)

// Both readers refuse a file over a bound, and say which; one that is too large is
// not read at all, and nothing that could not be read again is written.
//
// spec: SPO-Xparty-SEC-585
func TestTransferFileBounds(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	put := func(name, doc string, size int64) *File {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		if size > 0 {
			if err := os.Truncate(p, size); err != nil { // a sparse file
				t.Fatal(err)
			}
		}
		return &File{Path: p}
	}
	many := `{"transactions":[` + strings.TrimSuffix(strings.Repeat("{},", 1001), ",") + `]}`
	for name, c := range map[string]struct {
		f    *File
		want string
	}{
		"size":    {put("size.json", "{}", 1<<40), "64 MiB"},
		"entries": {put("entries.json", many, 0), `"transactions" has more than 1000 entries`},
		"nesting": {put("nesting.json", `{"x":`+strings.Repeat("[", 1<<20), 0), "nests deeper"},
	} {
		if _, _, err := c.f.ReadBundle(ctx); !errors.Is(err, transfer.ErrOverLimit) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: ReadBundle: %v", name, err)
		}
		if _, err := c.f.load(); !errors.Is(err, transfer.ErrOverLimit) || errors.Is(err, ErrInvalidFile) {
			t.Errorf("%s: load: %v", name, err)
		}
	}

	// reading a pipe would wait for a writer
	pipe := &File{Path: filepath.Join(dir, "pipe")}
	if err := syscall.Mkfifo(pipe.Path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := pipe.ReadBundle(ctx); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a pipe: %v", err)
	}

	f := put("full.json", `{"protocol":{"parameters":{"a":1},"era":"conway"}}`, 0)
	err := f.MutateBundle(ctx, func(b *transfer.Bundle) error {
		for i := range 257 {
			if err := b.Attach(fmt.Sprintf("f%d", i), []byte("x"), "d"); err != nil {
				return err
			}
		}
		return nil
	})
	if !errors.Is(err, transfer.ErrOverLimit) || !strings.Contains(err.Error(), "nothing was written") {
		t.Errorf("257 files: %v", err)
	}
	if raw, _ := os.ReadFile(f.Path); strings.Contains(string(raw), "files") {
		t.Error("the file was written")
	}
}
