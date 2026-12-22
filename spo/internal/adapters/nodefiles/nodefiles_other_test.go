//go:build !linux

package nodefiles_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/nodefiles"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports/nodeport"
)

// Off Linux there is no check that a directory is in memory only, so the
// helper writes no key anywhere: every way in refuses and names the reason.
//
// spec: SPO-Xcustody-PRE-014
func TestNoKeyIsWrittenInClearOffLinux(t *testing.T) {
	dir := t.TempDir()
	const why = "for Linux only"
	var w nodefiles.Writer
	if d, err := w.OpenDir(dir); err == nil || d != nil || !strings.Contains(err.Error(), why) {
		t.Errorf("OpenDir: %v, %v", d, err)
	}
	cfg := nodefiles.DeliverConfig{From: filepath.Join(dir, "from"), To: dir, CredentialsDir: dir}
	if got, err := w.Deliver(context.Background(), cfg); err == nil || len(got) != 0 || !strings.Contains(err.Error(), why) {
		t.Errorf("Deliver: %v, %v", got, err)
	}
	key := secret.New(32)
	defer key.Destroy()
	var d nodefiles.Dir
	if name, err := d.Write(nodeport.HotFileKind(0), key); err == nil || name != "" || !strings.Contains(err.Error(), why) {
		t.Errorf("Write: %q, %v", name, err)
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("the directory holds %v (%v)", left, err)
	}
}
