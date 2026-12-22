//go:build linux

package nodefiles_test

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/nodefiles"
)

// spec: SPO-Xcustody-PRE-014
func TestHelperRefusesToRunAsRoot(t *testing.T) {
	h := newHost(t, export(t, newID(t)))
	writers := map[string]nodefiles.Writer{"effective uid 0": nodefiles.AsEUID(0)}
	if os.Geteuid() == 0 {
		writers["the release writer, run as root"] = nodefiles.Writer{}
	}
	for name, w := range writers {
		if _, err := w.Deliver(context.Background(), h.cfg()); !errors.Is(err, nodefiles.ErrRoot) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := h.writtenFiles(t); len(got) != 0 {
		t.Errorf("wrote %v", got)
	}
}
