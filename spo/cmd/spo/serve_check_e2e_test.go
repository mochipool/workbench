//go:build linux || darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// spo serve --check looks at what can be seen without a credential: it asks
// nothing, serves nothing and fails on what would stop the service.
//
// spec: SPO-Xmail-IF-060
func TestServeCheckNeedsNoUnlock(t *testing.T) {
	check := func(dir string, more ...string) (string, error) {
		term := &fakeTerm{}
		out, err := exec(t, term, append([]string{"-C", dir, "serve", "--check"}, more...)...)
		if len(term.asked) != 0 {
			t.Errorf("serve --check asked: %q", term.asked)
		}
		return out, err
	}
	if _, err := check(t.TempDir()); err == nil {
		t.Error("a directory without a workspace passed")
	}

	dir := t.TempDir()
	pf, pfd := fdIn(t, testPass+"\n")
	rf, rfd := fdOut(t)
	if out, err := exec(t, nil, "-C", dir, "init", "--network", "preview", "--mode", "light", "--yes", "--passphrase-fd", pfd, "--recovery-key-fd", rfd); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	pf.Close()
	contents(rf)
	if _, err := check(dir); err == nil || !strings.Contains(err.Error(), "genesis") {
		t.Errorf("a binary without a genesis: %v", err)
	}
	genesis := []string{"--shelley-genesis", writeGenesis(t)}
	out, err := check(dir, genesis...)
	if err != nil || !strings.Contains(out, "can be opened for writing") || !strings.Contains(out, "Not checked") {
		t.Fatalf("a good workspace: %v\n%s", err, out)
	}

	// somewhere else, where there is nothing
	if _, err := check(dir, append(genesis, "--store", t.TempDir())...); err == nil {
		t.Error("a location without a workspace passed")
	}
	if os.Geteuid() != 0 {
		file := filepath.Join(dir, "workspace.spo")
		os.Chmod(file, 0o400)
		if _, err := check(dir, genesis...); err == nil {
			t.Error("a workspace that cannot be written passed")
		}
		os.Chmod(file, 0o600)
	}

	offline, _ := template(t)
	if _, err := check(offline); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Errorf("offline mode: %v", err)
	}
}
