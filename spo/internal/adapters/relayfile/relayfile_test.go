//go:build unix

package relayfile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
)

func state() relay.State {
	return relay.State{Address: relay.Address{Host: "relay.example.org", Port: 443, STUN: 3478, Cert: [32]byte{1}}, CertPEM: "C", KeyPEM: "K"}
}

// spec: SPO-Xrelay-SEC-003
func TestTheFileIsPrivateAndNeverReplaced(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new")
	if _, err := Dir(dir).Load(); err == nil || !strings.Contains(err.Error(), "spo relay init") {
		t.Errorf("no relay: %v", err)
	}
	if err := Dir(dir).Create(state()); err != nil {
		t.Fatal(err)
	}
	if err := Dir(dir).Create(state()); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Errorf("a second relay: %v", err)
	}
	path := filepath.Join(dir, Name)
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if s, err := Dir(dir).Load(); err != nil || s.KeyPEM != "K" || s.Address != state().Address {
		t.Errorf("%+v %v", s, err)
	}
	os.Chmod(path, 0o640)
	if _, err := Dir(dir).Load(); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("a file others can read: %v", err)
	}
	os.Remove(path)
	os.Symlink("/dev/null", path)
	if _, err := Dir(dir).Load(); err == nil {
		t.Error("a symbolic link is followed")
	}
	os.Remove(path)
	os.WriteFile(path, []byte(`{"spo-relay":2}`), 0o600)
	if _, err := Dir(dir).Load(); err == nil {
		t.Error("a newer version is taken")
	}
	if left, _ := filepath.Glob(path + ".tmp-*"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

func TestChangesAtOnceAreAllKept(t *testing.T) {
	dir := t.TempDir()
	if err := Dir(dir).Create(state()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			err := Dir(dir).Update(func(s *relay.State) error {
				_, err := s.Allow(fmt.Sprint("m", i), relay.Pass{Keys: []party.NodeKey{{byte(i + 1)}}})
				return err
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if s, err := Dir(dir).Load(); err != nil || len(s.Members) != 20 {
		t.Errorf("%d members, %v", len(s.Members), err)
	}
}
