package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
)

// The commands of the relay's own machine need no workspace and ask nothing, and
// what a pass says is printed as text.
//
// spec: SPO-Xrelay-IF-003
func TestTheRelayCommandsNeedNoWorkspace(t *testing.T) {
	var file *relay.State
	served := RelayServe{}
	ops := RelayOps{
		NewCertificate: func(string) (string, string, [32]byte, error) { return "C", "K", [32]byte{7}, nil },
		Create: func(_ string, s relay.State) error {
			if file != nil {
				return errors.New("there is a relay")
			}
			file = &s
			return nil
		},
		Load:   func(string) (relay.State, error) { return *file, nil },
		Update: func(_ string, f func(*relay.State) error) error { return f(file) },
		Serve:  func(_ context.Context, c RelayServe) error { served = c; c.Log("a\x1b[2J"); return nil },
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		root := NewRoot(Deps{Out: &out, Err: &out, Relay: ops})
		root.SetArgs(append([]string{"-C", t.TempDir(), "relay"}, args...))
		root.SetOut(&out)
		root.SetErr(&out)
		err := root.Execute()
		return out.String(), err
	}
	if _, err := run("init"); err == nil {
		t.Error("a relay without a host")
	}
	if _, err := run("init", "--host", "UP.example.org"); err == nil || file != nil {
		t.Error("a host that is none")
	}
	out, err := run("init", "--host", "relay.example.org")
	if err != nil || !strings.Contains(out, `relay = "`+file.Address.String()+`"`) || file.Address.Port != 443 || file.Address.STUN != 3478 {
		t.Fatalf("%v\n%s", err, out)
	}
	p, err := relay.NewPass("al\x1b[31mice", []party.NodeKey{{1}, {2}})
	if err != nil {
		t.Fatal(err)
	}
	pass := filepath.Join(t.TempDir(), "a.pass")
	os.WriteFile(pass, p.Encode(), 0o600)
	if out, err = run("allow", pass, "--as", "alice"); err != nil || !strings.Contains(out, "Admitted alice: 2 tunnel key(s)") || strings.Contains(out, "\x1b") {
		t.Errorf("%v\n%q", err, out)
	}
	if out, err = run("allow", pass, "--as", "alice"); err != nil || !strings.Contains(out, "Replaced the pass of alice") {
		t.Errorf("%v\n%s", err, out)
	}
	os.WriteFile(pass, make([]byte, relay.MaxPassBytes+1), 0o600)
	if _, err = run("allow", pass, "--as", "bob"); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("a large file: %v", err)
	}
	if out, err = run("show"); err != nil || !strings.Contains(out, "alice  2 tunnel key(s)") || strings.Contains(out, "K\n") {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err = run("serve", "--listen", "127.0.0.1:1"); err != nil || served.Listen != "127.0.0.1:1" || served.STUNListen != ":3478" || strings.Contains(out, "\x1b") {
		t.Errorf("%v %+v\n%q", err, served, out)
	}
	if out, err = run("deny", "alice"); err != nil || len(file.Members) != 0 || !strings.Contains(out, "spo relay pass FILE") {
		t.Errorf("%v\n%s", err, out)
	}
	if _, err = run("deny", "alice"); err == nil {
		t.Error("denied twice")
	}
}
