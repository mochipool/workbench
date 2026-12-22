//go:build linux || darwin

package location

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// What a killed process left is removed by the next one; a live one is not.
//
// spec: SPO-Xstate-IF-004
func TestADeadWorkingCopyIsSwept(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	live, err := NewWorkDir()
	if err != nil {
		t.Fatal(err)
	}
	defer live.Remove()
	dead, err := NewWorkDir()
	if err != nil {
		t.Fatal(err)
	}
	dead.lock.Close() // the kernel does this for a process that dies
	next, err := NewWorkDir()
	if err != nil {
		t.Fatal(err)
	}
	defer next.Remove()
	if Present(dead.Dir) || !Present(live.Dir) {
		t.Fatalf("dead there: %v, live there: %v", Present(dead.Dir), Present(live.Dir))
	}
	if fi, _ := os.Stat(live.Dir); fi.Mode().Perm() != 0o700 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
}

// spec: SPO-Xstate-IF-002, SPO-Xstate-PRE-004
func TestParse(t *testing.T) {
	for text, want := range map[string]string{
		"s3://b": "s3://b", "s3://b/": "s3://b", "s3://b/x/y/": "s3://b/x/y", "/a/../b": "/b", "sub": "/base/sub",
		"": "", "s3://": "", "s3:///x": "", "s3://b/x//y": "", "s3://b/../y": "", "https://b/x": "",
	} {
		l, err := Parse(text, "/base")
		if (err != nil) != (want == "") || err == nil && l.String() != want {
			t.Errorf("%q: %q, %v", text, l, err)
		}
	}
}

// This computer's record of a location is a file of the workspace directory named
// after the location: a workspace that moved between versions of the tool must find
// the one it wrote.
//
// spec: SPO-Xstate-SEC-001
func TestTheRecordOfALocationKeepsItsName(t *testing.T) {
	home := t.TempDir()
	l, _ := Parse("s3://b/x", "")
	m := MemoryOf(home, l)
	ws, h := "000102030405060708090a0b0c0d0e0f", stateport.Head{Seq: 3, MAC: make([]byte, 32)}
	if _, _, found, err := m.Load(); found || err != nil {
		t.Fatalf("%v %v", found, err)
	}
	if err := m.Replace(ws, h); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("s3://b/x"))
	if m, _ := filepath.Glob(filepath.Join(home, "store-"+hex.EncodeToString(sum[:8])+"*")); len(m) == 0 {
		t.Error("the record has another name")
	}
	if w, g, found, err := m.Load(); err != nil || !found || w != ws || g.Seq != 3 {
		t.Errorf("%s %+v %v %v", w, g, found, err)
	}
}

// Nothing is put in the place of a file that is there.
//
// spec: SPO-Xstate-INV-008
func TestAMoveNeverReplacesAFile(t *testing.T) {
	dir := t.TempDir()
	at := filepath.Join(dir, "workspace.spo")
	if err := os.WriteFile(at, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := NewDest(dir, "workspace.spo", filepath.Join(t.TempDir(), "copy.spo"))
	if err := d.Install(context.Background(), "", stateport.Facts{}); err == nil {
		t.Error("installed over a file")
	}
	if err := d.Undo(context.Background(), stateport.Facts{}); err == nil {
		t.Error("undid what it did not do")
	}
	if b, _ := os.ReadFile(at); string(b) != "mine" {
		t.Errorf("the file is %q", b)
	}
}
