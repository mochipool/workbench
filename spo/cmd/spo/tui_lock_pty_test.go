//go:build linux

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const keyCtrlL = "\x0c"

// The screen lock on a real terminal: ctrl+l hides the screen, a wrong
// passphrase opens nothing, the workspace's passphrase opens it, and nothing
// typed reaches the terminal.
//
// spec: SPO-Xmail-IF-046, SPO-Xmail-SEC-014
func TestPTYScreenLock(t *testing.T) {
	dir, _ := ptyWorkspace(t)
	p := startTUI(t, dir, rows, cols)
	p.wait("up/down move")
	p.send(keyCtrlL)
	p.wait("spo · locked")
	if s := p.screen(); strings.Contains(s, "up/down move") || strings.Contains(s, dir) {
		t.Errorf("the locked screen shows the workspace:\n%s", s)
	}
	p.send("/") // no key but those of the lock does anything
	p.send(keyEnter)
	p.wait("Passphrase:")
	p.typeText("not the passphrase")
	p.send(keyEnter)
	p.wait("Not unlocked:")
	if s := p.screen(); strings.Contains(s, "up/down move") {
		t.Fatalf("a wrong passphrase opened the screen:\n%s", s)
	}
	// the delay after a wrong one
	for range 100 {
		p.send(keyEnter)
		if waitFor(p, "Passphrase:") {
			break
		}
	}
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("up/down move")
	p.send("q")
	if st := p.exited(); !st.Success() {
		t.Fatalf("spo tui exited with %v", st)
	}
	p.checkRestored()
	p.noSecretAnywhere(testPass, "not the passphrase")
}

// waitFor reports whether the text is on the screen within a short time.
func waitFor(p *ptyTUI, what string) bool {
	for range 25 {
		if strings.Contains(p.screen(), what) {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

// [tui] idle_lock = 0 turns the idle lock off and the TUI says so.
//
// spec: SPO-Xmail-IF-046
func TestPTYIdleLockOffWarns(t *testing.T) {
	dir, _ := ptyWorkspace(t)
	path := filepath.Join(dir, "config.toml")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, "\n[tui]\nidle_lock = 0\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	p := startTUI(t, dir, rows, cols)
	p.wait("the idle lock is OFF")
	p.send("q")
	if st := p.exited(); !st.Success() {
		t.Fatalf("spo tui exited with %v", st)
	}
}
