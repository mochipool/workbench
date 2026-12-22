package tui

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
)

const lockedText = "spo · locked"

// lockRig is a desk rig with a screen lock over a clock that a test moves. The
// check command takes the passphrase "open".
func lockRig(t *testing.T, o LockOptions) (*deskRig, *time.Time) {
	t.Helper()
	r := &deskRig{harness: &harness{t: t, ch: make(chan tea.Msg, 512)}}
	factory := func(term Terminal, out, errw io.Writer) (*cobra.Command, error) {
		root, err := r.tree(term, out, errw)
		root.AddCommand(&cobra.Command{Use: "check", Hidden: true, RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := term.ReadSecret(cmd.Context(), "Passphrase: ")
			if err != nil {
				return err
			}
			defer p.Destroy()
			return p.Use(func(b []byte) error {
				if string(b) != "open" {
					return errors.New("wrong passphrase")
				}
				return nil
			})
		}})
		return root, err
	}
	o.Command = []string{"check"}
	m, err := newModel(Options{Factory: factory, Desk: r, Lock: &o, Status: func() Status { return Status{Workspace: "/ws"} }}, func(msg tea.Msg) { r.ch <- msg })
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	m.now, m.last = func() time.Time { return now }, now
	r.m = m
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	t.Cleanup(func() {
		m.Wipe()
		if !m.wait(5 * time.Second) {
			t.Error("a command did not end")
		}
	})
	return r, &now
}

func (r *deskRig) unlock(pass string) {
	r.t.Helper()
	r.press("enter")
	r.shows(lockedText, "Passphrase:")
	r.typ(pass)
	r.press("enter")
}

var secretView = uidesk.View{Linked: true,
	Inbox:  []uidesk.Item{{ID: "aaaa", Peer: "bob", Title: "a note from bob: the combination is 1234", Unread: true}},
	Outbox: []uidesk.Out{{ID: "o1", Peer: "bob", What: "message", Status: "waiting"}}}

// After the idle time the lists and the activity are not drawn and no key does
// anything but unlock; a wrong credential unlocks nothing.
//
// spec: SPO-Xmail-IF-046, SPO-Xmail-SEC-013
func TestTheIdleScreenLocks(t *testing.T) {
	r, now := lockRig(t, LockOptions{After: 15 * time.Minute, StopSession: true})
	r.view = secretView
	r.press("s")
	r.shows("Passphrase: ")
	r.press("pw", "enter")
	r.shows("session ON")
	r.press("2")
	r.shows("the combination is 1234")

	*now = now.Add(14 * time.Minute)
	r.m.Update(lockTickMsg{})
	r.press("3")
	if r.m.lock.on {
		t.Fatal("locked before the idle time, or a key did not count")
	}
	*now = now.Add(15 * time.Minute)
	r.m.Update(lockTickMsg{})
	r.shows(lockedText, "The session was stopped.")
	for _, key := range []string{"2", "3", "4", "5", "s", "o", "a", "r", "m", "y", "/"} {
		r.press(key)
	}
	r.m.Update(tea.PasteMsg{Content: "greet"})
	r.m.reload()
	for _, secret := range []string{"1234", "bob", "greet", "Inbox", "open \\x1b", "/ws"} {
		if s := r.m.render(); strings.Contains(s, secret) {
			t.Errorf("%q is on the locked screen:\n%s", secret, s)
		}
	}
	if r.m.run != nil || r.m.form != nil {
		t.Fatal("a key behind the lock did something")
	}
	r.until("the session to end", func() bool { return !r.m.desk.on() })

	r.unlock("guess")
	r.shows("Not unlocked: wrong passphrase")
	r.press("enter")
	r.shows("Wait ")
	*now = now.Add(time.Minute)
	r.unlock("open")
	r.until("the unlock", func() bool { return !r.m.lock.on })
	r.shows("the session was stopped when the screen locked")
}

// A key that comes after the idle time, as after a computer slept, locks and
// does nothing else.
//
// spec: SPO-Xmail-IF-046
func TestALateKeyOnlyLocks(t *testing.T) {
	r, now := lockRig(t, LockOptions{After: time.Minute})
	*now = now.Add(time.Hour)
	r.press("/")
	if !r.m.lock.on || r.m.filtering {
		t.Fatalf("locked %v filtering %v", r.m.lock.on, r.m.filtering)
	}
}

// ctrl+l locks at once, over a form and over a question of a command; what was
// typed and not given is dropped, and the question waits behind the lock. With
// locked_session = "keep" the session goes on and says so.
//
// spec: SPO-Xmail-IF-046, SPO-Xmail-SEC-013
func TestTheLockKey(t *testing.T) {
	r, _ := lockRig(t, LockOptions{})
	r.press("s")
	r.shows("Passphrase: ")
	r.press("pw", "enter")
	r.shows("session ON")
	r.press("1")
	// a command that asks something
	r.press("/", "greet", "enter")
	r.typ("ada")
	r.press("ctrl+l")
	r.shows(lockedText, "The session keeps running")
	if !r.m.desk.on() || r.m.desk.run.cancelling {
		t.Fatal("keep: the session was stopped")
	}
	if strings.Contains(r.m.render(), "ada") {
		t.Errorf("the form is drawn:\n%s", r.m.render())
	}
	r.press("ctrl+r") // nothing runs behind the lock
	if r.m.run != nil {
		t.Fatal("a command ran while locked")
	}
	r.unlock("open")
	r.until("the unlock", func() bool { return !r.m.lock.on })
	r.shows("spo greet", "ada")
}

// The first q says that a session ends with the program; esc gives an attempt up.
//
// spec: SPO-Xmail-IF-046
func TestQuittingFromTheLock(t *testing.T) {
	r, _ := lockRig(t, LockOptions{})
	r.press("s")
	r.shows("Passphrase: ")
	r.press("pw", "enter")
	r.shows("session ON")
	r.press("ctrl+l")
	r.press("enter")
	r.shows(lockedText, "Passphrase:")
	r.press("esc")
	r.until("the attempt to end", func() bool { return r.m.lock.run == 0 })
	if !r.m.lock.on || r.m.lock.fails != 0 {
		t.Fatalf("giving up an attempt: %+v", r.m.lock)
	}
	r.press("q")
	r.shows("press q again")
	_, cmd := r.m.Update(keyMsg("q"))
	if cmd == nil || !r.m.quitted {
		t.Fatal("the second q did not quit")
	}
}
