//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The home of the real binary on a terminal of 80 by 24: with the workspace held
// open, a pool whose KES key ends within days is a row of the block, with its
// badge and its words, and a badge of the status bar; quitting leaves no secret.
//
// spec: SPO-Xmail-IF-706, SPO-Xmail-IF-707
func TestPTYTheHomeShowsAnUrgentKESKey(t *testing.T) {
	dir := urgentPool(t, nil)

	p := startTUI(t, dir, small, narrow)
	p.wait("session off")
	p.wait("Open the workspace: s starts the session")
	p.send("o") // the lists hold the workspace open, as a session does
	p.wait("SESSION WAITS FOR AN ANSWER")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("lists open")
	p.send("1")
	p.wait("Needs attention")
	p.wait("URGENT  hurry: KES key 003 expires in") // the badge, then its row
	p.wait("KES URGENT: hurry")
	if d := os.Getenv("SPO_TUI_EVIDENCE"); d != "" { // the screen as the terminal showed it, kept out of the repository
		_ = os.WriteFile(filepath.Join(d, "pty-home-80x24.txt"), []byte(p.screen()), 0o644)
	}
	p.send("2") // the badge is on every screen
	p.wait("Inbox")
	p.wait("KES URGENT: hurry")
	p.send("q")
	p.exited()
	p.checkRestored()
	p.noSecretAnywhere(testPass)
}

// urgentPool is a workspace whose pool hurry has a KES key that ends within days, and
// the records of more.
func urgentPool(t *testing.T, more map[ports.NamedRef][]byte) string {
	t.Helper()
	dir := copyWorkspace(t)
	mustParty(t, dir, nil, nil, "party", "init", "--label", "desk")
	// key 003 of hurry ends at the start of the KES period after the next one, by
	// the genesis values of preview: between a day and a half and three days on
	const name, period = "hurry", 129600 * time.Second
	start := time.Date(2022, 10, 25, 0, 0, 0, 0, time.UTC)
	expire := uint64(time.Since(start)/period) + 2
	e := pool.KesExpiry{LatestKESFileIndex: 3, CurrentKESPeriod: expire - 62, ExpireKESPeriod: expire, ExpireKESDate: start.Add(time.Duration(expire) * period)}
	st := storeOf(t, dir)
	if err := st.Update(context.Background(), func(w ports.NamedWriter) error {
		for r, b := range map[ports.NamedRef][]byte{
			{Name: name, Kind: ports.NodeVKey}:       []byte("vkey"),
			{Name: name, Kind: ports.KesExpire}:      e.JSON(),
			{Name: name, Kind: ports.KesCounter}:     pool.FormatCounter(3),
			{Name: name, Kind: ports.KesCounterNext}: pool.FormatCounter(4),
			{Name: name, Kind: ports.NodeCounter}:    pool.IssueCounter{Next: 6}.Envelope(),
		} {
			if err := w.Put(r, b); err != nil {
				return err
			}
		}
		for r, b := range more {
			if err := w.Put(r, b); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	return dir
}
