//go:build linux

package main

import (
	"strings"
	"testing"
)

// The guided import on a real pseudo-terminal: reach it from the form of
// `workspace import`, add two folders by typed path, see what was found, select,
// read the plan with the descriptor rewrite, confirm, and find the pool in the
// workspace with the flat names. The passphrase is asked in a hidden modal each
// time the command opens the workspace.
//
// spec: SPO-Xmulti-IF-003, SPO-Xmulti-OUT-009
func TestPTYGuidedImport(t *testing.T) {
	if testing.Short() {
		t.Skip("long: a whole session on a pseudo-terminal")
	}
	_, pools, wallets := nestedUpstream(t)
	dir := copyWorkspace(t)
	p := startTUI(t, dir, rows, cols)
	p.wait("up/down move")
	p.send("/")
	p.typeText("workspace imp")
	p.send(keyEnter)
	p.wait("ctrl+g guided import")
	p.send("\x07") // ctrl+g
	p.wait("Folders to read")
	p.send("a")
	p.typeText(pools)
	p.send(keyEnter)
	p.send("a")
	p.typeText(wallets)
	p.send(keyEnter)
	p.wait(wallets)
	p.send(keyEnter)
	p.wait("Passphrase")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("Owners found")
	p.wait("quartz-owner")
	p.send("a") // every owner that can be imported
	p.send(keyEnter)
	p.wait("Passphrase")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("What the import would do")
	p.wait("Changes to pool descriptors")
	p.wait(`"../wallets/quartz-owner" -> "quartz-owner"`)
	p.wait("The same import on the command line")
	p.send(keyEnter)
	p.wait("Passphrase")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("Cold-key passphrase") // the pool's cold key is sealed under a sub-key of its own
	p.typeText(testColdPass)
	p.send(keyEnter)
	p.wait("Repeat it")
	p.typeText(testColdPass)
	p.send(keyEnter)
	p.wait("2 owner(s) of 2 imported")
	p.send(keyEsc) // back to the menu, still searching
	p.send(keyEsc) // end the search
	p.send("q")
	if st := p.exited(); !st.Success() {
		t.Fatalf("spo tui exited with %v", st)
	}
	p.checkRestored()
	p.noSecretAnywhere(testPass, "battery staple", testColdPass)

	desc, err := withPass(t, dir, testPass, "pool", "descriptor", "show", "p")
	if err != nil {
		t.Fatalf("%v\n%s", err, desc)
	}
	mustHave(t, desc, `"ownerName": "quartz-owner"`, `"poolRewards": "quartz-owner"`)
	if strings.Contains(desc, "..") {
		t.Errorf("the descriptor still names a path:\n%s", desc)
	}
}
