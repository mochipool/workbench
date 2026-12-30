//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// A KES agent's key in the TUI: the form certifies it, the output says where the
// certificate goes, and the home says that the key is not here, what comes first at
// the next rotation, and opens the form for it.
//
// spec: SPO-Xcustody-IF-020
func TestPTYCertifyAnAgentsKey(t *testing.T) {
	dir := hotPool(t)
	mustParty(t, dir, nil, nil, "party", "init", "--label", "desk")
	pair, err := native.KeyGen{}.GenerateKES(context.Background()) // the agent's
	if err != nil {
		t.Fatal(err)
	}
	defer pair.SKey.Destroy()
	files, genesis := t.TempDir(), writeGenesis(t)
	vkey, out := filepath.Join(files, "kes.vkey"), filepath.Join(files, "node.opcert")
	if err := os.WriteFile(vkey, pair.VKey, 0o600); err != nil {
		t.Fatal(err)
	}

	p := startTUI(t, dir, 40, 160)
	p.wait("up/down move")
	p.send("/")
	p.typeText("opcert issue")
	p.wait("opcert issue")
	p.send(keyEnter)
	p.wait("--kes-vkey-file")
	p.typeText(poolName)
	for range 4 {
		p.send(keyDown)
	}
	p.typeText(vkey)
	p.wait("--kes-vkey-file=" + vkey)
	p.send(keyDown)
	p.send(" ")
	p.wait("--offline")
	p.send(keyDown)
	p.typeText(out)
	p.send(keyDown)
	p.typeText(genesis)
	p.wait("--shelley-genesis=")
	t.Log("FILLED\n" + p.screen())
	p.send(keyCtrlR)
	p.wait("Passphrase:")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("Cold-key passphrase")
	p.typeText(testColdPass)
	p.send(keyEnter)
	p.wait("held elsewhere")
	p.wait("done")
	t.Log("DONE\n" + p.screen())
	if _, err := os.Stat(out); err != nil {
		t.Error(err)
	}
	p.send(keyEsc)
	p.send(keyEsc)

	p.send("/") // at the next rotation the file is forgotten
	p.typeText("opcert issue")
	p.send(keyEnter)
	p.wait("--kes-vkey-file")
	p.typeText(poolName)
	p.field("--offline", " ")
	p.submit("name its verification key file", [2]string{"Passphrase:", testPass})
	p.send(keyEsc)
	p.send(keyEsc)
	p.send("q")
	p.exited()
	p.checkRestored()
	p.noSecretAnywhere(testPass, testColdPass)
}

// The home for a key that a KES agent holds and that ends within days: it says that
// the key is not here and what comes first, there, and enter opens the form that
// certifies the next one.
//
// spec: SPO-Xmail-IF-706, SPO-Xcustody-IF-020
func TestPTYTheHomeSaysThatAKeyIsHeldElsewhere(t *testing.T) {
	dir := urgentPool(t, map[ports.NamedRef][]byte{{Name: "hurry", Kind: ports.KesVKey, Num: 3}: []byte("vkey")})
	p := startTUI(t, dir, 40, 160)
	p.wait("session off")
	p.send("o")
	p.wait("SESSION WAITS FOR AN ANSWER")
	p.typeText(testPass)
	p.send(keyEnter)
	p.wait("lists open")
	p.send("1")
	p.wait("hurry: KES key 003 expires in")
	p.wait("003 (held elsewhere)")
	p.wait("gen-staged-key")
	t.Log("HOME\n" + p.screen())
	p.send(keyEnter)
	p.wait("$ spo pool opcert issue -- hurry")
	t.Log("NEXT\n" + p.screen())
	p.send(keyEsc)
	p.send("q")
	p.exited()
	p.checkRestored()
	p.noSecretAnywhere(testPass)
}
