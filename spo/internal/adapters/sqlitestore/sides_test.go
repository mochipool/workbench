package sqlitestore

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports"
)

func sides(path string) (out []string) {
	for _, s := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + s); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// SQLite's -wal and -shm end with the handle that made them, whatever it did and
// however it ended, and also when a reader outlives the writer.
//
// spec: SPO-Xstate-INV-650
func TestNoSideFileOutlivesItsHandle(t *testing.T) {
	s, p, _ := scratch(t)
	put(t, s, counter, "1")
	s.Close()
	none := func(what string) {
		t.Helper()
		if l := sides(p); len(l) != 0 {
			t.Errorf("%s left %v", what, l)
		}
	}
	none("a writer")
	if _, err := VerifyFileDetailed(p, pw()); err != nil {
		t.Fatal(err)
	}
	none("store verify")
	if _, err := VerifyFilePayloads(p, pw()); err != nil {
		t.Fatal(err)
	}
	none("store verify --deep")
	if _, err := Open(p, passphrase("wrong")); err == nil {
		t.Fatal("a wrong passphrase opened it")
	}
	none("a wrong passphrase")

	ro, err := OpenWithOptions(p, pw(), OpenOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	w, err := Open(p, pw())
	if err != nil {
		t.Fatal(err)
	}
	put(t, w, counter, "2")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if hasWAL(p) {
		t.Error("the writer left its log to the reader")
	}
	if n, err := get(ro, counter); err != nil || string(n) != "2" {
		t.Errorf("the reader sees %q: its files were taken away while it used them", n)
	}
	ro.Close()
	none("a reader that closed after the writer")
}

// What a killed writer committed is in the log. A command that only reads sees it,
// changes neither the file nor the log, and the next writer folds it.
//
// spec: SPO-Xstate-INV-650, SPO-Xstate-SEC-651
func TestTheLogOfAKilledWriterIsKeptAndSealed(t *testing.T) {
	s, p, _ := scratch(t)
	putSecret(t, s, rf("w", ports.AddrSKey), "payment-key-bytes-in-the-log")
	put(t, s, counter, "7")
	if !hasWAL(p) {
		t.Fatal("this test needs a log that holds something")
	}
	// the state of the directory if the process were killed now
	killed := filepath.Join(t.TempDir(), "k.spo")
	for _, x := range []string{"", "-wal", "-shm", ".head"} {
		b := readAll(t, p+x)
		for what, clear := range map[string]string{"the secret": "payment-key-bytes-in-the-log", "the passphrase": testPass} {
			if bytes.Contains(b, []byte(clear)) {
				t.Errorf("workspace%s holds %s in clear", x, what)
			}
		}
		if err := os.WriteFile(killed+x, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	log := readAll(t, killed+"-wal")
	if _, err := VerifyFileDetailed(killed, pw()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(log, readAll(t, killed+"-wal")) {
		t.Error("a command that only reads changed the log")
	}
	w, err := Open(killed, pw())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := get(w, counter); err != nil || string(n) != "7" {
		t.Errorf("the counter is %q", n)
	}
	w.Close()
	if l := sides(killed); len(l) != 0 {
		t.Errorf("a writer left %v", l)
	}
}
