package sqlitestore

import (
	"os"
	"path/filepath"
	"testing"
)

// RemoveRetired deletes exactly what Retire put aside: a file in another state, of
// another workspace, or that cannot be read stays, and what a kill inside Retire or
// inside the removal left is found.
//
// spec: SPO-Xstate-INV-651
func TestRemoveRetired(t *testing.T) {
	s, p, _ := scratch(t)
	put(t, s, counter, "1")
	old := filepath.Join(filepath.Dir(p), "older")
	if err := s.Backup(ctx, old); err != nil {
		t.Fatal(err)
	}
	put(t, s, counter, "2")
	seq, mac := s.Head()
	h := Head{Seq: seq, MAC: mac}
	ws := s.ws
	s.Close()
	_, oh, err := InspectHead(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(old, RetiredPath(p, oh, 1)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p+".moved-7", []byte("no workspace"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := RetiredPath(p, h, 1)
	if err := Retire(p, dest, ws, h); err != nil {
		t.Fatal(err)
	}
	// killed inside Retire: the head record was not renamed
	if err := os.Rename(headPath(dest), headPath(p)); err != nil {
		t.Fatal(err)
	}
	if o, err := RemoveRetired(p, []byte("another workspace"), h); err != nil || len(o) != 3 {
		t.Fatalf("%v %v", o, err)
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatal("a copy of another workspace was deleted")
	}
	for range 2 { // again after it is done: nothing to do
		o, err := RemoveRetired(p, ws, h)
		if err != nil || len(o) != 2 {
			t.Fatalf("%v %v", o, err)
		}
		for _, gone := range []string{dest, headPath(dest), headPath(p), headPath(p) + ".lock"} {
			if _, err := os.Lstat(gone); err == nil {
				t.Errorf("%s is still there", filepath.Base(gone))
			}
		}
	}
	// beside a workspace that is in use the head record is that workspace's
	if err := os.Rename(RetiredPath(p, oh, 1), p); err != nil {
		t.Fatal(err)
	}
	openAt2(t, p).Close()
	if _, err := RemoveRetired(p, ws, h); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(headPath(p)); err != nil {
		t.Error("the head record of a workspace in use was deleted")
	}
}
