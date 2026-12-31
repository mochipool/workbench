package initfiles

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

// The marker as it is on disk, and what is read of one that is not whole.
//
// spec: SPO-Xunlock-PRE-035
func TestTheMarker(t *testing.T) {
	d := Dir(filepath.Join(t.TempDir(), "a", "ws"))
	if err := d.MakeDir(); err != nil {
		t.Fatal(err)
	}
	if d.Has(custodyport.InitMarker) || d.Unfinished() != "" {
		t.Error("a marker where there is none")
	}
	at := time.Date(2026, 12, 24, 11, 0, 0, 0, time.FixedZone("", 3600))
	if err := d.Mark(custodyport.Unfinished{ID: "0102", Policy: "hardware", Started: at}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(string(d), "workspace.spo.init-pending")
	b, _ := os.ReadFile(path)
	st, err := os.Stat(path)
	if want := `{"policy":"hardware","started":"2026-12-24T10:00:00Z","id":"0102"}` + "\n"; string(b) != want || err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("%q %v", b, st.Mode())
	}
	if !d.Has(custodyport.InitMarker) || d.Unfinished() != "0102" {
		t.Error("the marker is not read back")
	}
	if err := d.Mark(custodyport.Unfinished{ID: "09"}); !os.IsExist(err) || d.Unfinished() != "0102" {
		t.Errorf("a marker took the place of another: %v", err)
	}
	for _, bad := range []string{"", "x", `{"policy":"hardware"}`, `{"id":5}`} {
		os.WriteFile(path, []byte(bad), 0o600)
		if id := d.Unfinished(); id != "" {
			t.Errorf("%q names %q", bad, id)
		}
	}
}

// Remove takes the files of the workspace and nothing beside them, and does not follow a
// link.
func TestRemoveStaysInTheDirectory(t *testing.T) {
	root := t.TempDir()
	d := Dir(filepath.Join(root, "ws"))
	if err := d.MakeDir(); err != nil {
		t.Fatal(err)
	}
	names := []string{"workspace.spo", "workspace.spo.head", "workspace.spo.head.lock", "workspace.spo-wal", "workspace.spo-shm", "workspace.spo-journal"}
	stay := []string{"workspace.spo.bak", "workspace.spo.head.old", "config.toml", "workspace.spo.init-pending", "notes"}
	for _, n := range append(append([]string{}, names[1:]...), stay...) {
		os.WriteFile(filepath.Join(string(d), n), []byte(n), 0o600)
	}
	outside := filepath.Join(root, "outside")
	os.WriteFile(outside, []byte("o"), 0o600)
	if err := os.Symlink(outside, filepath.Join(string(d), "workspace.spo")); err != nil {
		t.Fatal(err)
	}
	if !d.Has(custodyport.SealedFile) {
		t.Error("a link is not seen")
	}
	d.Remove(custodyport.SealedFile)
	for _, n := range names {
		if _, err := os.Lstat(filepath.Join(string(d), n)); err == nil {
			t.Errorf("%s stayed", n)
		}
	}
	for _, p := range append([]string{outside}, stay...) {
		if !filepath.IsAbs(p) {
			p = filepath.Join(string(d), p)
		}
		if _, err := os.Lstat(p); err != nil {
			t.Error(err)
		}
	}
	d.Remove(custodyport.SettingsFile, custodyport.InitMarker, custodyport.InitMarker)
	if d.Has(custodyport.SettingsFile) || d.Has(custodyport.InitMarker) {
		t.Error("the settings or the marker stayed")
	}
}
