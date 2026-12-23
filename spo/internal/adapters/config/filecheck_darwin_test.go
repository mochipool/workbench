//go:build darwin

package config

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// chmod runs the system's chmod, which is how a user sets and removes an
// access control list.
func chmod(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("/bin/chmod", args...).CombinedOutput(); err != nil {
		t.Fatalf("chmod %v: %v: %s", args, err, out)
	}
}

func entries(t *testing.T, path string) int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n, err := accessList(f)
	if err != nil {
		t.Fatalf("reading the access control list of %s: %v", path, err)
	}
	return n
}

// The reading of access control lists against the system itself: chmod sets
// them, and the count read back is the count set, for a file and a directory.
//
// spec: SPO-Xunlock-PRE-050
func TestAccessListsAreReadFromTheSystem(t *testing.T) {
	dir := writeConfig(t, 0o700, 0o600)
	file := Path(dir)
	if n := entries(t, file); n != 0 {
		t.Fatalf("a new private file has %d entries", n)
	}
	if n := entries(t, dir); n != 0 {
		t.Fatalf("a new private directory has %d entries", n)
	}
	chmod(t, "+a", "everyone allow write", file)
	if n := entries(t, file); n != 1 {
		t.Fatalf("after one entry was added the file has %d", n)
	}
	chmod(t, "+a", "everyone deny delete", file)
	if n := entries(t, file); n != 2 {
		t.Fatalf("after a second entry was added the file has %d", n)
	}
	chmod(t, "-N", file)
	if n := entries(t, file); n != 0 {
		t.Fatalf("after the list was removed the file has %d entries", n)
	}
	chmod(t, "+a", "everyone allow add_file,delete_child", dir)
	if n := entries(t, dir); n != 1 {
		t.Fatalf("after one entry was added the directory has %d", n)
	}
}

// A file or a workspace directory with an access control list names no backend
// and no location, whatever its mode says; without the list it does. A rewrite
// of such a file is refused.
//
// spec: SPO-Xunlock-PRE-050, SPO-Xunlock-PRE-051
func TestAnAccessControlListMakesTheFileUntrusted(t *testing.T) {
	dir := writeConfig(t, 0o700, 0o600)
	file := Path(dir)
	trusted := func(when string) {
		t.Helper()
		c, err := Load(dir)
		if err != nil || c.Untrusted != nil || c.Vault == nil {
			t.Fatalf("%s: %v, untrusted %v", when, err, c.Untrusted)
		}
	}
	refused := func(when string, want ...string) {
		t.Helper()
		c, err := Load(dir)
		if err != nil || !errors.Is(c.Untrusted, ErrUntrustedFile) || errors.Is(c.Untrusted, ErrPlatformUnchecked) {
			t.Fatalf("%s: %v, untrusted %v", when, err, c.Untrusted)
		}
		for _, w := range append(want, "access control list", "chmod -N") {
			if !strings.Contains(c.Untrusted.Error(), w) {
				t.Errorf("%s: the refusal does not say %q: %v", when, w, c.Untrusted)
			}
		}
		if c.Vault == nil {
			t.Errorf("%s: the settings were not read", when)
		}
		if c.RewriteRefusal() == nil {
			t.Errorf("%s: a rewrite is not refused", when)
		}
		if err := Save(dir, c); err == nil {
			t.Errorf("%s: a save went through", when)
		}
	}
	trusted("a private file in a private directory")

	chmod(t, "+a", "everyone allow write", file)
	refused("a file others may write by its list", "1 entries")
	chmod(t, "-N", file)
	trusted("after the file's list was removed")

	// an entry that grants nothing is refused as well: the list is not judged
	chmod(t, "+a", "everyone deny delete", file)
	refused("a file with an entry that denies")
	chmod(t, "-N", file)

	chmod(t, "+a", "everyone allow add_file,delete_child", dir)
	refused("a directory in which others may replace the file", "the directory that has")
	chmod(t, "-N", dir)
	trusted("after the directory's list was removed")

	// a list the directory hands down: a file made after it carries the entry
	chmod(t, "+a", "everyone allow write,file_inherit", dir)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(vaultText), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := entries(t, file); n != 1 {
		t.Fatalf("the file made under an inheritable entry has %d entries", n)
	}
	chmod(t, "-N", dir)
	refused("a file that inherited an entry from its directory")
	chmod(t, "-N", file)
	trusted("after every list was removed")
}

// On a volume that ignores ownership every user has the owner's rights, and
// the system reports whoever asks as the owner: such a file names no backend
// and no location, and its rewrite is refused. A volume that cannot be asked
// is refused as well.
//
// spec: SPO-Xunlock-PRE-050, SPO-Xunlock-PRE-051
func TestAVolumeThatIgnoresOwnershipMakesTheFileUntrusted(t *testing.T) {
	dir := writeConfig(t, 0o700, 0o600)
	saved := volumeFlags
	t.Cleanup(func() { volumeFlags = saved })
	real := saved
	for name, c := range map[string]struct {
		flags func(f *os.File) (uint32, error)
		want  string
	}{
		"the file's and the directory's volume": {func(f *os.File) (uint32, error) {
			fl, err := real(f)
			return fl | unix.MNT_IGNORE_OWNERSHIP, err
		}, "ignores ownership"},
		"a volume that cannot be asked": {func(*os.File) (uint32, error) { return 0, unix.EIO }, "could not ask about"},
	} {
		volumeFlags = c.flags
		cfg, err := Load(dir)
		if err != nil || !errors.Is(cfg.Untrusted, ErrUntrustedFile) || errors.Is(cfg.Untrusted, ErrPlatformUnchecked) ||
			!strings.Contains(cfg.Untrusted.Error(), c.want) {
			t.Errorf("%s: %v, untrusted %v", name, err, cfg.Untrusted)
			continue
		}
		if cfg.RewriteRefusal() == nil || Save(dir, cfg) == nil {
			t.Errorf("%s: a rewrite is not refused", name)
		}
	}
	volumeFlags = saved
	if cfg, err := Load(dir); err != nil || cfg.Untrusted != nil {
		t.Fatalf("on the real volume: %v, untrusted %v", err, cfg.Untrusted)
	}
}

// The same against the system: a disk image attached without owners is such a
// volume. Where no image can be made or attached (hdiutil is not allowed in
// every build sandbox) the test says so and is skipped; the test above does
// not depend on it.
//
// spec: SPO-Xunlock-PRE-050
func TestADiskImageWithoutOwnersIsRefused(t *testing.T) {
	work := t.TempDir()
	img := filepath.Join(work, "v.dmg")
	mnt := filepath.Join(work, "mnt")
	if err := os.Mkdir(mnt, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/hdiutil", "create", "-size", "4m", "-fs", "HFS+", "-volname", "spotest", img).CombinedOutput(); err != nil {
		t.Skipf("no disk image can be made here: %v: %s", err, out)
	}
	if out, err := exec.Command("/usr/bin/hdiutil", "attach", "-owners", "off", "-nobrowse", "-mountpoint", mnt, img).CombinedOutput(); err != nil {
		t.Skipf("no disk image can be attached here: %v: %s", err, out)
	}
	t.Cleanup(func() { exec.Command("/usr/bin/hdiutil", "detach", "-force", mnt).Run() })
	dir := filepath.Join(mnt, "ws")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(Path(dir), []byte(vaultText), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil || !errors.Is(cfg.Untrusted, ErrUntrustedFile) || !strings.Contains(cfg.Untrusted.Error(), "ignores ownership") {
		t.Fatalf("a private file on a volume without owners: %v, untrusted %v", err, cfg.Untrusted)
	}
	if cfg.Vault == nil || cfg.RewriteRefusal() == nil {
		t.Errorf("settings read: %v; rewrite refusal: %v", cfg.Vault != nil, cfg.RewriteRefusal())
	}
}
