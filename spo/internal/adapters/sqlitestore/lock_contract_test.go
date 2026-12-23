//go:build unix

package sqlitestore

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The lock of the workspace file, as the store uses it, on every platform it
// has one. On macOS it is another kind of lock than on Linux (lock_darwin.go),
// and this is what both must do.
func TestTheFileLockExcludesAsTheStoreNeeds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.spo")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := lockFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := lockFile(path, false)
	if err != nil {
		t.Fatalf("a second shared lock in one process: %v", err)
	}
	if _, err := lockFile(path, true); !errors.Is(err, ErrLocked) {
		t.Fatalf("an exclusive lock beside two shared ones: %v", err)
	}
	// a refused upgrade keeps the shared lock
	if err := upgradeLock(a); !errors.Is(err, ErrLocked) || errors.Is(err, ErrLockLost) {
		t.Fatalf("an upgrade beside another holder: %v", err)
	}
	b.Close()
	if _, err := lockFile(path, true); !errors.Is(err, ErrLocked) {
		t.Fatalf("the shared lock was lost by the refused upgrade: %v", err)
	}
	if err := upgradeLock(a); err != nil {
		t.Fatalf("an upgrade with no other holder: %v", err)
	}
	if _, err := lockFile(path, false); !errors.Is(err, ErrLocked) {
		t.Fatalf("a shared lock beside the exclusive one: %v", err)
	}
	if err := downgradeLock(a); err != nil {
		t.Fatal(err)
	}
	c, err := lockFile(path, false)
	if err != nil {
		t.Fatalf("a shared lock after the downgrade: %v", err)
	}
	c.Close()
	if _, err := lockFile(path, true); !errors.Is(err, ErrLocked) {
		t.Fatalf("the downgrade left no lock: %v", err)
	}
	// closing the handle is the release
	a.Close()
	x, err := lockFile(path, true)
	if err != nil {
		t.Fatalf("an exclusive lock on a file nobody holds: %v", err)
	}
	x.Close()
}

// The regression of issue 73: with the file lock held, shared or exclusive,
// SQLite still gets its own exclusive lock on the same file. It needs it to
// leave or enter WAL mode, to write without a WAL and to rebuild the file,
// which is what a restore, a file of an older format and the end of a rotation
// do. A flock on the file refused all of that on macOS.
func TestSQLiteLocksItsFileUnderTheFileLock(t *testing.T) {
	for _, exclusive := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "w.spo")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := lockFile(path, exclusive)
		if err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(0)")
		if err != nil {
			t.Fatal(err)
		}
		db.SetMaxOpenConns(1)
		for _, q := range []string{
			`PRAGMA journal_mode=DELETE`,
			`CREATE TABLE t (v)`,
			`BEGIN EXCLUSIVE`, `INSERT INTO t VALUES (1)`, `COMMIT`,
			`PRAGMA journal_mode=WAL`,
			`INSERT INTO t VALUES (2)`,
			`PRAGMA wal_checkpoint(TRUNCATE)`,
			`PRAGMA journal_mode=DELETE`,
			`VACUUM`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("exclusive file lock %v: %s: %v", exclusive, q, err)
			}
		}
		var mode string
		if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "delete" {
			t.Fatalf("exclusive file lock %v: journal mode %q, %v", exclusive, mode, err)
		}
		db.Close()
		// and SQLite's locks took nothing from the file lock
		if _, err := lockFile(path, true); !errors.Is(err, ErrLocked) {
			t.Fatalf("the file lock did not survive SQLite's use of the file: %v", err)
		}
		l.Close()
	}
}

// A file that cannot be opened for writing is locked shared; a change to it is
// refused, and the refusal is not the loss of the lock. Root opens any file
// for writing, so run as root this shows only that nothing is reported lost;
// the refusal itself is seen by an ordinary user on macOS.
func TestALockOnAFileNotOpenForWritingIsNeverReportedLost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "w.spo")
	if err := os.WriteFile(path, nil, 0o400); err != nil {
		t.Fatal(err)
	}
	l, err := lockFile(path, false)
	if err != nil {
		t.Fatalf("a shared lock on a read-only file: %v", err)
	}
	defer l.Close()
	err = upgradeLock(l)
	if errors.Is(err, ErrLockLost) || errors.Is(err, ErrLocked) {
		t.Fatalf("the upgrade on a read-only file: %v", err)
	}
	if err != nil && !errors.Is(err, ErrNotWritable) {
		t.Fatalf("the upgrade on a read-only file was refused with %v", err)
	}
	if err != nil {
		// the shared lock is still held, and an exclusive lock by another
		// handle is refused for the same reason and not as a bare errno
		if _, err := lockFile(path, true); !errors.Is(err, ErrNotWritable) {
			t.Fatalf("an exclusive lock on a read-only file: %v", err)
		}
		return
	}
	if _, err := lockFile(path, true); err == nil {
		t.Fatal("a second handle locked the file exclusively")
	}
}
