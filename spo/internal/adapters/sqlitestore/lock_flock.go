//go:build unix && !darwin

package sqlitestore

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// lockFile takes an advisory flock on the workspace file itself (SQLite uses
// fcntl locks, which do not interact with flock on Linux; on macOS they do, and
// lock_darwin.go has another lock). Open handles hold it shared
// for their lifetime; a restore holds it exclusive while it swaps the file in.
// It fails at once, with ErrLocked, instead of waiting. It also fails when the
// path was replaced between opening and locking.
func lockFile(path string, exclusive bool) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	if err := unix.Flock(int(f.Fd()), how|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	a, err := f.Stat()
	b, err2 := os.Lstat(path)
	if err != nil || err2 != nil || !os.SameFile(a, b) {
		f.Close()
		return nil, fmt.Errorf("%w: the file was replaced while opening", ErrLocked)
	}
	return f, nil
}

// upgradeLock turns the shared lock f holds into an exclusive one without
// waiting. It fails with ErrLocked while any other handle, in this process or
// another, holds the file. flock conversions are not atomic: the kernel drops
// the shared lock before it tries for the exclusive one, so after a failure
// the shared lock is taken again (without waiting; if that fails too, someone
// else got the file in between). Both that and any failure other than
// "would block" (after which nobody knows whether the shared lock is still
// held) are ErrLockLost, so the caller refuses every later operation.
func upgradeLock(f *os.File) error {
	err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err == nil {
		return nil
	}
	if !errors.Is(err, unix.EWOULDBLOCK) {
		return fmt.Errorf("%w: %w", ErrLockLost, err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		return fmt.Errorf("%w: %w (the shared lock could not be taken again: %v)", ErrLockLost, ErrLocked, err)
	}
	return ErrLocked
}

// downgradeLock turns the exclusive lock back into a shared one. If somebody
// takes the file in the instant between the two steps, this handle is left
// without a lock and the error says so.
func downgradeLock(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
}
