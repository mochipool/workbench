//go:build darwin

package sqlitestore

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// On macOS a flock and a fcntl lock on one file are in one list and conflict,
// also inside one process, so a flock on the workspace file (lock_flock.go)
// stops SQLite wherever it needs its own exclusive lock: opening a file that is
// not in WAL mode yet, the end of a rotation, a restore. The lock here is of the
// same kind as flock in what matters, it belongs to the open file and not to the
// process, and it covers one byte that SQLite never locks.
const (
	// fOFDSetLk is F_OFD_SETLK of <sys/fcntl.h>: a lock of the open file
	// description, taken without waiting. golang.org/x/sys does not name it.
	fOFDSetLk = 90
	// lockByte is far behind every byte SQLite locks (its lock page starts at
	// 1 GiB) and behind the end of any file.
	lockByte = int64(1) << 62
)

func setLock(f *os.File, typ int16) error {
	for {
		err := unix.FcntlFlock(f.Fd(), fOFDSetLk, &unix.Flock_t{Type: typ, Whence: 0, Start: lockByte, Len: 1})
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// busy reports that err is the refusal of a lock somebody else holds.
func busy(err error) bool { return errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) }

// lockFile takes an advisory lock on the workspace file itself. Open handles
// hold it shared for their lifetime; a restore holds it exclusive while it swaps
// the file in. It fails at once, with ErrLocked, instead of waiting. It also
// fails when the path was replaced between opening and locking.
//
// An exclusive lock of this kind needs the file open for writing, so the file
// is opened so where that is allowed; nothing is written through it. A file
// that cannot be opened for writing can be locked shared only: an exclusive
// lock on it is ErrNotWritable.
func lockFile(path string, exclusive bool) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		f, err = os.Open(path)
	}
	if err != nil {
		return nil, err
	}
	how := int16(unix.F_RDLCK)
	if exclusive {
		how = unix.F_WRLCK
	}
	if err := setLock(f, how); err != nil {
		notWritable := errors.Is(err, unix.EBADF) && readOnly(f)
		f.Close()
		switch {
		case busy(err):
			return nil, ErrLocked
		case notWritable:
			return nil, fmt.Errorf("%w: %s", ErrNotWritable, path)
		}
		return nil, fmt.Errorf("sqlitestore: locking %s: %w", path, err)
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
// another, holds the file; the shared lock is then still held (the kernel
// changes nothing when it refuses). A descriptor that is not open for writing
// is ErrNotWritable, with the shared lock still held as well. Any other failure
// is ErrLockLost, so the caller refuses every later operation.
func upgradeLock(f *os.File) error {
	err := setLock(f, unix.F_WRLCK)
	switch {
	case err == nil:
		return nil
	case busy(err):
		return ErrLocked
	case errors.Is(err, unix.EBADF) && readOnly(f):
		// the file could not be opened for writing (lockFile): nothing was
		// taken or lost, and a change to such a file would fail anyway
		return ErrNotWritable
	}
	return fmt.Errorf("%w: %w", ErrLockLost, err)
}

// readOnly reports that f is an open descriptor that is not open for writing.
// A closed descriptor is not: its lock is gone.
func readOnly(f *os.File) bool {
	fl, err := unix.FcntlInt(f.Fd(), unix.F_GETFL, 0)
	return err == nil && fl&unix.O_ACCMODE == unix.O_RDONLY
}

// downgradeLock turns the exclusive lock back into a shared one, in one step.
func downgradeLock(f *os.File) error { return setLock(f, unix.F_RDLCK) }
