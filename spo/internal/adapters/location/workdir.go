//go:build linux || darwin

package location

import (
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// WorkPrefix begins the name of every WorkDir.
const WorkPrefix = "spo-state-"

// WorkDir is a private directory with a lock that lives as long as its owner, so
// that what a killed process left (sealed files only) is removed by the next one
// and a live one is never touched.
type WorkDir struct {
	Dir  string
	lock *os.File
}

// NewWorkDir makes one, and removes those whose owner is gone.
func NewWorkDir() (*WorkDir, error) {
	sweepWorkDirs()
	d, err := os.MkdirTemp("", WorkPrefix)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(d, "lock"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err == nil {
		if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			f.Close()
		}
	}
	if err != nil {
		os.RemoveAll(d)
		return nil, err
	}
	return &WorkDir{Dir: d, lock: f}, nil
}

// Remove ends it.
func (w *WorkDir) Remove() error {
	err := os.RemoveAll(w.Dir)
	w.lock.Close()
	return err
}

func sweepWorkDirs() {
	m, _ := filepath.Glob(filepath.Join(os.TempDir(), WorkPrefix+"*"))
	for _, p := range m {
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
			continue
		}
		f, err := os.OpenFile(filepath.Join(p, "lock"), os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue // being made, or not one of ours
		}
		if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
			os.RemoveAll(p)
		}
		f.Close()
	}
}
