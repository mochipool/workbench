//go:build unix

package peertunnel

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// ErrInUse: another process of this workspace runs its tunnel.
var ErrInUse = errors.New("another spo process of this workspace is using its tunnel (spo session, spo serve, or the older spo party serve and connect): two at once would make this device unreachable. Stop the other one first")

// LockFile takes an exclusive advisory lock on the file at path, made if it is
// not there, without waiting. The kernel drops it when the process ends. The file
// is empty and stays.
//
// spec: SPO-Xpeerlink-INV-203
func LockFile(path string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the tunnel lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrInUse
		}
		return nil, fmt.Errorf("the tunnel lock: %w", err)
	}
	return func() { f.Close() }, nil
}
