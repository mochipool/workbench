//go:build !unix

package peertunnel

import "errors"

// ErrInUse: another process of this workspace runs its tunnel.
var ErrInUse = errors.New("another spo process of this workspace is using its tunnel")

// LockFile refuses: without a lock two processes could run one device's tunnel,
// which makes the device unreachable.
//
// spec: SPO-Xpeerlink-INV-203
func LockFile(string) (release func(), err error) {
	return nil, errors.New("the tunnel lock is not built for this platform, so no tunnel is started")
}
