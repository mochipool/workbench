//go:build !unix

package peertunnel

// LockFile has no locking on this platform.
func LockFile(string) (release func(), err error) { return func() {}, nil }
