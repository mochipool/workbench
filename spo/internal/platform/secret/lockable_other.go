//go:build !unix

package secret

// lockableBySystem: nothing to ask on a platform without mlock.
func lockableBySystem(int) error { return nil }
