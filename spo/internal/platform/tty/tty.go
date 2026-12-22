//go:build linux || darwin

// Package tty is the few terminal ioctls the program makes. Their request
// numbers differ between Linux and darwin.
package tty

import "golang.org/x/sys/unix"

// Get returns the terminal settings of fd. It fails when fd is not a terminal.
func Get(fd int) (*unix.Termios, error) { return unix.IoctlGetTermios(fd, getTermios) }

// Set applies the terminal settings at once.
func Set(fd int, t *unix.Termios) error { return unix.IoctlSetTermios(fd, setTermios, t) }

// IsTerminal says whether fd is a terminal.
func IsTerminal(fd int) bool {
	_, err := Get(fd)
	return err == nil
}
