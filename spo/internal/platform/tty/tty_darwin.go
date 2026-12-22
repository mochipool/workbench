package tty

import "golang.org/x/sys/unix"

const (
	getTermios = unix.TIOCGETA
	setTermios = unix.TIOCSETA
)

// FlushInput drops the input of the terminal fd that was not read yet.
// TIOCFLUSH takes a pointer to the queues to flush; TCIFLUSH has the value of
// FREAD, the input queue.
func FlushInput(fd int) error { return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, unix.TCIFLUSH) }
