//go:build unix

package secret

import "golang.org/x/sys/unix"

// lockableBySystem maps size bytes, locks them and lets them go again: the
// question whether the system will lock that much more for this process now.
func lockableBySystem(size int) error {
	mem, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err != nil {
		return err
	}
	defer unix.Munmap(mem)
	if err := unix.Mlock(mem); err != nil {
		return err
	}
	return unix.Munlock(mem)
}
