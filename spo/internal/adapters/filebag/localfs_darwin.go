package filebag

import (
	"os"

	"golang.org/x/sys/unix"
)

// localFS refuses a directory (asked of the open descriptor) on a file system
// that the kernel does not mark local, or that a userspace program serves. It
// cannot see a sync client that copies a local directory to other machines.
func localFS(dir *os.File) error {
	var s unix.Statfs_t
	if err := unix.Fstatfs(int(dir.Fd()), &s); err != nil {
		return err
	}
	return darwinLocalFS(s.Flags&unix.MNT_LOCAL != 0, unix.ByteSliceToString(s.Fstypename[:]))
}
