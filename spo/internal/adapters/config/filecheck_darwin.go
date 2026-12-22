//go:build darwin

package config

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// On macOS an access control list can let another user write a file, or add
// and remove names in a directory, whatever the mode bits say. So the file and
// the workspace directory must have none (SPO-Xunlock-PRE-050). Both are asked
// through the descriptors the other checks used. A list that cannot be read, or
// an answer this code does not understand, is a refusal.
//
// Neither do owners mean anything on a volume that ignores ownership (the usual
// setting of an external drive and of many disk images): there the system gives
// every user the owner's rights and reports the asking user as the owner of
// every file, so the owner and mode checks pass for a file anybody can change.
// A file or directory on such a volume is refused, and so is one whose volume
// cannot be asked.
func beyondModeBitsOfThisSystem(f, d *os.File, dir string) error {
	checks := []struct {
		f           *os.File
		is, has, on string
	}{
		{f, "is", "has", "it"},
		{d, "is in " + dir + ", which is", "is in " + dir + ", the directory that has", "the directory"},
	}
	for _, c := range checks {
		flags, err := volumeFlags(c.f)
		if err != nil {
			return fmt.Errorf("%s on a volume this tool could not ask about (%v), so it cannot tell who can change the file", c.is, err)
		}
		if flags&unix.MNT_IGNORE_OWNERSHIP != 0 {
			return fmt.Errorf("%s on a volume that ignores ownership (every user has the owner's rights there, whatever the owner and the mode say; keep the workspace directory on a volume that does not, such as the one with your home directory)", c.is)
		}
	}
	for _, c := range checks {
		n, err := accessList(c.f)
		if err != nil {
			return fmt.Errorf("%s an access control list this tool could not read (%v), so it cannot tell who can change the file", c.has, err)
		}
		if n != 0 {
			return fmt.Errorf("%s an access control list (%d entries; a list can let another user change the file whatever the mode says, and this tool does not judge what a list says; see it with ls -le, remove it with chmod -N, or use a directory that has none)", c.has, n)
		}
	}
	return nil
}

// volumeFlags returns the mount flags of the volume the open file is on. A
// test's seam.
var volumeFlags = func(f *os.File) (uint32, error) {
	var st unix.Statfs_t
	for {
		err := unix.Fstatfs(int(f.Fd()), &st)
		runtime.KeepAlive(f)
		if err == unix.EINTR {
			continue
		}
		return st.Flags, err
	}
}

// accessList returns the number of entries of the access control list of the
// open file or directory.
//
// The standard library and golang.org/x/sys have no call for this, and the C
// library's (acl_get_fd_np) needs cgo, which this program is built without. So
// it is the system call fgetattrlist itself, by its number.
func accessList(f *os.File) (int, error) {
	list := unix.Attrlist{Bitmapcount: unix.ATTR_BIT_MAP_COUNT, Commonattr: unix.ATTR_CMN_EXTENDED_SECURITY}
	// room for the largest list (128 entries of 24 bytes) several times over
	buf := make([]byte, 16<<10)
	for {
		_, _, errno := syscall.Syscall6(unix.SYS_FGETATTRLIST, f.Fd(),
			uintptr(unsafe.Pointer(&list)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
		runtime.KeepAlive(f)
		switch {
		case errno == syscall.EINTR:
			continue
		case errno != 0:
			return 0, errors.New("fgetattrlist: " + errno.Error())
		}
		return accessListEntries(buf)
	}
}
