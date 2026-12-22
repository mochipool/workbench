package filebag

import (
	"fmt"
	"strings"
)

// darwinLocalFS judges a mount of macOS by its MNT_LOCAL flag and type name.
// NFS, SMB, AFP and WebDAV mounts lack the flag. A FUSE mount (macFUSE, sshfs,
// a cloud drive) may set it, so it is refused by name.
func darwinLocalFS(local bool, typeName string) error {
	if !local || strings.Contains(strings.ToLower(typeName), "fuse") {
		return fmt.Errorf("it is on a %q file system, which is not a local directory", typeName)
	}
	return nil
}
