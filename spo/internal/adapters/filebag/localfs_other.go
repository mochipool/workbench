//go:build !linux && !darwin

package filebag

import (
	"errors"
	"os"
)

// localFS cannot tell a remote file system on this platform, so it refuses.
func localFS(*os.File) error {
	return errors.New("this platform cannot tell whether it is a local directory")
}
