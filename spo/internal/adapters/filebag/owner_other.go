//go:build !unix

package filebag

import (
	"errors"
	"os"
)

var errNoOwner = errors.New("file owners and modes cannot be checked on this platform")

func ownedByMe(os.FileInfo) error { return errNoOwner }

// CheckAncestors cannot judge the ancestors on this platform, so it refuses.
func CheckAncestors(string) error { return errNoOwner }

func sameFile(a, b os.FileInfo) bool { return os.SameFile(a, b) }
