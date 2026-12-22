//go:build !unix

package sqlitestore

import (
	"errors"
	"os"
)

var errNoLock = errors.New("a sealed store cannot be locked or its owner checked on this platform, so it is not opened")

const openHeadFlags = 0

var currentUID = os.Getuid

func checkOwner(string, os.FileInfo) error { return errNoLock }

// lockFile refuses: there is no lock here.
func lockFile(string, bool) (*os.File, error) { return nil, errNoLock }

func upgradeLock(*os.File) error   { return errNoLock }
func downgradeLock(*os.File) error { return errNoLock }

// withHeadLock refuses: there is no lock here.
func withHeadLock(string, func() error) error { return errNoLock }
