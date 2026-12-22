package sqlitestore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// This file is what a workspace whose state is not the file in the workspace
// directory needs from this package: head records that are kept apart from the
// file they are about, and the retirement of a file whose state moved elsewhere.

// ReadHeadRecord reads the head record beside path (<path>.head), with the
// checks of the head file. found is false when there is none.
func ReadHeadRecord(path string) (ws []byte, h Head, found bool, err error) {
	return readHeadFile(path)
}

// WriteHeadRecord replaces the head record beside path, whatever it says.
func WriteHeadRecord(path string, ws []byte, h Head) error { return writeHeadFile(path, ws, h) }

// AdvanceHeadRecord moves the head record beside path forward; a record of the
// same workspace at the same or a later sequence number is left as it is.
func AdvanceHeadRecord(path string, ws []byte, h Head) error { return advanceHeadFile(path, ws, h) }

// ErrMovedOn: the workspace file is not in the state the caller named.
var ErrMovedOn = errors.New("sqlitestore: the workspace changed meanwhile")

// Retire renames the workspace file at path (and its head file) to dest, which
// must not exist, so that no command opens it any more. It does so only while
// nobody else has the file open and while it is still in the state want of
// workspace ws: a change made after that state was copied is never put aside
// unseen. Nothing is deleted.
func Retire(path, dest string, ws []byte, want Head) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if err := checkFile(abs); err != nil {
		return err
	}
	lock, err := lockFile(abs, true)
	if err != nil {
		return err
	}
	defer lock.Close()
	ctx := context.Background()
	if err := checkpointDest(ctx, abs); err != nil {
		return err
	}
	gotWS, got, err := inspectFile(ctx, abs)
	if err != nil {
		return err
	}
	if !bytes.Equal(gotWS, ws) || !got.equal(want) {
		return fmt.Errorf("%w (it is at %s, not %s)", ErrMovedOn, got, want)
	}
	for _, p := range []string{dest, headPath(dest)} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %s", ErrExists, p)
		}
	}
	if err := clearDestSides(abs); err != nil {
		return err
	}
	if err := os.Rename(abs, dest); err != nil {
		return err
	}
	if err := os.Rename(headPath(abs), headPath(dest)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(filepath.Dir(abs))
}
