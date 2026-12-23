package sqlitestore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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

const retiredMark = ".moved-"

// RetiredPath is the name under which Retire puts the file at path aside; n is 1, or
// more when that name is taken.
func RetiredPath(path string, h Head, n int) string {
	if n > 1 {
		return fmt.Sprintf("%s%s%d-%d", path, retiredMark, h.Seq, n)
	}
	return fmt.Sprintf("%s%s%d", path, retiredMark, h.Seq)
}

// RemoveRetired deletes the files that Retire put aside from path and that are
// workspace ws in exactly the state want, with their head records, and what a Retire
// that was cut short left beside path. Nothing else is deleted: the names of the
// other files put aside there are returned.
//
// spec: SPO-Xstate-INV-651
func RemoveRetired(path string, ws []byte, want Head) (others []string, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dir, base := filepath.Split(abs)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		n, ok := strings.CutPrefix(e.Name(), base+retiredMark)
		if !ok || strings.Trim(n, "0123456789-") != "" {
			continue // not one, or its head record or another side file
		}
		same, err := removeIf(filepath.Join(dir, e.Name()), ws, want)
		if err != nil {
			return others, err
		}
		if !same {
			others = append(others, e.Name())
		}
	}
	if _, err := os.Lstat(abs); errors.Is(err, os.ErrNotExist) {
		// the file was renamed and its head record was not
		if hws, _, found, herr := readHeadFile(abs); herr == nil && found && bytes.Equal(hws, ws) {
			if err := os.Remove(headPath(abs)); err != nil {
				return others, err
			}
		}
		os.Remove(headPath(abs) + ".lock")
	}
	return others, syncDir(dir)
}

func removeIf(p string, ws []byte, want Head) (bool, error) {
	if err := checkFile(p); err != nil {
		return false, err
	}
	lock, err := lockFile(p, true)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	if hasWAL(p) { // somebody opened it by hand and changed it
		return false, nil
	}
	gotWS, got, err := inspectFile(context.Background(), p)
	if err != nil || !bytes.Equal(gotWS, ws) || !got.equal(want) {
		return false, nil // not known to be what was moved, so it stays
	}
	if err := clearDestSides(p); err != nil {
		return false, err
	}
	// the head record first: what a kill leaves is found by the next call
	for _, x := range []string{headPath(p), headPath(p) + ".lock", p} {
		if err := os.Remove(x); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return true, nil
}
