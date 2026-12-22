//go:build linux || darwin

package location

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/mochipool/workbench/spo/internal/adapters/scratchdir"
	"github.com/mochipool/workbench/spo/internal/adapters/sqlitestore"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// Present reports whether something is at path, whatever it is.
func Present(path string) bool { _, err := os.Lstat(path); return err == nil }

// CheckArrival refuses the move of the sealed workspace at file to the path at, when
// something else than the same state is there.
func CheckArrival(at, file string) error {
	dir := filepath.Dir(at)
	if !Present(at) {
		return nil
	}
	a, err := SealedFiles{}.Facts(at)
	if err != nil {
		return fmt.Errorf("%s already holds a workspace file: %w", dir, err)
	}
	b, err := SealedFiles{}.Facts(file)
	if err != nil {
		return err
	}
	if !a.Same(b) {
		if ok, err := (SealedFiles{}).Contains(file, a.Head); err == nil && ok && a.Workspace == b.Workspace {
			return fmt.Errorf("%s holds an older state (sequence %d) of this workspace, from an interrupted move or put there by hand, and nothing is replaced. The workspace you move contains everything it holds: if nobody works on that copy, delete %s and %s.head and run the command again", dir, a.Head.Seq, at, at)
		}
		return fmt.Errorf("%s already holds a workspace, in another state; nothing is replaced", dir)
	}
	return nil
}

// RetireFile puts the file of a workspace that left this computer aside.
type RetireFile struct{ Path string }

func (r RetireFile) Retire(_ context.Context, f stateport.Facts) error {
	ws, err := hex.DecodeString(f.Workspace)
	if err != nil {
		return err
	}
	n, h := 1, sqlitestore.Head(f.Head)
	for Present(sqlitestore.RetiredPath(r.Path, h, n)) {
		n++
	}
	dest := sqlitestore.RetiredPath(r.Path, h, n)
	return sqlitestore.Retire(r.Path, dest, ws, h)
}

// Dest writes the workspace file of a directory, never over another one.
type Dest struct {
	dir  string
	name string
	file string
	made bool
}

// NewDest is the file name in dir as the place the verified copy at file goes to.
func NewDest(dir, name, file string) *Dest { return &Dest{dir: dir, name: name, file: file} }

func (d *Dest) at() string { return filepath.Join(d.dir, d.name) }

// Check refuses a directory that holds a workspace in another state.
func (d *Dest) Check(_ context.Context, _ stateport.Facts) error {
	return CheckArrival(d.at(), d.file)
}

// Install writes the copy and its head record, and reads the copy back.
func (d *Dest) Install(ctx context.Context, _ string, f stateport.Facts) error {
	if err := d.Check(ctx, f); err != nil {
		return err
	}
	if Present(d.at()) {
		return nil // the same state, from a move that was interrupted
	}
	sc, err := scratchdir.Open(d.dir) // refuses a directory others can write
	if err != nil {
		return err
	}
	tmp, err := sc.MakeDir(".spo-move-")
	if err != nil {
		return err
	}
	defer sc.Remove(tmp)
	out, err := sc.Open(tmp + "/" + d.name)
	if err != nil {
		return err
	}
	in, err := os.Open(d.file)
	if err != nil {
		out.Close()
		return err
	}
	sent := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, sent), in)
	in.Close()
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	made := sc.Path(tmp + "/" + d.name)
	got, err := SealedFiles{}.Facts(made)
	if err != nil || !got.Same(f) {
		return fmt.Errorf("the copy at the new place does not read back (%v)", err)
	}
	// d.file was verified with the credential: the same bytes are as good
	if back, err := fileSHA256(made); err != nil || !bytes.Equal(back, sent.Sum(nil)) {
		return fmt.Errorf("the copy at the new place does not read back as it was written (%v)", err)
	}
	// a link never replaces a file; the head record goes first, so that the
	// workspace is never there without one
	if err := (SealedFiles{}).SeedHead(d.at(), f.Workspace, f.Head); err != nil {
		return err
	}
	if err := os.Link(made, d.at()); err != nil {
		return err
	}
	d.made = true
	if h, err := os.Open(d.dir); err == nil {
		defer h.Close()
		return h.Sync()
	}
	return nil
}

func fileSHA256(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return h.Sum(nil), err
}

// Undo removes what Install wrote.
func (d *Dest) Undo(context.Context, stateport.Facts) error {
	if !d.made {
		return errors.New("the file was there before")
	}
	return errors.Join(os.Remove(d.at()), os.Remove(d.at()+".head"))
}
