//go:build linux || darwin

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/config"
	"github.com/mochipool/workbench/spo/internal/adapters/objlease"
	"github.com/mochipool/workbench/spo/internal/adapters/objstate"
	objs3 "github.com/mochipool/workbench/spo/internal/adapters/objstore/s3"
	"github.com/mochipool/workbench/spo/internal/adapters/scratchdir"
	"github.com/mochipool/workbench/spo/internal/adapters/sqlitestore"
	"github.com/mochipool/workbench/spo/internal/adapters/systemclock"
	"github.com/mochipool/workbench/spo/internal/app/workstate"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// This file is the only code that knows what a location is: it chooses the
// adapter that keeps the workspace's sealed state (ADR 0016 decision 6), and
// joins the sealed store to a state that is not on this computer.

// The variables that name the location and the device, after --store and before
// spo.toml.
const (
	envStore  = "SPO_STORE"
	envDevice = "SPO_DEVICE"
)

// statePlaces keeps the sessions of one command tree by the path of their
// working copy, so that opening that file opens the state it stands for.
type statePlaces struct {
	mu       sync.Mutex
	sessions map[string]*workstate.Session
	// newPlace makes the place of a bucket location; times are the lease's.
	times objlease.Times
}

func newStatePlaces() *statePlaces {
	return &statePlaces{sessions: map[string]*workstate.Session{}, times: leaseTimes}
}

// leaseTimes are the lease's times; tests shorten them.
var leaseTimes objlease.Times

func (p *statePlaces) ops() cli.StateOps { return cli.StateOps{Resolve: p.resolve, Parse: p.parse} }

// location is a parsed location.
type location struct {
	dir            string // absolute; "" for a bucket
	bucket, prefix string
}

func parseLocation(text, base string) (location, error) {
	const usage = "a location is s3://bucket/prefix or a directory of this computer"
	if text == "" {
		return location{}, errors.New("the location is empty: " + usage)
	}
	if rest, ok := strings.CutPrefix(text, "s3://"); ok {
		bucket, prefix, _ := strings.Cut(rest, "/")
		prefix = strings.Trim(prefix, "/")
		if bucket == "" {
			return location{}, errors.New("the location names no bucket: " + usage)
		}
		for _, part := range strings.Split(prefix, "/") {
			if prefix != "" && (part == "" || part == "." || part == "..") {
				return location{}, errors.New("the prefix has an empty, \".\" or \"..\" component")
			}
		}
		return location{bucket: bucket, prefix: prefix}, nil
	}
	if strings.Contains(text, "://") {
		return location{}, errors.New(usage)
	}
	if !filepath.IsAbs(text) {
		text = filepath.Join(base, text)
	}
	abs, err := filepath.Abs(text)
	if err != nil {
		return location{}, err
	}
	return location{dir: abs}, nil
}

func (l location) String() string {
	switch {
	case l.dir != "":
		return l.dir
	case l.prefix == "":
		return "s3://" + l.bucket
	}
	return "s3://" + l.bucket + "/" + l.prefix
}

// resolve implements cli.StateOps: --store, then SPO_STORE, then spo.toml, then
// the workspace directory (nil).
func (p *statePlaces) resolve(flag, dir string) (cli.StatePlace, error) {
	text, base := flag, ""
	if text == "" {
		text = os.Getenv(envStore)
	}
	device := os.Getenv(envDevice)
	cfg, err := config.Load(dir)
	if err == nil && cfg.Store != nil {
		if device == "" {
			device = cfg.Store.Device
		}
		if text == "" {
			// the file decides where the sealed workspace is sent and which bucket
			// is believed: another user must not (as for [vault] and [kms])
			if cfg.Untrusted != nil {
				return nil, fmt.Errorf("[store] location is not used: %w", cfg.Untrusted)
			}
			text, base = cfg.Store.Location, dir
		}
	}
	if text == "" {
		// A spo.toml that cannot be read may name a location: using the file in the
		// directory instead could open a workspace that was moved away. Without such
		// a file there is nothing to mix up, and the command reports the problem of
		// spo.toml itself.
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			if _, serr := os.Lstat(filepath.Join(dir, cli.WorkspaceFile)); serr != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	pl, loc, err := p.place(text, base, dir, device)
	if err != nil || loc == "" {
		return nil, err // "" is the workspace directory itself
	}
	return pl, nil
}

// parse implements cli.StateOps.
func (p *statePlaces) parse(text, dir string) (cli.StatePlace, string, error) {
	device := os.Getenv(envDevice)
	if cfg, err := config.Load(dir); err == nil && cfg.Store != nil && device == "" {
		device = cfg.Store.Device
	}
	return p.place(text, "", dir, device)
}

func (p *statePlaces) place(text, base, dir, device string) (cli.StatePlace, string, error) {
	loc, err := parseLocation(text, base)
	if err != nil {
		return nil, "", err
	}
	home, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", err
	}
	if loc.dir != "" {
		if sameDirectory(loc.dir, home) {
			return &localPlace{dir: home}, "", nil
		}
		return &localPlace{dir: loc.dir}, loc.dir, nil
	}
	if device != "" && !objlease.ValidDevice(device) {
		return nil, "", fmt.Errorf("the device name must be 1 to %d of A-Z, a-z, 0-9, '.', '_' and '-'", objlease.MaxDevice)
	}
	return &bucketPlace{p: p, loc: loc, home: home, device: device}, loc.String(), nil
}

func sameDirectory(a, b string) bool {
	if a == b {
		return true
	}
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}

// ---- opening the sealed store on a working copy ----

func (p *statePlaces) session(path string) *workstate.Session {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessions[path]
}

// openOptions joins an open of a working copy to its session: read-only for a
// reader, and every commit published before it succeeds for a writer.
func (p *statePlaces) openOptions(path string, o cli.OpenOptions) sqlitestore.OpenOptions {
	so := sqlitestore.OpenOptions{AcceptRollback: o.AcceptRollback}
	s := p.session(path)
	if s == nil {
		return so
	}
	if !s.Writable() {
		so.ReadOnly = true
		return so
	}
	so.Publish = func(ctx context.Context, h sqlitestore.Head, copyTo func(context.Context, string) error) error {
		err := s.Publish(ctx, stateport.Head(h), copyTo)
		if errors.Is(err, stateport.ErrOutcomeUnknown) {
			return fmt.Errorf("%w: %w", sqlitestore.ErrOutcomeUnknown, err)
		}
		return err
	}
	return so
}

// opened tells the session of a working copy that it unlocked and verified.
func (p *statePlaces) opened(path string, st *sqlitestore.Store) (cli.SealedStore, error) {
	if s := p.session(path); s != nil {
		seq, mac := st.Head()
		if err := s.Opened(context.Background(), stateport.Head{Seq: seq, MAC: mac}); err != nil {
			st.Close()
			return nil, fmt.Errorf("this computer could not record the state it saw, so it would not notice an older one later: %w", err)
		}
	}
	return sealedStore{st}, nil
}

// ---- the ports of app/workstate on this computer ----

// sealedFiles implements stateport.SealedFiles on the sealed store.
type sealedFiles struct{}

func (sealedFiles) Facts(path string) (stateport.Facts, error) {
	pol, _, err := sqlitestore.Describe(path)
	if err != nil {
		return stateport.Facts{}, err
	}
	ws, h, err := sqlitestore.InspectHead(path)
	if err != nil {
		return stateport.Facts{}, err
	}
	return stateport.Facts{Workspace: hex.EncodeToString(ws), Policy: string(pol), Head: stateport.Head(h)}, nil
}

func (sealedFiles) SeedHead(path, workspace string, h stateport.Head) error {
	ws, err := hex.DecodeString(workspace)
	if err != nil {
		return err
	}
	return sqlitestore.WriteHeadRecord(path, ws, sqlitestore.Head(h))
}

// headMemory implements stateport.HeadMemory: a head record in the workspace
// directory, named after the location it is about.
type headMemory struct{ path string }

func memoryOf(home string, l location) headMemory {
	sum := sha256.Sum256([]byte(l.String()))
	return headMemory{filepath.Join(home, "store-"+hex.EncodeToString(sum[:8]))}
}

func (m headMemory) Load() (string, stateport.Head, bool, error) {
	ws, h, found, err := sqlitestore.ReadHeadRecord(m.path)
	return hex.EncodeToString(ws), stateport.Head(h), found, err
}

func (m headMemory) Advance(workspace string, h stateport.Head) error {
	ws, err := hex.DecodeString(workspace)
	if err != nil {
		return err
	}
	return sqlitestore.AdvanceHeadRecord(m.path, ws, sqlitestore.Head(h))
}

func (m headMemory) Replace(workspace string, h stateport.Head) error {
	ws, err := hex.DecodeString(workspace)
	if err != nil {
		return err
	}
	return sqlitestore.WriteHeadRecord(m.path, ws, sqlitestore.Head(h))
}

// knownHead is a memory that starts from a head the operator gave.
type knownHead struct {
	headMemory
	h stateport.Head
}

func (k knownHead) Load() (string, stateport.Head, bool, error) {
	ws, h, found, err := k.headMemory.Load()
	if err != nil || found && h.Seq >= k.h.Seq {
		return ws, h, found, err
	}
	return "", k.h, true, nil
}

// ---- a private directory for the length of a command ----

const workPrefix = "spo-state-"

// workDir is a private directory with a lock that lives as long as its owner, so
// that what a killed process left (sealed files only) is removed by the next one
// and a live one is never touched.
type workDir struct {
	dir  string
	lock *os.File
}

func newWorkDir() (*workDir, error) {
	sweepWorkDirs()
	d, err := os.MkdirTemp("", workPrefix)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(d, "lock"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err == nil {
		if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			f.Close()
		}
	}
	if err != nil {
		os.RemoveAll(d)
		return nil, err
	}
	return &workDir{dir: d, lock: f}, nil
}

func (w *workDir) remove() error {
	err := os.RemoveAll(w.dir)
	w.lock.Close()
	return err
}

func sweepWorkDirs() {
	m, _ := filepath.Glob(filepath.Join(os.TempDir(), workPrefix+"*"))
	for _, p := range m {
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
			continue
		}
		f, err := os.OpenFile(filepath.Join(p, "lock"), os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue // being made, or not one of ours
		}
		if unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil {
			os.RemoveAll(p)
		}
		f.Close()
	}
}

// ---- a directory of this computer ----

type localPlace struct{ dir string }

func (l *localPlace) String() string { return l.dir }
func (l *localPlace) file() string   { return filepath.Join(l.dir, cli.WorkspaceFile) }
func (l *localPlace) OnThisComputer() (string, bool) {
	return l.file(), true
}

func (l *localPlace) Report(context.Context) (cli.StateReport, error) {
	return cli.StateReport{}, errors.New("the workspace is a file of this computer")
}

type localSession struct {
	l *localPlace
	w *workDir
}

func (l *localPlace) Open(_ context.Context, r cli.StateRequest) (cli.StateSession, error) {
	if r.Known != nil {
		return nil, errors.New("--head is for a workspace that is not on this computer")
	}
	return &localSession{l: l}, nil
}

func (s *localSession) File() string { return s.l.file() }
func (s *localSession) Scratch() string {
	if s.w == nil {
		w, err := newWorkDir()
		if err != nil {
			return filepath.Join(os.DevNull, "scratch") // every use of it fails
		}
		s.w = w
	}
	return s.w.dir
}

func (s *localSession) Close(context.Context) error {
	if s.w == nil {
		return nil
	}
	w := s.w
	s.w = nil
	return w.remove()
}

func (l *localPlace) CheckArrival(_ context.Context, file string) error {
	if !present(l.file()) {
		return nil
	}
	a, err := sealedFiles{}.Facts(l.file())
	if err != nil {
		return fmt.Errorf("%s already holds a workspace file: %w", l.dir, err)
	}
	b, err := sealedFiles{}.Facts(file)
	if err != nil {
		return err
	}
	if !workstate.SameState(a, b) {
		return fmt.Errorf("%s already holds a workspace, in another state; nothing is replaced", l.dir)
	}
	return nil
}

func present(path string) bool { _, err := os.Lstat(path); return err == nil }

func (l *localPlace) Arrive(ctx context.Context, file string, from cli.StateSession) error {
	return move(ctx, file, from, &localDest{l: l, file: file})
}

// move closes from, whatever happens, after the workspace was moved.
func move(ctx context.Context, file string, from cli.StateSession, dst workstate.Destination) (err error) {
	defer func() {
		if cerr := from.Close(context.WithoutCancel(ctx)); err == nil && cerr != nil {
			err = fmt.Errorf("the workspace was moved, but the old place could not be left cleanly: %w", cerr)
		}
	}()
	f, err := sealedFiles{}.Facts(file)
	if err != nil {
		return err
	}
	var src workstate.Source
	switch s := from.(type) {
	case *localSession:
		src = retireFile{s.l.file()}
	case *bucketSession:
		src = workstate.From(s.s)
	default:
		return errors.New("internal error: an unknown kind of place")
	}
	return workstate.Move(ctx, filepath.Base(file), f, src, dst)
}

// retireFile puts the file of a workspace that left this computer aside.
type retireFile struct{ path string }

func (r retireFile) Retire(_ context.Context, f stateport.Facts) error {
	ws, err := hex.DecodeString(f.Workspace)
	if err != nil {
		return err
	}
	dest := fmt.Sprintf("%s.moved-%d", r.path, f.Head.Seq)
	for i := 2; present(dest); i++ {
		dest = fmt.Sprintf("%s.moved-%d-%d", r.path, f.Head.Seq, i)
	}
	return sqlitestore.Retire(r.path, dest, ws, sqlitestore.Head(f.Head))
}

// localDest writes the workspace file of a directory, never over another one.
type localDest struct {
	l    *localPlace
	file string
	made bool
}

func (d *localDest) Check(ctx context.Context, _ stateport.Facts) error {
	return d.l.CheckArrival(ctx, d.file)
}

func (d *localDest) Install(ctx context.Context, _ string, f stateport.Facts) error {
	if err := d.Check(ctx, f); err != nil {
		return err
	}
	if present(d.l.file()) {
		return nil // the same state, from a move that was interrupted
	}
	sc, err := scratchdir.Open(d.l.dir) // refuses a directory others can write
	if err != nil {
		return err
	}
	tmp, err := sc.MakeDir(".spo-move-")
	if err != nil {
		return err
	}
	defer sc.Remove(tmp)
	out, err := sc.Open(tmp + "/" + cli.WorkspaceFile)
	if err != nil {
		return err
	}
	in, err := os.Open(d.file)
	if err != nil {
		out.Close()
		return err
	}
	_, err = io.Copy(out, in)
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
	made := sc.Path(tmp + "/" + cli.WorkspaceFile)
	got, err := sealedFiles{}.Facts(made)
	if err != nil || !workstate.SameState(got, f) {
		return fmt.Errorf("the copy at the new place does not read back (%v)", err)
	}
	// a link never replaces a file; the head record goes first, so that the
	// workspace is never there without one
	if err := (sealedFiles{}).SeedHead(d.l.file(), f.Workspace, f.Head); err != nil {
		return err
	}
	if err := os.Link(made, d.l.file()); err != nil {
		return err
	}
	d.made = true
	if h, err := os.Open(d.l.dir); err == nil {
		defer h.Close()
		return h.Sync()
	}
	return nil
}

func (d *localDest) Undo(context.Context, stateport.Facts) error {
	if !d.made {
		return errors.New("the file was there before")
	}
	return errors.Join(os.Remove(d.l.file()), os.Remove(d.l.file()+".head"))
}

// ---- a bucket ----

type bucketPlace struct {
	p      *statePlaces
	loc    location
	home   string
	device string
	made   *objstate.Place
}

func (b *bucketPlace) String() string                 { return b.loc.String() }
func (b *bucketPlace) OnThisComputer() (string, bool) { return "", false }

// place makes the adapter; the credentials are the backup sink's: short-lived,
// from the environment or a web identity.
func (b *bucketPlace) place(ctx context.Context) (*objstate.Place, error) {
	if b.made != nil {
		return b.made, nil
	}
	s, err := objs3.New(ctx, b.loc.bucket, b.loc.prefix)
	if err != nil {
		return nil, err
	}
	b.made, err = objstate.New(objstate.Config{Client: s.Client(), Objects: s, Prefix: s.Prefix(), Times: b.p.times})
	return b.made, err
}

type bucketSession struct {
	p *statePlaces
	s *workstate.Session
	w *workDir
}

func (b *bucketPlace) Open(ctx context.Context, r cli.StateRequest) (_ cli.StateSession, err error) {
	pl, err := b.place(ctx)
	if err != nil {
		return nil, err
	}
	w, err := newWorkDir()
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			w.remove()
		}
	}()
	sc, err := scratchdir.Open(w.dir)
	if err != nil {
		return nil, err
	}
	var mem stateport.HeadMemory = memoryOf(b.home, b.loc)
	if r.Known != nil {
		mem = knownHead{memoryOf(b.home, b.loc), stateport.Head(*r.Known)}
	}
	c := workstate.Config{Place: pl, Files: sealedFiles{}, Memory: mem, Scratch: sc, Clock: systemclock.Clock{},
		Device: b.device, AcceptRollback: r.AcceptRollback, Note: r.Note}
	open := workstate.Read
	if r.Write {
		open = workstate.Write
	}
	s, err := open(ctx, c)
	if err != nil {
		return nil, err
	}
	b.p.mu.Lock()
	b.p.sessions[s.Path()] = s
	b.p.mu.Unlock()
	return &bucketSession{p: b.p, s: s, w: w}, nil
}

func (s *bucketSession) File() string    { return s.s.Path() }
func (s *bucketSession) Scratch() string { return s.w.dir }

func (s *bucketSession) Close(ctx context.Context) error {
	s.p.mu.Lock()
	delete(s.p.sessions, s.s.Path())
	s.p.mu.Unlock()
	err := s.s.Close(ctx)
	if rerr := s.w.remove(); rerr != nil {
		err = errors.Join(err, fmt.Errorf("the working copy (sealed) could not be removed: %w", rerr))
	}
	return err
}

func (b *bucketPlace) Report(ctx context.Context) (cli.StateReport, error) {
	pl, err := b.place(ctx)
	if err != nil {
		return cli.StateReport{}, err
	}
	st, _, err := pl.Load(ctx)
	if err != nil {
		return cli.StateReport{}, err
	}
	r := cli.StateReport{Workspace: st.Workspace, Retired: st.Status == wsstate.Retired}
	if o, found, err := pl.Peek(ctx, st.Workspace); err != nil {
		return r, err
	} else if found && o.Held {
		r.Holder = workstate.Who(o)
	}
	ws, h, found, err := memoryOf(b.home, b.loc).Load()
	if err != nil {
		return r, err
	}
	if found && ws != st.Workspace {
		return r, fmt.Errorf("%w: this computer knows this location as another workspace", wsstate.ErrForeign)
	}
	if found {
		x := cli.Head(h)
		r.Newest = &x
	}
	return r, nil
}

func (b *bucketPlace) CheckArrival(ctx context.Context, file string) error {
	f, err := sealedFiles{}.Facts(file)
	if err != nil {
		return err
	}
	if f.Policy != "hardware" && f.Policy != "strict" {
		return workstate.ErrStandardPolicy // before the bucket or its credentials are looked at
	}
	pl, err := b.place(ctx)
	if err != nil {
		return err
	}
	return workstate.At(pl, nil).Check(ctx, f)
}

func (b *bucketPlace) Arrive(ctx context.Context, file string, from cli.StateSession) error {
	pl, err := b.place(ctx)
	if err != nil {
		return errors.Join(err, from.Close(context.WithoutCancel(ctx)))
	}
	sc, err := scratchdir.Open(filepath.Dir(file))
	if err != nil {
		return errors.Join(err, from.Close(context.WithoutCancel(ctx)))
	}
	f, err := sealedFiles{}.Facts(file)
	if err != nil {
		return errors.Join(err, from.Close(context.WithoutCancel(ctx)))
	}
	// first, so that nothing is left to fail once the workspace has moved
	if err := memoryOf(b.home, b.loc).Replace(f.Workspace, f.Head); err != nil {
		return errors.Join(err, from.Close(context.WithoutCancel(ctx)))
	}
	return move(ctx, file, from, workstate.At(pl, sc))
}
