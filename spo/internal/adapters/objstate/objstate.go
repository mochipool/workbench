// Package objstate keeps the sealed state of one workspace in an object store
// (stateport.Place; ADR 0016 decision 6). Under one prefix:
//
//	state                     the current pointer (domain/wsstate), changed only by
//	                          a conditional write on the ETag last read
//	lease                     the single-writer lease (adapters/objlease)
//	session                   the lease of the one session of the workspace, of the
//	                          same form
//	checkpoint                the signed checkpoint of a state (domain/checkpoint),
//	                          replaced only by a conditional write
//	blobs/<generation>-<id>   sealed copies, created once and never changed
//
// Everything sent is one of these five: the pointer and the leases name ids,
// counters, sizes, a hash and the label the operator chose, the checkpoint names
// ids, hashes, a time and a public key, and a blob is a
// sealed workspace file. Nothing here opens or seals anything.
package objstate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/objlease"
	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3client"
	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/ports/objectport"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// RequestTimeout bounds a request that moves no sealed copy.
const RequestTimeout = 10 * time.Second

// maxBlobs bounds the listing of the sealed copies.
const maxBlobs = 10_000

// Client is what the pointer and the lease need of the S3 client.
type Client interface {
	objlease.Store
	Delete(ctx context.Context, key string) (s3client.DeleteResult, error)
	ListAllNames(ctx context.Context, prefix string, limit int) ([]s3client.ObjectInfo, error)
}

// Objects moves the sealed copies: create-only puts and bounded reads, with
// deadlines derived from their size. Its names are relative to the prefix.
type Objects interface {
	objectport.ObjectWriter
	Get(ctx context.Context, name string) (io.ReadCloser, error)
	// CheckConditionalWrites fails for a store that does not honour them.
	CheckConditionalWrites(ctx context.Context) error
}

// Config is one prefix of one bucket.
type Config struct {
	Client  Client
	Objects Objects
	Prefix  string // without a trailing slash; "" is the bucket's root
	// Times are the lease's (objlease.DefaultTimes when zero).
	Times objlease.Times
}

// Place is a prefix of a bucket.
type Place struct{ c Config }

var _ stateport.Place = (*Place)(nil)

// New makes no request.
func New(c Config) (*Place, error) {
	if c.Client == nil || c.Objects == nil || strings.HasSuffix(c.Prefix, "/") {
		return nil, errors.New("objstate: a client, an object store and a prefix without a trailing slash are needed")
	}
	return &Place{c}, nil
}

func (p *Place) key(name string) string {
	if p.c.Prefix == "" {
		return name
	}
	return p.c.Prefix + "/" + name
}

func (p *Place) stateKey() string { return p.key("state") }

// Load implements stateport.States.
func (p *Place) Load(ctx context.Context) (wsstate.State, stateport.Token, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	o, err := p.c.Client.Get(ctx, s3client.GetInput{Key: p.stateKey(), MaxBytes: wsstate.MaxStateBytes})
	switch {
	case errors.Is(err, s3client.ErrNotFound):
		return wsstate.State{}, "", stateport.ErrNoWorkspace
	case errors.Is(err, s3client.ErrTooLarge):
		return wsstate.State{}, "", fmt.Errorf("%w: it is too large", wsstate.ErrMalformed)
	case err != nil:
		return wsstate.State{}, "", fmt.Errorf("the workspace pointer cannot be read: %w", err)
	}
	s, err := wsstate.Decode(o.Body)
	if err != nil {
		return wsstate.State{}, "", err
	}
	return s, stateport.Token(o.Info.ETag), nil
}

func (p *Place) put(ctx context.Context, s wsstate.State, in s3client.PutInput) (stateport.Token, error) {
	body, err := wsstate.Encode(s)
	if err != nil {
		return "", err
	}
	in.Key, in.Body, in.Checksum = p.stateKey(), body, true
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	r, err := p.c.Client.Put(ctx, in)
	switch {
	case err == nil:
		return stateport.Token(r.ETag), nil
	case errors.Is(err, s3client.ErrOutcomeUnknown):
		return "", fmt.Errorf("%w (%v)", stateport.ErrOutcomeUnknown, err)
	case errors.Is(err, s3client.ErrPreconditionFailed), errors.Is(err, s3client.ErrConflict), errors.Is(err, s3client.ErrNotFound):
		return "", fmt.Errorf("%w (%v)", stateport.ErrSuperseded, err)
	}
	return "", fmt.Errorf("the workspace pointer was not changed: %w", err)
}

// Create implements stateport.States.
func (p *Place) Create(ctx context.Context, s wsstate.State) (stateport.Token, error) {
	t, err := p.put(ctx, s, s3client.PutInput{IfNoneMatch: true})
	if errors.Is(err, stateport.ErrSuperseded) || errors.Is(err, stateport.ErrOutcomeUnknown) {
		switch seen, st, lerr := p.Load(ctx); {
		case lerr == nil && seen == s:
			return st, nil // an earlier copy of this very write
		case lerr == nil:
			return "", stateport.ErrExists
		}
		if errors.Is(err, stateport.ErrSuperseded) {
			return "", stateport.ErrExists
		}
	}
	return t, err
}

// Replace implements stateport.States.
func (p *Place) Replace(ctx context.Context, s wsstate.State, t stateport.Token) (stateport.Token, error) {
	return p.put(ctx, s, s3client.PutInput{IfMatch: string(t)})
}

// Refuses implements stateport.States.
func (p *Place) Refuses(ctx context.Context, s wsstate.State, stale stateport.Token) error {
	_, err := p.put(ctx, s, s3client.PutInput{IfMatch: string(stale)})
	switch {
	case err == nil:
		return stateport.ErrUnconditional
	case errors.Is(err, stateport.ErrSuperseded):
		return nil
	}
	return err
}

// Put implements stateport.Blobs.
func (p *Place) Put(ctx context.Context, b wsstate.Blob, r io.ReadSeeker) error {
	if !wsstate.ValidBlobName(b.Name) {
		return wsstate.ErrMalformed
	}
	return p.c.Objects.Put(ctx, b.Name, r, b.Size)
}

// Fetch implements stateport.Blobs.
func (p *Place) Fetch(ctx context.Context, b wsstate.Blob, w io.Writer) error {
	if !wsstate.ValidBlobName(b.Name) || b.Size <= 0 || b.Size > wsstate.MaxBlobSize {
		return wsstate.ErrMalformed
	}
	rc, err := p.c.Objects.Get(objectport.WithExpectedSize(ctx, b.Size), b.Name)
	if errors.Is(err, objectport.ErrObjectNotFound) {
		return stateport.ErrBlobGone
	}
	if err != nil {
		return fmt.Errorf("the sealed copy cannot be read: %w", err)
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(rc, b.Size+1))
	if err != nil {
		return fmt.Errorf("the sealed copy cannot be read: %w", err)
	}
	if n != b.Size || hex.EncodeToString(h.Sum(nil)) != b.SHA256 {
		return stateport.ErrBlobDamaged
	}
	return nil
}

// Names implements stateport.Blobs. An object that is not a sealed copy's name
// is left out, so it is never removed.
func (p *Place) Names(ctx context.Context) ([]stateport.Copy, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*RequestTimeout)
	defer cancel()
	l, err := p.c.Client.ListAllNames(ctx, p.key(wsstate.BlobPrefix), maxBlobs)
	if err != nil {
		return nil, err
	}
	var out []stateport.Copy
	for _, o := range l {
		if n, ok := strings.CutPrefix(o.Key, p.key("")); ok && wsstate.ValidBlobName(n) {
			out = append(out, stateport.Copy{Name: n, At: o.LastModified})
		}
	}
	return out, nil
}

// Remove implements stateport.Blobs.
func (p *Place) Remove(ctx context.Context, name string) error {
	if !wsstate.ValidBlobName(name) {
		return wsstate.ErrMalformed
	}
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	if _, err := p.c.Client.Delete(ctx, p.key(name)); err != nil && !errors.Is(err, s3client.ErrNotFound) {
		return err
	}
	return nil
}

func (p *Place) checkpointKey() string { return p.key("checkpoint") }

// LoadCheckpoint implements stateport.Checkpoints.
func (p *Place) LoadCheckpoint(ctx context.Context) ([]byte, stateport.Token, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	o, err := p.c.Client.Get(ctx, s3client.GetInput{Key: p.checkpointKey(), MaxBytes: checkpoint.MaxObjectSize})
	switch {
	case errors.Is(err, s3client.ErrNotFound):
		return nil, "", nil
	case err != nil:
		return nil, "", err
	}
	if o.Body == nil {
		o.Body = []byte{} // an empty object is there, and is no checkpoint
	}
	return o.Body, stateport.Token(o.Info.ETag), nil
}

// StoreCheckpoint implements stateport.Checkpoints.
func (p *Place) StoreCheckpoint(ctx context.Context, b []byte, t stateport.Token) (stateport.Token, error) {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	r, err := p.c.Client.Put(ctx, s3client.PutInput{Key: p.checkpointKey(), Body: b, Checksum: true, IfMatch: string(t), IfNoneMatch: t == ""})
	switch {
	case err == nil:
		return stateport.Token(r.ETag), nil
	case errors.Is(err, s3client.ErrOutcomeUnknown):
		return "", fmt.Errorf("%w (%v)", stateport.ErrOutcomeUnknown, err)
	case errors.Is(err, s3client.ErrPreconditionFailed), errors.Is(err, s3client.ErrConflict), errors.Is(err, s3client.ErrNotFound):
		return "", fmt.Errorf("%w (%v)", stateport.ErrSuperseded, err)
	}
	return "", fmt.Errorf("the checkpoint was not stored: %w", err)
}

// RemoveCheckpoint implements stateport.Checkpoints.
func (p *Place) RemoveCheckpoint(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	if _, err := p.c.Client.Delete(ctx, p.checkpointKey()); err != nil && !errors.Is(err, s3client.ErrNotFound) {
		return err
	}
	return nil
}

func (p *Place) leaseKey() string   { return objlease.Key(p.c.Prefix) }
func (p *Place) sessionKey() string { return p.key("session") }

type clock struct{}

func (clock) Now() time.Time { return time.Now() }

// Lease implements stateport.Leases.
func (p *Place) Lease(workspace, device string) (stateport.WriterLease, error) {
	return p.lease(p.leaseKey(), workspace, device)
}

func (p *Place) lease(key, workspace, device string) (stateport.WriterLease, error) {
	return objlease.New(objlease.Config{Store: p.c.Client, Key: key, Workspace: workspace, Device: device, Clock: clock{}, Times: p.c.Times})
}

// SessionLease implements stateport.Leases.
func (p *Place) SessionLease(ctx context.Context, workspace, device string) (stateport.WriterLease, error) {
	if err := objlease.Init(ctx, p.c.Client, p.sessionKey(), workspace); err != nil {
		return nil, err
	}
	return p.lease(p.sessionKey(), workspace, device)
}

// Peek implements stateport.Leases.
func (p *Place) Peek(ctx context.Context, workspace string) (stateport.Occupant, bool, error) {
	return p.peek(ctx, p.leaseKey(), workspace)
}

// PeekSession implements stateport.Leases.
func (p *Place) PeekSession(ctx context.Context, workspace string) (stateport.Occupant, bool, error) {
	return p.peek(ctx, p.sessionKey(), workspace)
}

func (p *Place) peek(ctx context.Context, key, workspace string) (stateport.Occupant, bool, error) {
	r, found, err := objlease.Peek(ctx, p.c.Client, key, workspace)
	if err != nil || !found {
		return stateport.Occupant{}, false, err
	}
	h := stateport.Occupant{Held: r.State == objlease.StateHeld, ID: r.Holder, Device: r.Device, Generation: r.Generation, Beat: r.Counter}
	if h.Device == objlease.NoDevice {
		h.Device = ""
	}
	return h, true, nil
}

// Prepare implements stateport.Leases. The store is tried first: one that ignores
// a condition would let two writers overwrite each other.
func (p *Place) Prepare(ctx context.Context, workspace string) error {
	if err := p.CheckConditionalWrites(ctx); err != nil {
		return err
	}
	return objlease.Init(ctx, p.c.Client, p.leaseKey(), workspace)
}

// ErrMayNotWrite: the credential may not write, so the store could not be tried.
var ErrMayNotWrite = errors.New("this computer's credential may not write at the location")

// CheckConditionalWrites tries the store with a test object of its own.
//
// spec: SPO-Xstate-PRE-005
func (p *Place) CheckConditionalWrites(ctx context.Context) error {
	err := p.c.Objects.CheckConditionalWrites(ctx)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, s3client.ErrAccessDenied):
		return fmt.Errorf("this location cannot hold a workspace: %w: %w", ErrMayNotWrite, err)
	}
	return fmt.Errorf("this location cannot hold a workspace: %w", err)
}
