// Package filebag is the file transport (SPO-Xparty-IF-004, MODE-001): an
// envelope per file in one directory. It implements envelopeport.EnvelopeSender and
// envelopeport.EnvelopeReceiver and reports every envelope it reads as arriving by
// file.
//
// Hazards (SPO-Ptransfer-SEC-001). Upstream's import trusts names found in a
// transfer file and writes where they point. Here the bag works inside an
// os.Root opened on its directory: no path with a separator or ".." is ever
// accepted, the OS refuses any lookup that would leave the directory, and a
// symbolic link is never followed (it is refused, and renamed aside with
// ".rejected" so it is not seen again). A candidate is opened with O_NOFOLLOW
// and O_NONBLOCK (a FIFO swapped in for the file cannot block the bag), and
// read only if the opened descriptor is a regular file of at most
// party.MaxEnvelopeBytes.
//
// A file is marked read (renamed with ".read") only after its caller has
// handled it: Receive delivers, Ack marks (envelopeport.EnvelopeAcker). A file that
// was delivered and not acknowledged stays where it is and is delivered again
// after a restart; the replay log makes that harmless.
//
// The inbox directory is the operator's (ADR 0005, obligation 5). Open refuses
// a directory that has an ancestor others can rename (writable by group or
// others without the sticky bit, or owned by neither root nor the operator),
// a directory that is a symbolic link, is not a directory, is not owned by the
// user running the program, or is writable by its group or by others: whoever
// can write into the inbox can feed envelopes to the signer as if the
// operator's own hand had delivered them (they arrive as "file", which is the
// more trusted kind: a pool cold key request is allowed over a file and not
// over a network). On Linux it also refuses a directory on a network or FUSE
// file system (NFS, SMB, CIFS, 9p, Ceph, FUSE: sshfs, rclone and most sync
// mounts). It cannot tell a local directory that a sync client (Dropbox,
// Syncthing, iCloud, a cloud drive's folder) copies to other machines: do not
// use a synced folder as the inbox. OpenOutput is the lenient variant for a
// directory the bag only writes to (an export target such as a USB stick).
//
// The bag does not look inside an envelope. What it returns is unchecked
// bytes; the caller opens them with adapters/envelope.
package filebag

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
)

// Ext is the extension of an envelope file.
const Ext = ".spo"

// Suffixes the bag gives files it has dealt with. Neither ends in Ext, so
// they are never offered again.
const (
	readSuffix     = ".read"
	rejectedSuffix = ".rejected"
)

// DefaultPoll is how often Receive looks at the directory.
const DefaultPoll = 100 * time.Millisecond

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,100}\.spo$`)

// ErrName: the file name is not a plain envelope file name.
var ErrName = errors.New("filebag: not a plain envelope file name")

// Rejection records a file Receive refused, for the audit log.
type Rejection struct {
	Name   string
	Reason string
}

// Bag is a directory of envelope files.
type Bag struct {
	root *os.Root
	poll time.Duration

	namer     func(envelope []byte) string
	mu        sync.Mutex // one Receive at a time; guards the fields below
	rejected  []Rejection
	delivered map[string]bool // delivered by this process and not yet acknowledged
	last      string          // the file the last Receive returned
}

var (
	_ envelopeport.EnvelopeSender = (*Bag)(nil)
	_ envelopeport.EnvelopeAcker  = (*Bag)(nil)
)

// Transport is the bag as the sending side of multisig: its kind is the file
// transport, so a cold-key request may go through it (SPO-Xparty-PRE-004).
func (b *Bag) Transport() envelopeport.Transport { return envelopeport.FileTransport(b) }

// ErrInbox: the directory is not one a signer may take envelopes from.
var ErrInbox = errors.New("filebag: the inbox is not a local directory owned by the operator that nobody else can write to")

// Open opens the bag on an existing directory that passes CheckInbox. The
// directory is judged through one descriptor (opened with O_DIRECTORY and
// O_NOFOLLOW), and the root the bag then reads through must be that very
// directory (same device and inode): a path swapped between the check and the
// open is refused.
func Open(dir string) (*Bag, error) {
	st, err := checkInbox(dir)
	if err != nil {
		return nil, err
	}
	b, err := newBag(dir)
	if err != nil {
		return nil, err
	}
	rst, err := b.root.Stat(".")
	if err != nil || !sameFile(st, rst) {
		b.Close()
		return nil, fmt.Errorf("%w: %s changed between the check and the open", ErrInbox, dir)
	}
	return b, nil
}

// OpenOutput opens the bag on a directory it only writes to: an export target
// is often a mounted stick whose owner and mode the operator does not control,
// and nothing is read from it as an inbox. It still refuses a symbolic link.
// Receive on such a bag is not for an inbox.
func OpenOutput(dir string) (*Bag, error) {
	if st, err := os.Lstat(dir); err != nil {
		return nil, err
	} else if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return nil, fmt.Errorf("%w: %s is a symbolic link or not a directory", ErrInbox, dir)
	}
	return newBag(dir)
}

func newBag(dir string) (*Bag, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Bag{root: root, poll: DefaultPoll, delivered: map[string]bool{}}, nil
}

// CheckInbox is the runtime refusal of obligation 5: dir must be a real
// directory (not a symbolic link), owned by the current user, with no group or
// other write bit, on a local file system where the platform can tell, and
// every directory above it up to the filesystem root must be owned by root or
// by the operator and not writable by group or others unless it has the sticky
// bit (the rule sshd applies under StrictModes): whoever can rename a parent
// can swap the inbox for another directory. The checks run on one descriptor
// opened on the directory itself.
func CheckInbox(dir string) error {
	_, err := checkInbox(dir)
	return err
}

func checkInbox(dir string) (os.FileInfo, error) {
	f, err := openDirNoFollow(dir)
	if err != nil {
		if _, lerr := os.Lstat(dir); lerr != nil {
			return nil, lerr
		}
		return nil, fmt.Errorf("%w: %s is a symbolic link or not a directory (%v)", ErrInbox, dir, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !st.IsDir():
		return nil, fmt.Errorf("%w: %s is not a directory", ErrInbox, dir)
	case st.Mode().Perm()&0o022 != 0:
		return nil, fmt.Errorf("%w: %s is writable by its group or by others (mode %04o); chmod go-w it", ErrInbox, dir, st.Mode().Perm())
	}
	if err := ownedByMe(st); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInbox, dir, err)
	}
	if err := localFS(f); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrInbox, dir, err)
	}
	if err := CheckAncestors(dir); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInbox, err)
	}
	return st, nil
}

// SetPoll changes the polling interval.
func (b *Bag) SetPoll(d time.Duration) { b.poll = d }

// Close releases the directory.
func (b *Bag) Close() error { return b.root.Close() }

// Rejected lists the files Receive refused so far.
func (b *Bag) Rejected() []Rejection {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Rejection(nil), b.rejected...)
}

func checkSize(envelope []byte) error {
	if len(envelope) == 0 || len(envelope) > party.MaxEnvelopeBytes {
		return envelopeport.ErrEnvelopeSize
	}
	return nil
}

// SetNamer sets a function that names the file of an envelope Send writes
// (the spec's <type>-<collection>-<slot>.spo, which only the caller who knows
// what the ciphertext holds can give). It returns "" to take the default name.
func (b *Bag) SetNamer(f func(envelope []byte) string) { b.namer = f }

// Send writes the envelope to a file named by the namer, else after a hash of
// the envelope (never the recipient).
func (b *Bag) Send(ctx context.Context, _ party.Fingerprint, envelope []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	sum := sha256.Sum256(envelope)
	// The default name carries no recipient: a file name that says who an
	// envelope is for tells whoever sees the directory more than it needs.
	name := fmt.Sprintf("envelope-%s%s", hex.EncodeToString(sum[:6]), Ext)
	if b.namer != nil {
		if n := b.namer(envelope); n != "" && nameRE.MatchString(n) {
			name = n
		}
	}
	return b.Write(name, envelope)
}

// Write writes one envelope to the named file, atomically: the bytes go to a
// temporary file of mode 0600 which is synced and renamed into place, so a
// reader sees the whole envelope or none. A file already there is replaced
// (a symbolic link of that name is replaced, not followed). Name is a plain
// file name ending in ".spo"; party.FileName builds the spec's.
func (b *Bag) Write(name string, envelope []byte) (err error) {
	if !nameRE.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("%w: %q", ErrName, name)
	}
	if err := checkSize(envelope); err != nil {
		return err
	}
	var rnd [8]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return err
	}
	tmp := ".tmp-" + hex.EncodeToString(rnd[:])
	f, err := b.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			b.root.Remove(tmp)
		}
	}()
	if _, err = f.Write(envelope); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return b.root.Rename(tmp, name)
}

// Receive returns the next unread envelope file, in name order, and does not
// mark it: Ack does, once the caller has handled the envelope. It waits,
// polling, until one exists or ctx ends. A file that is not a regular file,
// is too large or cannot be read is renamed with ".rejected", noted in
// Rejected, and skipped.
func (b *Bag) Receive(ctx context.Context) (envelopeport.Received, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return envelopeport.Received{}, err
		}
		data, found, err := b.next()
		if err != nil {
			return envelopeport.Received{}, err
		}
		if found {
			return envelopeport.FileReceived(data), nil
		}
		select {
		case <-ctx.Done():
			return envelopeport.Received{}, ctx.Err()
		case <-time.After(b.poll):
		}
	}
}

func (b *Bag) reject(name, reason string) {
	b.rejected = append(b.rejected, Rejection{Name: name, Reason: reason})
	b.root.Rename(name, name+rejectedSuffix) // renames the link itself, never its target
}

// next takes the first acceptable file not already delivered, or reports
// found false.
func (b *Bag) next() (data []byte, found bool, err error) {
	entries, err := fs.ReadDir(b.root.FS(), ".")
	if err != nil {
		return nil, false, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), Ext) && !b.delivered[e.Name()] {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		st, err := b.root.Lstat(name)
		if err != nil {
			continue
		}
		if !st.Mode().IsRegular() {
			b.reject(name, "not a regular file")
			continue
		}
		data, err := b.read(name)
		if err != nil {
			b.reject(name, err.Error())
			continue
		}
		b.delivered[name], b.last = true, name
		return data, true, nil
	}
	return nil, false, nil
}

// Ack marks the file the last Receive returned as read. Call it after the
// envelope was handled; before that the file is not marked.
func (b *Bag) Ack() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last == "" {
		return nil
	}
	name := b.last
	b.last = ""
	delete(b.delivered, name)
	return b.root.Rename(name, name+readSuffix)
}

// read opens the file without following a link and without blocking, checks
// the opened descriptor is a regular file within the limit, and reads at most
// one byte past the limit.
func (b *Bag) read(name string) ([]byte, error) {
	f, err := b.root.OpenFile(name, os.O_RDONLY|noFollow|nonBlock, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !st.Mode().IsRegular():
		return nil, errors.New("not a regular file")
	case st.Size() > party.MaxEnvelopeBytes || st.Size() == 0:
		return nil, errors.New("empty or larger than the envelope limit")
	}
	data, err := io.ReadAll(io.LimitReader(f, party.MaxEnvelopeBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > party.MaxEnvelopeBytes {
		return nil, errors.New("empty or larger than the envelope limit")
	}
	return data, nil
}
