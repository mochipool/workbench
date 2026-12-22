// Package mail keeps the records of the Mail context that are not the outbox:
// the inbox, and when each peer was last connected (ADR 0016 decision 3;
// spec/extensions/Xmail.md). The outbox is app/multisig's, because an envelope
// enters it in the transaction that caused it; for the same reason app/multisig
// calls Add here, in the transaction that accepts an envelope.
package mail

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

var (
	inboxRef  = ports.NamedRef{Name: "all", Kind: ports.MailInbox}
	routesRef = ports.NamedRef{Name: "all", Kind: ports.MailRoutes}
)

var (
	// ErrInboxFull: the party has as many unread notes here as it may. The
	// envelope was not taken, so its sender's device keeps it.
	ErrInboxFull = fmt.Errorf("the inbox holds %d unread notes of that party: read some first (spo inbox)", mail.MaxNotesPerPeer)
	// ErrAmbiguous: the id prefix names more than one entry.
	ErrAmbiguous = errors.New("more than one message starts with that id: type more of it")
	// ErrNoEntry: no entry has that id.
	ErrNoEntry = errors.New("no message in the inbox has that id")
)

type entry struct {
	ID       string `json:"id"`
	From     string `json:"from"`
	Type     string `json:"type"`
	Sent     int64  `json:"sent"`
	Received int64  `json:"received"`
	Read     bool   `json:"read,omitempty"`
	Text     string `json:"text,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

func readRecord(r ports.NamedReader, ref ports.NamedRef, v any) error {
	b, err := r.Get(ref)
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("the %s record is corrupt: %w", ref.Kind, err)
	}
	return nil
}

func writeRecord(w ports.NamedWriter, ref ports.NamedRef, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return w.Put(ref, b)
}

// Add puts an entry in the inbox, inside the transaction that accepted its
// envelope. An id that is there already changes nothing. What one party can make
// this device hold is bounded: its oldest read note goes for a new one, and when
// none is read the new one is refused with ErrInboxFull; of its other entries the
// oldest goes.
//
// spec: SPO-Xmail-INV-005, SPO-Xmail-INV-006
func Add(w ports.NamedWriter, e mail.Entry) error {
	var all []entry
	if err := readRecord(w, inboxRef, &all); err != nil {
		return err
	}
	n := entry{ID: hex.EncodeToString(e.ID[:]), From: hex.EncodeToString(e.From[:]), Type: string(e.Type), Sent: e.SentAt.Unix(),
		Received: e.ReceivedAt.Unix(), Read: e.Read, Text: e.Text, Detail: e.Detail}
	note := func(x entry) bool { return x.Type == string(party.TypeNote) }
	same := func(x entry) bool { return x.From == n.From && note(x) == note(n) }
	count := 0
	for _, x := range all {
		if x.ID == n.ID {
			return nil
		}
		if same(x) {
			count++
		}
	}
	limit := mail.MaxEntriesPerPeer
	if note(n) {
		limit = mail.MaxNotesPerPeer
	}
	if count >= limit {
		i := slices.IndexFunc(all, func(x entry) bool { return same(x) && (x.Read || !note(x)) })
		if i < 0 {
			return ErrInboxFull
		}
		all = slices.Delete(all, i, i+1)
	}
	return writeRecord(w, inboxRef, append(all, n))
}

func (x entry) entry() (mail.Entry, error) {
	e := mail.Entry{Type: party.Type(x.Type), SentAt: time.Unix(x.Sent, 0).UTC(), ReceivedAt: time.Unix(x.Received, 0).UTC(),
		Read: x.Read, Text: x.Text, Detail: x.Detail}
	for dst, src := range map[*[]byte]string{ptr(e.ID[:]): x.ID, ptr(e.From[:]): x.From} {
		b, err := hex.DecodeString(src)
		if err != nil || len(b) != len(*dst) {
			return e, errors.New("the inbox record is corrupt")
		}
		copy(*dst, b)
	}
	return e, nil
}

func ptr(b []byte) *[]byte { return &b }

// Entries is the inbox, oldest first.
func Entries(r ports.NamedReader) ([]mail.Entry, error) {
	var all []entry
	if err := readRecord(r, inboxRef, &all); err != nil {
		return nil, err
	}
	var out []mail.Entry
	for _, x := range all {
		e, err := x.entry()
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// find is the index of the one entry whose id starts with prefix.
func find(all []entry, prefix string) (int, error) {
	at := -1
	for i, x := range all {
		if len(prefix) >= 4 && len(prefix) <= len(x.ID) && x.ID[:len(prefix)] == prefix {
			if at >= 0 {
				return -1, ErrAmbiguous
			}
			at = i
		}
	}
	if at < 0 {
		return -1, ErrNoEntry
	}
	return at, nil
}

// MarkRead marks the entry whose id starts with prefix (4 hex digits at least)
// read, or unread, and returns it.
func MarkRead(w ports.NamedWriter, prefix string, read bool) (mail.Entry, error) {
	var all []entry
	if err := readRecord(w, inboxRef, &all); err != nil {
		return mail.Entry{}, err
	}
	i, err := find(all, prefix)
	if err != nil {
		return mail.Entry{}, err
	}
	if all[i].Read != read {
		all[i].Read = read
		if err := writeRecord(w, inboxRef, all); err != nil {
			return mail.Entry{}, err
		}
	}
	return all[i].entry()
}

// Delete removes the entry whose id starts with prefix. What the entry is about
// (a request, a rotation) is not touched.
func Delete(w ports.NamedWriter, prefix string) (mail.Entry, error) {
	var all []entry
	if err := readRecord(w, inboxRef, &all); err != nil {
		return mail.Entry{}, err
	}
	i, err := find(all, prefix)
	if err != nil {
		return mail.Entry{}, err
	}
	gone := all[i]
	if err := writeRecord(w, inboxRef, slices.Delete(all, i, i+1)); err != nil {
		return mail.Entry{}, err
	}
	return gone.entry()
}

// ---- when a peer was last online ---------------------------------------------

type route struct {
	Last   int64 `json:"last"`
	Online bool  `json:"online,omitempty"`
}

// Routes is what is known of each peer's presence.
func Routes(r ports.NamedReader) (map[party.Fingerprint]mail.Route, error) {
	var all map[string]route
	if err := readRecord(r, routesRef, &all); err != nil {
		return nil, err
	}
	out := map[party.Fingerprint]mail.Route{}
	for k, v := range all {
		var fp party.Fingerprint
		b, err := hex.DecodeString(k)
		if err != nil || len(b) != len(fp) {
			return nil, errors.New("the mail.routes record is corrupt")
		}
		copy(fp[:], b)
		out[fp] = mail.Route{LastOnline: time.Unix(v.Last, 0).UTC(), Online: v.Online}
	}
	return out, nil
}

// SaveRoutes merges what a session saw into the record, and drops the parties
// that keep does not name (the enrolled ones), so it does not grow.
//
// spec: SPO-Xmail-INV-003
func SaveRoutes(w ports.NamedWriter, seen map[party.Fingerprint]mail.Route, keep func(party.Fingerprint) bool) error {
	all, err := Routes(w)
	if err != nil {
		return err
	}
	for fp, r := range seen {
		if old := all[fp]; r.LastOnline.Before(old.LastOnline) {
			r.LastOnline = old.LastOnline
		}
		if !r.LastOnline.IsZero() {
			all[fp] = r
		}
	}
	out := map[string]route{}
	for fp, r := range all {
		if keep(fp) {
			out[hex.EncodeToString(fp[:])] = route{Last: r.LastOnline.Unix(), Online: r.Online}
		}
	}
	return writeRecord(w, routesRef, out)
}
