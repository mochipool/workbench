package mail_test

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

var t0 = time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)

func update(t *testing.T, st ports.NamedStore, f func(ports.NamedWriter) error) {
	t.Helper()
	if err := st.Update(context.Background(), f); err != nil {
		t.Fatal(err)
	}
}

func open(t *testing.T) ports.NamedStore {
	t.Helper()
	st, err := plainstore.OpenTestnet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// One envelope is one entry, an id is named by a prefix that must be long enough
// and unique, and deleting an entry removes it alone.
//
// spec: SPO-Xmail-INV-005, SPO-Xmail-IF-020
func TestEntries(t *testing.T) {
	st := open(t)
	a, b := party.MessageID{0xaa, 0xbb, 1}, party.MessageID{0xaa, 0xbb, 2}
	update(t, st, func(w ports.NamedWriter) error {
		for _, id := range []party.MessageID{a, b, a} {
			if err := appmail.Add(w, mail.Entry{ID: id, From: party.Fingerprint{1}, Type: party.TypeNote, SentAt: t0, ReceivedAt: t0, Text: "hi"}); err != nil {
				return err
			}
		}
		es, err := appmail.Entries(w)
		if err != nil || len(es) != 2 || es[0].ID != a || es[0].Text != "hi" || es[0].Read {
			t.Errorf("%+v %v", es, err)
		}
		for prefix, want := range map[string]error{"aabb": appmail.ErrAmbiguous, "aab": appmail.ErrNoEntry, "ccdd": appmail.ErrNoEntry, "": appmail.ErrNoEntry} {
			if _, err := appmail.MarkRead(w, prefix, true); !errors.Is(err, want) {
				t.Errorf("%q: %v", prefix, err)
			}
		}
		if e, err := appmail.MarkRead(w, "aabb01", true); err != nil || e.ID != a || !e.Read {
			t.Errorf("%+v %v", e, err)
		}
		if e, err := appmail.Delete(w, hex.EncodeToString(a[:])); err != nil || e.ID != a {
			t.Errorf("%+v %v", e, err)
		}
		if es, err := appmail.Entries(w); err != nil || len(es) != 1 || es[0].ID != b {
			t.Errorf("%+v %v", es, err)
		}
		return nil
	})
}

// The entries that are not notes are bounded by dropping the oldest, read or not,
// and one party's flood does not touch another's entries.
//
// spec: SPO-Xmail-INV-006
func TestEntriesOfOnePartyAreBounded(t *testing.T) {
	st := open(t)
	update(t, st, func(w ports.NamedWriter) error {
		if err := appmail.Add(w, mail.Entry{ID: party.MessageID{9}, From: party.Fingerprint{2}, Type: party.TypeProofChallenge, ReceivedAt: t0}); err != nil {
			return err
		}
		for i := range mail.MaxEntriesPerPeer + 5 {
			if err := appmail.Add(w, mail.Entry{ID: party.MessageID{1, byte(i >> 8), byte(i)}, From: party.Fingerprint{1}, Type: party.TypeProofChallenge, ReceivedAt: t0}); err != nil {
				return err
			}
		}
		es, err := appmail.Entries(w)
		if err != nil || len(es) != mail.MaxEntriesPerPeer+1 || es[0].From != (party.Fingerprint{2}) || es[1].ID != (party.MessageID{1, 0, 5}) {
			t.Errorf("%d entries, %v", len(es), err)
		}
		return nil
	})
}

// A time never goes back, and a party that is not enrolled any more is dropped.
//
// spec: SPO-Xmail-INV-003
func TestRoutes(t *testing.T) {
	st := open(t)
	a, b := party.Fingerprint{1}, party.Fingerprint{2}
	all := func(party.Fingerprint) bool { return true }
	update(t, st, func(w ports.NamedWriter) error {
		if err := appmail.SaveRoutes(w, map[party.Fingerprint]mail.Route{a: {LastOnline: t0, Online: true}, b: {LastOnline: t0}, {3}: {}}, all); err != nil {
			return err
		}
		return appmail.SaveRoutes(w, map[party.Fingerprint]mail.Route{a: {LastOnline: t0.Add(-time.Hour)}}, func(fp party.Fingerprint) bool { return fp == a })
	})
	if err := st.View(context.Background(), func(r ports.NamedReader) error {
		got, err := appmail.Routes(r)
		if err != nil || len(got) != 1 || !got[a].LastOnline.Equal(t0) || got[a].Online {
			t.Errorf("%+v %v", got, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
