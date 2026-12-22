package peerlink_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/app/peerlink"
	"github.com/mochipool/workbench/spo/internal/ports"
)

var logRef = ports.NamedRef{Name: "log", Kind: ports.MultisigEvents}

// recorder writes the entry to the store it is made over, as the real one does.
type recorder struct {
	st    ports.NamedStore
	fail  error
	event *ports.AuditEvent
}

func (r recorder) Record(ctx context.Context, e ports.AuditEvent) error {
	if r.fail != nil {
		return r.fail
	}
	*r.event = e
	return r.st.Update(ctx, func(w ports.NamedWriter) error { return w.Put(logRef, []byte(e.Operation)) })
}

func exists(t *testing.T, st ports.NamedStore, ref ports.NamedRef) (ok bool) {
	t.Helper()
	if err := st.View(context.Background(), func(r ports.NamedReader) (err error) { ok, err = r.Exists(ref); return err }); err != nil {
		t.Fatal(err)
	}
	return ok
}

// The deletion and its audit entry are one transaction: when a record that the
// operator confirmed is gone, or the entry cannot be made, neither happens.
//
// spec: SPO-Xparty-IF-103, SPO-Xparty-INV-801
func TestPurgeRetiredRecordsAndDeletesTogether(t *testing.T) {
	ctx, st := context.Background(), openStore(t)
	list := ports.NamedRef{Name: "default", Kind: ports.RetiredRelayList}
	home, work := ports.NamedRef{Name: "home", Kind: ports.RetiredRelayAddr}, ports.NamedRef{Name: "work", Kind: ports.RetiredRelayAddr}
	if err := st.Update(ctx, func(w ports.NamedWriter) error { return w.Put(list, []byte("{}")) }); err != nil {
		t.Fatal(err)
	}
	putKey(t, st, home, 1)
	putKey(t, st, work, 2)
	refs, err := peerlink.ListRetired{Names: st}.Run(ctx)
	if err != nil || !slices.Equal(refs, []ports.NamedRef{list, home, work}) {
		t.Fatalf("%v %v", refs, err)
	}

	var event ports.AuditEvent
	var fail error
	uc := peerlink.PurgeRetired{Store: st, Audit: func(s ports.NamedStore) ports.WorkspaceAuditor { return recorder{s, fail, &event} }}
	fail = errors.New("the log is full")
	if err := uc.Run(ctx, refs); !errors.Is(err, fail) || !exists(t, st, list) || !exists(t, st, home) {
		t.Errorf("without an entry: %v", err)
	}
	fail = nil

	// another writer deletes one of them after the operator confirmed three
	uc.Store = interleaved{st, func() {
		if err := st.Update(ctx, func(w ports.NamedWriter) error { return w.Delete(home) }); err != nil {
			t.Fatal(err)
		}
	}}
	if err := uc.Run(ctx, refs); !errors.Is(err, peerlink.ErrRetiredChanged) || !strings.HasPrefix(err.Error(), "the records were not deleted: ") {
		t.Errorf("%v", err)
	}
	if exists(t, st, logRef) || !exists(t, st, list) || !exists(t, st, work) {
		t.Error("the log says that records were deleted which were not, or some were")
	}

	// a deletion that the store refuses at the end leaves no entry either
	uc.Store = refusing{st}
	if refs, err = (peerlink.ListRetired{Names: st}).Run(ctx); err != nil || len(refs) != 2 {
		t.Fatalf("%v %v", refs, err)
	}
	if err := uc.Run(ctx, refs); err == nil || exists(t, st, logRef) || !exists(t, st, work) {
		t.Errorf("a refused deletion: %v", err)
	}

	uc.Store = st
	if err := uc.Run(ctx, append(refs, peerRef)); err == nil || !exists(t, st, list) {
		t.Errorf("a record of another kind: %v", err)
	}
	if err := uc.Run(ctx, refs); err != nil {
		t.Fatal(err)
	}
	if exists(t, st, list) || exists(t, st, work) || !exists(t, st, logRef) {
		t.Error("not deleted, or not recorded")
	}
	if event.Operation != "purge-retired-relay" || !event.Acknowledged || !slices.Equal(event.Owners, []string{"default", "work"}) ||
		!slices.Equal(event.Detail, []string{"relay.list: 1", "relay.addr: 1"}) {
		t.Errorf("%+v", event)
	}
}

var peerRef = ports.NamedRef{Name: "local", Kind: ports.PartyIdentity}

// refusing is a store whose transactions cannot delete.
type refusing struct{ ports.NamedStore }

type noDelete struct{ ports.NamedWriter }

func (noDelete) Delete(ports.NamedRef) error { return errors.New("refused") }

func (s refusing) Update(ctx context.Context, f func(ports.NamedWriter) error) error {
	return s.NamedStore.Update(ctx, func(w ports.NamedWriter) error { return f(noDelete{w}) })
}
