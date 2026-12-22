package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/storeaudit"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/labels"
)

// Review R12: the records of the removed relay are listed without a change,
// deleted only after the typed word, and the deletion is in the audit log.
//
// spec: SPO-Xparty-IF-103
func TestReviewRetiredRelayRecordsCanBePurged(t *testing.T) {
	dir := copyWorkspace(t)
	list := ports.NamedRef{Name: "default", Kind: ports.RetiredRelayList}
	addr := ports.NamedRef{Name: "home", Kind: ports.RetiredRelayAddr}
	withStore := func(fn func(s ports.NamedStore)) {
		t.Helper()
		pass := secret.Take([]byte(testPass))
		defer pass.Destroy()
		st, err := openCold(filepath.Join(dir, cli.WorkspaceFile), pass)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		fn(labels.Named(st))
	}
	withStore(func(s ports.NamedStore) {
		if err := s.Update(context.Background(), func(w ports.NamedWriter) error {
			if err := w.Put(list, []byte(`{"v":1,"relays":[{"name":"home"}]}`)); err != nil {
				return err
			}
			psk := secret.Take([]byte("tc-address-with-a-pre-shared-key"))
			defer psk.Destroy()
			return w.PutSecret(addr, psk)
		}); err != nil {
			t.Fatal(err)
		}
	})
	left := func() (n int) {
		t.Helper()
		withStore(func(s ports.NamedStore) {
			if err := s.View(context.Background(), func(r ports.NamedReader) error {
				for _, ref := range []ports.NamedRef{list, addr} {
					ok, err := r.Exists(ref)
					if err != nil {
						return err
					}
					if ok {
						n++
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
		return n
	}
	out, err := withPass(t, dir, testPass, "store", "verify")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "removed relay client", "spo store purge-retired")

	out, err = withPass(t, dir, testPass, "store", "purge-retired", "--dry-run")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "relay.list default", "relay.addr home", "Nothing was changed")
	notLeaked(t, out, "tc-address-with-a-pre-shared-key")
	for name, term := range map[string]*fakeTerm{"no terminal": nil, "a yes": {lines: []string{"y"}}} {
		pf, pfd := fdIn(t, testPass+"\n")
		args := []string{"-C", dir, "--passphrase-fd", pfd, "store", "purge-retired"}
		if term == nil {
			out, err = exec(t, nil, args...)
		} else {
			out, err = exec(t, term, args...)
		}
		pf.Close()
		if err == nil || !strings.Contains(err.Error(), "nothing was deleted") || left() != 2 {
			t.Fatalf("%s: %v (%d left)\n%s", name, err, left(), out)
		}
	}
	pf, pfd := fdIn(t, testPass+"\n")
	defer pf.Close()
	out, err = exec(t, &fakeTerm{lines: []string{"delete"}}, "-C", dir, "--passphrase-fd", pfd, "store", "purge-retired")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mustHave(t, out, "Deleted 2 record(s)")
	if left() != 0 {
		t.Fatalf("%d records left", left())
	}
	withStore(func(s ports.NamedStore) {
		events, err := storeaudit.Events(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) == 0 || events[len(events)-1].Operation != "purge-retired-relay" || len(events[len(events)-1].Owners) != 2 {
			t.Errorf("audit: %+v", events)
		}
	})
	if out, err = withPass(t, dir, testPass, "store", "purge-retired"); err != nil || !strings.Contains(out, "No records") {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err = withPass(t, dir, testPass, "store", "verify", "--deep"); err != nil || strings.Contains(out, "removed relay") {
		t.Errorf("%v\n%s", err, out)
	}
}
