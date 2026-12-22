package registry

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports"
)

// otherWriter is a store that another holder of the workspace writes to once,
// right before the nth transaction of this command.
type otherWriter struct {
	ports.NamedStore
	at     int
	before func()
}

func (s *otherWriter) Update(ctx context.Context, f func(ports.NamedWriter) error) error {
	if s.at--; s.at == 0 {
		s.before()
	}
	return s.NamedStore.Update(ctx, f)
}

var fullSet = map[string]string{"metaName": "Token", "metaDescription": "A test token", "metaTicker": "TOK", "metaDecimals": "2"}

// Set and sign in one run: the record is created with the fields in it, and the
// result says so, beside a refusal of the entry as well.
//
// spec: SPO-Xconfirm-INV-803
func TestSetStoresTheFieldsAndThenSigns(t *testing.T) {
	ctx, w := context.Background(), newWorld(t)
	w.policy("tok", 0)
	res, err := w.gen().Run(ctx, GenerateRequest{Asset: "tok.A", Set: map[string]string{"metaName": "Token", "metaDecimals": "99"}})
	if err == nil || res.Edit != (Edit{Done: true, Created: true}) || res.Record.Name != "tok.A" || res.Subject == "" {
		t.Fatalf("%v %+v", err, res)
	}
	if r := w.record("tok.A"); r.Get("metaDecimals") != "99" || r.Get("sequenceNumber") != "0" {
		t.Errorf("%q %q", r.Get("metaDecimals"), r.Get("sequenceNumber"))
	}
	res, err = w.gen().Run(ctx, GenerateRequest{Asset: "tok.A", Set: fullSet})
	if err != nil || res.Edit != (Edit{Done: true}) || res.Sequence != 1 || res.Created {
		t.Fatalf("%v %+v", err, res)
	}
	for _, bad := range []map[string]string{{"sequenceNumber": "7"}, {"metaName": "a\nb"}} {
		if _, err := w.gen().Run(ctx, GenerateRequest{Asset: "tok.A", Set: bad}); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	// a policy that is not there: no record is made for it
	if _, err := w.gen().Run(ctx, GenerateRequest{Asset: "none.A", Set: fullSet}); !errors.Is(err, ErrPolicyFiles) {
		t.Errorf("%v", err)
	}
	if _, ok := w.read(ports.NamedRef{Name: "none.A", Kind: ports.AssetFile}); ok {
		t.Error("a record was created")
	}
}

// A record that another writer creates between the look and the write (a mint
// that settled) is edited, not replaced, and is not said to be created here.
//
// spec: SPO-Xconfirm-INV-803
func TestARecordThatAppearsIsEditedNotReplaced(t *testing.T) {
	w := newWorld(t)
	w.policy("tok", 0)
	uc := w.gen()
	uc.Store = &otherWriter{w.store, 1, func() {
		if _, err := w.gen().Run(context.Background(), GenerateRequest{Asset: "tok.A"}); err != nil {
			t.Fatal(err)
		}
		w.edit("tok.A", map[string]string{"minted": "1000", "custom": "kept"})
	}}
	res, err := uc.Run(context.Background(), GenerateRequest{Asset: "tok.A", Set: fullSet})
	if err != nil || res.Edit != (Edit{Done: true}) || res.Sequence != 1 {
		t.Fatalf("%v %+v", err, res)
	}
	if r := w.record("tok.A"); r.Get("minted") != "1000" || r.Get("custom") != "kept" || r.Get("metaTicker") != "TOK" {
		t.Errorf("minted %q, custom %q, ticker %q", r.Get("minted"), r.Get("custom"), r.Get("metaTicker"))
	}
}

// While the signer works, another writer changes the record: its change is not
// written over, and no second entry gets a sequence number that is taken.
//
// spec: SPO-Xconfirm-INV-803
func TestARecordThatChangesWhileSigningIsNotWrittenOver(t *testing.T) {
	for name, other := range map[string]func(*world){
		"a settled mint": func(w *world) { w.edit("tok.A", map[string]string{"minted": "1000"}) },
		"another entry": func(w *world) {
			if _, err := w.gen().Run(context.Background(), GenerateRequest{Asset: "tok.A"}); err != nil {
				w.t.Fatal(err)
			}
		},
		"the record goes": func(w *world) {
			if err := w.store.Update(context.Background(), func(wr ports.NamedWriter) error {
				return wr.Delete(ports.NamedRef{Name: "tok.A", Kind: ports.AssetFile})
			}); err != nil {
				w.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.policy("tok", 0)
			if _, err := w.gen().Run(context.Background(), GenerateRequest{Asset: "tok.A"}); err != nil {
				t.Fatal(err)
			}
			w.fill("tok.A")
			var after, entry []byte
			ref := ports.NamedRef{Name: "tok.A", Kind: ports.AssetFile}
			rec := w.record("tok.A")
			file := ports.NamedRef{Name: rec.Get("subject"), Kind: ports.TokenRegistration}
			uc := w.gen()
			uc.Store = &otherWriter{w.store, 1, func() { other(w); after, _ = w.read(ref); entry, _ = w.read(file) }}
			_, err := uc.Run(context.Background(), GenerateRequest{Asset: "tok.A"})
			if !errors.Is(err, ErrRecordChanged) || !errors.Is(err, ports.ErrConflict) || !strings.Contains(err.Error(), "run the command again") {
				t.Fatalf("%v", err)
			}
			if got, _ := w.read(ref); string(got) != string(after) {
				t.Errorf("the other writer's record was replaced:\n%s", got)
			}
			if got, _ := w.read(file); string(got) != string(entry) {
				t.Error("the entry was stored")
			}
		})
	}
}
