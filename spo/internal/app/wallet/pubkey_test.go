package wallet

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// pubStore keeps what is put.
type pubStore struct{ m memReader }

type pubWriter struct{ memReader }

func (w pubWriter) Put(r ports.NamedRef, b []byte) error         { w.memReader[r] = b; return nil }
func (pubWriter) PutSecret(ports.NamedRef, *secret.Buffer) error { panic("a secret") }
func (pubWriter) Delete(ports.NamedRef) error                    { panic("nothing is replaced") }

func (s *pubStore) View(_ context.Context, fn func(ports.NamedReader) error) error { return fn(s.m) }
func (s *pubStore) Update(_ context.Context, fn func(ports.NamedWriter) error) error {
	return fn(pubWriter{s.m})
}

// The public half crosses, and only that: a signing key, the key of another role and a
// taken name are refused, and nothing of the file's own text is stored.
//
// spec: SPO-Xparty-IF-600
func TestPublicKeysCrossAlone(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	other, _, _ := ed25519.GenerateKey(nil)
	for role, k := range pubKinds {
		file := keyfile.MarshalEnvelope(keyfile.Envelope{Type: k.typ, Description: "PAY EVE \x1b[2J", CborHex: "5820" + hex.EncodeToString(pub)})
		st := &pubStore{memReader{}}
		uc := PublicKeys{Store: st, Addresses: native.Ledger{}, Builder: native.Ledger{}}
		in := PublicKeyImport{Role: role, Name: "x" + role.SlotSuffix(), File: file}
		got, err := uc.Import(ctx, in)
		if err != nil || got.Name != "x" || got.ID == "" {
			t.Fatalf("%s: %+v %v", role, got, err)
		}
		if strings.Contains(string(got.Envelope), "EVE") {
			t.Errorf("%s: the text of the file is stored", role)
		}
		back, err := uc.Export(ctx, role, "x")
		if err != nil || back.ID != got.ID || string(back.Envelope) != string(got.Envelope) {
			t.Errorf("%s: exported %+v %v", role, back, err)
		}
		n := len(st.m)
		in.File = keyfile.MarshalEnvelope(keyfile.Envelope{Type: k.typ, CborHex: "5820" + hex.EncodeToString(other)})
		if _, err := uc.Import(ctx, in); !errors.Is(err, ErrKeyNameTaken) || len(st.m) != n {
			t.Errorf("%s: a second key under the name: %v", role, err)
		}
		in.Name = "y"
		in.File = keyfile.MarshalEnvelope(keyfile.Envelope{Type: strings.Replace(k.typ, "Verification", "Signing", 1), CborHex: "5820" + hex.EncodeToString(other)})
		if _, err := uc.Import(ctx, in); !errors.Is(err, ErrSecretKeyFile) {
			t.Errorf("%s: a signing key: %v", role, err)
		}
		in.File = keyfile.MarshalEnvelope(keyfile.Envelope{Type: "KesVerificationKey_ed25519_kes_2^6", CborHex: "5820" + hex.EncodeToString(other)})
		if _, err := uc.Import(ctx, in); !errors.Is(err, ErrNotThisPublicKey) || len(st.m) != n {
			t.Errorf("%s: a KES key: %v", role, err)
		}
	}
	if _, err := (PublicKeys{}).Import(ctx, PublicKeyImport{Role: custody.RoleKES, Name: "x"}); !errors.Is(err, ErrNotThisPublicKey) {
		t.Errorf("a role without a slot: %v", err)
	}

	// A time limit is part of the policy id, and the id is what the ledger computes.
	file := keyfile.MarshalEnvelope(keyfile.Envelope{Type: payVKeyType, CborHex: "5820" + hex.EncodeToString(pub)})
	seen := map[string]bool{}
	until := uint64(5000)
	for _, u := range []*uint64{nil, &until} {
		st := &pubStore{memReader{}}
		got, err := PublicKeys{Store: st}.Import(ctx, PublicKeyImport{Role: custody.RolePolicy, Name: "p", File: file, ValidUntil: u})
		if err != nil || seen[got.ID] {
			t.Fatalf("%+v %v", got, err)
		}
		seen[got.ID] = true
		id, err := native.Ledger{}.PolicyID(st.m[ports.NamedRef{Name: "p", Kind: ports.PolicyScript}])
		if err != nil || hex.EncodeToString(id[:]) != got.ID {
			t.Errorf("the ledger says %x, %v; the import %s", id, err, got.ID)
		}
	}
}
