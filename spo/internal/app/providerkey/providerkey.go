// Package providerkey keeps the API key of a chain provider. A stored key belongs
// to one endpoint: the record holds the endpoint's origin beside the key, inside
// the sealed store, so that whoever can write config.toml cannot move the key to a
// host of his own.
package providerkey

import (
	"bytes"
	"context"
	"errors"

	"github.com/mochipool/workbench/spo/internal/ports"
)

// Refusals of Set.
var (
	ErrEmpty    = errors.New("the token is empty")
	ErrNUL      = errors.New("the token has a NUL byte")
	ErrNoOrigin = errors.New("a key is stored for one endpoint, and none is given")
)

// boundPrefix starts a record that names its endpoint: prefix, origin, NUL, key.
// A record without it was written by an earlier version: a key from --token-fd or
// the terminal has no NUL.
const boundPrefix = "spo-bound-token/1\x00"

func recordRef(record string) ports.NamedRef {
	return ports.NamedRef{Name: record, Kind: ports.ProviderToken}
}

// bind is the record of a key stored for an endpoint.
func bind(origin string, key *ports.Secret) (*ports.Secret, error) {
	if origin == "" {
		return nil, ErrNoOrigin
	}
	var out []byte
	err := key.Use(func(b []byte) error {
		if len(b) == 0 {
			return ErrEmpty
		}
		if bytes.IndexByte(b, 0) >= 0 {
			return ErrNUL
		}
		out = make([]byte, 0, len(boundPrefix)+len(origin)+1+len(b))
		out = append(append(append(out, boundPrefix...), origin...), 0)
		out = append(out, b...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return ports.TakeSecret(out)
}

// unbind splits a stored record. The key is nil for a record that names no
// endpoint. The caller destroys the key.
func unbind(rec *ports.Secret) (origin string, key *ports.Secret, err error) {
	err = rec.Use(func(b []byte) (err error) {
		rest, ok := bytes.CutPrefix(b, []byte(boundPrefix))
		if !ok {
			return nil
		}
		host, k, ok := bytes.Cut(rest, []byte{0})
		if !ok || len(k) == 0 {
			return nil
		}
		origin = string(host)
		key, err = ports.TakeSecret(append([]byte(nil), k...))
		return err
	})
	return origin, key, err
}

// Set stores a provider's key for one endpoint, in the place of the one before.
type Set struct{ Store ports.NamedStore }

// Run stores the key; origin is the scheme, host and port it may be sent to. The
// key stays the caller's.
//
// spec: SPO-Xcustody-SEC-101
func (uc Set) Run(ctx context.Context, record, origin string, key *ports.Secret) error {
	if key.Len() == 0 {
		return ErrEmpty
	}
	bound, err := bind(origin, key)
	if err != nil {
		return err
	}
	defer bound.Destroy()
	return uc.Store.Update(ctx, func(w ports.NamedWriter) error { return w.PutSecret(recordRef(record), bound) })
}

// Clear removes a provider's key.
type Clear struct{ Store ports.NamedStore }

// Run reports whether there was a key. The store takes the deletion of an absent
// record for done, so it is looked for in the same transaction.
//
// spec: SPO-Xcustody-OUT-802
func (uc Clear) Run(ctx context.Context, record string) (had bool, err error) {
	err = uc.Store.Update(ctx, func(w ports.NamedWriter) (err error) {
		if had, err = w.Exists(recordRef(record)); err != nil || !had {
			return err
		}
		return w.Delete(recordRef(record))
	})
	return had, err
}

// Find gives the stored key of a provider to the endpoint it was stored for.
type Find struct {
	Store ports.NamedStore
	Vault ports.NamedVault
}

// Found is what is stored. Key is nil unless it may be sent to the endpoint that
// was asked for; the caller destroys it.
type Found struct {
	Stored bool
	// Origin is the endpoint the key was stored for; "" for a record of an earlier
	// version, which names none.
	Origin string
	Key    *ports.Secret
}

// Run looks for the key; an empty origin gets no key, and learns whether there is
// one.
//
// spec: SPO-Xcustody-SEC-101, SPO-Xcustody-SEC-103
func (uc Find) Run(ctx context.Context, record, origin string) (f Found, err error) {
	if err := uc.Store.View(ctx, func(r ports.NamedReader) (err error) {
		f.Stored, err = r.Exists(recordRef(record))
		return err
	}); err != nil || !f.Stored {
		return Found{}, err
	}
	rec, err := uc.Vault.Open(ctx, recordRef(record))
	if errors.Is(err, ports.ErrNotFound) {
		return Found{}, nil // removed since the look
	}
	if err != nil {
		return Found{}, err
	}
	defer rec.Destroy()
	if f.Origin, f.Key, err = unbind(rec); err != nil {
		return Found{}, err
	}
	if f.Key != nil && (origin == "" || f.Origin != origin) {
		f.Key.Destroy()
		f.Key = nil
	}
	return f, nil
}
