package vaultkms

import (
	"github.com/mochipool/workbench/spo/internal/ports/wrapport"

	"fmt"
)

// Options are the client-side settings of both backends.
type Options struct {
	Vault VaultOptions
	KMS   KMSOptions
}

// Open returns the backend a reference names, with the client-side options.
// The caller has checked the reference against the local configuration (a
// slot's stored reference is only a claim); the options say how to
// authenticate, which CA to trust, and whether plain http to loopback or a
// private KMS or STS endpoint is allowed, which a reference alone never is.
func Open(ref wrapport.BackendRef, o Options) (wrapport.KeyWrapBackend, error) {
	switch ref.Kind {
	case wrapport.BackendVaultTransit:
		return NewVault(ref, o.Vault)
	case wrapport.BackendAWSKMS:
		return NewKMS(ref, o.KMS)
	}
	return nil, fmt.Errorf("%w: unknown backend kind %q", wrapport.ErrBackendConfig, ref.Kind)
}
