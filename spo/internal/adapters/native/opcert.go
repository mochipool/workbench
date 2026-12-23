package native

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/cbor"

	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/signatureport"
)

// VaultSigner signs with keys that sit in the vault. It issues operational
// certificates with a pool cold key and witnesses transactions with payment
// and stake keys; a key is opened for the call and destroyed after it.
type VaultSigner struct {
	Vault ports.Vault
	// Keys finds the signing keys of the vault by identity. When nil, the
	// vault is used as the index if it is a store that can list its artefacts.
	Keys keyport.KeyIndex
}

// Profile implements keyport.Signer.
func (VaultSigner) Profile() custody.Profile {
	return custody.NewProfile("vault").
		Allow(custody.RolePoolCold, custody.OpIssueOpCert, custody.OpWitnessTx).
		// A software signer signs a body hash: no limit on features.
		Allow(custody.RolePayment, custody.OpWitnessTx).
		Allow(custody.RoleStake, custody.OpWitnessTx).
		Allow(custody.RolePolicy, custody.OpWitnessTx).
		Allow(custody.RoleDRep, custody.OpWitnessTx).
		Allow(custody.RoleCommitteeCold, custody.OpWitnessTx).
		Allow(custody.RoleCommitteeHot, custody.OpWitnessTx)
}

// coldSeed extracts the 32-byte seed from a cardano-cli StakePoolSigningKey_ed25519
// envelope held in guarded memory. The seed is returned in guarded memory;
// the temporaries on the way are wiped. (The envelope parser copies the cborHex
// into a byte slice, not a string, so it can be wiped.)
func coldSeed(env *secret.Buffer) (*secret.Buffer, error) {
	var seed *secret.Buffer
	err := env.Use(func(b []byte) error {
		var e struct {
			Type    string          `json:"type"`
			CborHex json.RawMessage `json:"cborHex"`
		}
		if err := json.Unmarshal(b, &e); err != nil {
			return errors.New("the cold signing key is not a text envelope")
		}
		defer wipe(e.CborHex)
		if e.Type != "StakePoolSigningKey_ed25519" {
			return fmt.Errorf("unsupported cold signing key type %q: only StakePoolSigningKey_ed25519 can be used in process", e.Type)
		}
		h := e.CborHex
		if len(h) < 2 || h[0] != '"' || h[len(h)-1] != '"' {
			return errors.New("the cold signing key envelope has no cborHex")
		}
		h = h[1 : len(h)-1]
		raw := make([]byte, hex.DecodedLen(len(h)))
		defer wipe(raw)
		n, err := hex.Decode(raw, h)
		if err != nil || n != 34 || raw[0] != 0x58 || raw[1] != 0x20 {
			return errors.New("the cold signing key is not a 32-byte Ed25519 key")
		}
		seed = secret.Take(append([]byte(nil), raw[2:n]...))
		return nil
	})
	return seed, err
}

// IssueOpCert implements signatureport.OpCertIssuer.
//
// spec: SPO-04d-EXT-003, SPO-04d-INV-005
func (v VaultSigner) IssueOpCert(ctx context.Context, cold custody.Key[custody.PoolCold], req signatureport.OpCertRequest) ([]byte, error) {
	ref, err := v.secretRef(ctx, cold.Ref())
	if err != nil {
		return nil, err
	}
	env, err := v.Vault.Open(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("open the cold signing key: %w", err)
	}
	defer env.Destroy()
	seed, err := coldSeed(env)
	if err != nil {
		return nil, err
	}
	defer seed.Destroy()

	var oc *bursa.OperationalCertificate
	if err := seed.Use(func(s []byte) error {
		var err error
		oc, err = bursa.CreateOperationalCertificate(req.KesVKey, req.Counter, req.KesPeriod, s)
		return err
	}); err != nil {
		return nil, err
	}
	if len(oc.ColdSignature) != ed25519.SignatureSize || len(oc.ColdVkey) != ed25519.PublicKeySize {
		return nil, errors.New("operational certificate has unexpected sizes")
	}
	// The certificate is made from the demand's own fields; the cold key that
	// signed it must be the one demanded.
	if err := checkIdentity(cold.Ref(), oc.ColdVkey); err != nil {
		return nil, err
	}
	raw, err := encodeOpCert(oc)
	if err != nil {
		return nil, err
	}
	return envelope(bursa.KeyFile{Type: pool.TypeOpCert, CborHex: hex.EncodeToString(raw)})
}

// encodeOpCert encodes [[kes_vkey, counter, period, cold_signature], cold_vkey],
// the shape cardano-cli writes. bursa decodes this form (DecodeOpCert) but has no
// encoder for it.
func encodeOpCert(oc *bursa.OperationalCertificate) ([]byte, error) {
	return cbor.Encode([]any{[]any{oc.KesVkey, oc.IssueNumber, oc.KesPeriod, oc.ColdSignature}, oc.ColdVkey})
}

var _ signatureport.OpCertIssuer = VaultSigner{}
