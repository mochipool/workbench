package signatureport

import (
	"context"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
)

// ---- signing ----------------------------------------------------------------------

// MessageRequest asks for a CIP-8 message signature. Address is the raw
// address the message is signed for (it goes into the protected header and
// must belong to the key); Hashed signs the blake2b-224 hash of Payload.
type MessageRequest struct {
	Key     custody.KeyRef
	Address []byte
	Payload []byte
	Hashed  bool
}

// SignedMessage is the COSE_Sign1 and COSE_Key of a CIP-8 signature, as the
// bytes (the CIP-30 `signData` result is their hex).
type SignedMessage struct {
	Sign1 []byte
	Key   []byte
}

// MessageSigner signs CIP-8 messages with a payment or stake key. SignMessage
// refuses a payload that starts with `spo-` or `spo/`, checked on the data
// before any hashing (cose.IsReserved, SPO-Xwalletproof-SEC-016); the typed
// methods of ProofSigner (a separate port) are the only way to sign one.
type MessageSigner interface {
	keyport.Signer
	SignMessage(ctx context.Context, req MessageRequest) (SignedMessage, error)
}

// MessageVerifier verifies CIP-8 messages. It needs no key, but a hardware
// wallet's message is checked by the same adapter that made it, so it is a
// capability of a signer.
type MessageVerifier interface {
	keyport.Signer
	VerifyMessage(ctx context.Context, sign1, key, external []byte, checkAddress bool) (cose.Verified, error)
}

// Registration is a signed registration: the metadata CBOR (the content of a
// `.cbor` metadata file for the send transaction) and its JSON form.
type Registration struct {
	CBOR []byte
	JSON string
}

// Cip36Signer signs a Catalyst registration with a stake key. The signer
// checks that the key is the registration's stake key.
type Cip36Signer interface {
	keyport.Signer
	SignCip36(ctx context.Context, key custody.Key[custody.Stake], reg cose.Cip36) (Registration, error)
}

// Cip88Signer signs a Calidus registration with the pool cold key. The signer
// checks that the key's hash is the registration's pool id.
type Cip88Signer interface {
	keyport.Signer
	SignCip88(ctx context.Context, key custody.Key[custody.PoolCold], reg cose.Cip88) (Registration, error)
}

// CheckSignatureSigner is the CheckSigner of these capabilities: a signer
// whose profile claims one must implement its interface.
func CheckSignatureSigner(s keyport.Signer) error {
	p := s.Profile()
	claims := map[custody.Operation]bool{}
	for _, role := range custody.Roles() {
		for _, op := range p.Operations(role) {
			claims[op] = true
		}
	}
	if claims[custody.OpSignMessage] {
		if _, ok := s.(MessageSigner); !ok {
			return fmt.Errorf("signer %q claims %s but does not implement MessageSigner", p.Name(), custody.OpSignMessage)
		}
	}
	if claims[custody.OpSignCip36] {
		if _, ok := s.(Cip36Signer); !ok {
			return fmt.Errorf("signer %q claims %s but does not implement Cip36Signer", p.Name(), custody.OpSignCip36)
		}
	}
	if claims[custody.OpSignCip88] {
		if _, ok := s.(Cip88Signer); !ok {
			return fmt.Errorf("signer %q claims %s but does not implement Cip88Signer", p.Name(), custody.OpSignCip88)
		}
	}
	if claims[custody.OpSignText] {
		if _, ok := s.(TextSigner); !ok {
			return fmt.Errorf("signer %q claims %s but does not implement TextSigner", p.Name(), custody.OpSignText)
		}
	}
	return nil
}
