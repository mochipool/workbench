package party

// The fresh wallet proof (ADR 0016 decision 5; SPO-Xparty-INV-101): one peer
// asks another to sign over a random nonce with a wallet key, and the other
// answers. Both travel in sealed envelopes like every message, in either
// direction whatever the roles. What an answer proves is decided by package
// peerproof; the bodies here only bound their fields.

// Bounds of an answer. One answer carries at most MaxProofSignatures
// signatures, enough for any multi-signature wallet people run.
const (
	MaxProofSignatures     = 16
	MaxProofStatementBytes = 512
	MaxProofKeyBytes       = 128
	MaxProofScriptBytes    = 16384
)

// ProofChallenge asks for a proof. [nonce, from, until]. The two devices of the
// statement are the envelope's sender and recipient, never fields: a peer cannot
// ask in another device's name.
type ProofChallenge struct {
	Nonce       [32]byte
	From, Until int64 // unix seconds
}

func (ProofChallenge) Type() Type { return TypeProofChallenge }

// Validate refuses a zero nonce and an empty window; walletproof.Challenge has
// the full window rule.
func (m ProofChallenge) Validate() error {
	if m.Nonce == [32]byte{} {
		return bad("the nonce of a proof challenge is zero")
	}
	if m.From < 0 || m.Until <= m.From {
		return bad("the window of a proof challenge")
	}
	return nil
}

// KeyClaim is what a peer says about where its wallet key is kept. A signature
// does not show it, so it is only ever displayed as the peer's word.
type KeyClaim uint8

// The claims.
const (
	ClaimNone     KeyClaim = 0
	ClaimSoftware KeyClaim = 1
	ClaimHardware KeyClaim = 2
)

// ProofSignature is one CIP-8 signature: a COSE_Sign1 and its COSE_Key.
type ProofSignature struct{ Statement, Key []byte }

// ProofAnswer answers a challenge. [nonce, is a script, wallet credential,
// address, script language, script, key claim, [[COSE_Sign1, COSE_Key], ...]].
type ProofAnswer struct {
	Nonce    [32]byte
	IsScript bool
	Wallet   [28]byte // the key hash or the script hash
	// Address is the address the peer uses with that credential, or empty. It
	// must contain the credential; a staking part beside it is not proven.
	Address []byte
	// Language is the ledger's script tag (0 native, 1 to 3 Plutus) and Script the
	// script bytes as the ledger hashes them; both empty when the peer does not
	// have the script or the wallet is a key.
	Language   uint8
	Script     []byte
	Claim      KeyClaim
	Signatures []ProofSignature
}

func (ProofAnswer) Type() Type { return TypeProofAnswer }

// Validate checks sizes and which fields go together.
func (m ProofAnswer) Validate() error {
	switch {
	case m.Nonce == [32]byte{} || m.Wallet == [28]byte{}:
		return bad("a proof answer names a challenge and a wallet")
	case len(m.Address) != 0 && len(m.Address) != 29 && len(m.Address) != 57:
		return bad("address of %d bytes", len(m.Address))
	case len(m.Script) > MaxProofScriptBytes || m.Language > 3:
		return bad("script")
	case (!m.IsScript || len(m.Script) == 0) && (len(m.Script) != 0 || m.Language != 0):
		return bad("a script with a wallet that is not one")
	case m.Claim > ClaimHardware || (m.IsScript && m.Claim != ClaimNone):
		return bad("key claim")
	case len(m.Signatures) > MaxProofSignatures || (!m.IsScript && len(m.Signatures) != 1):
		return bad("%d signatures", len(m.Signatures))
	}
	for _, g := range m.Signatures {
		if len(g.Statement) == 0 || len(g.Statement) > MaxProofStatementBytes || len(g.Key) == 0 || len(g.Key) > MaxProofKeyBytes {
			return bad("signature size")
		}
	}
	return nil
}
