package keyport

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/ports"
)

// Message, Catalyst and pool-key registration signing (ADR 0008). Each is a
// narrow capability of a Signer; a signer implements only those its profile
// claims, and CheckSignatureSigner enforces that.

// The artefact kinds of the Calidus key and the voting key (CalidusVKey,
// VotingSKey, VoteRegistration, CalidusRegistration, CatalystQRCode, ...) are
// declared in workspace.go; the registration files are named `<pool>_<ts>`
// and `<stake>_<ts>` (SPO-Pfiles-OUT-035, SPO-Pfiles-OUT-036).

// ---- key derivation -----------------------------------------------------------------

// CalidusKeyDeriver derives the Calidus pool key pair (CIP-151) from a
// mnemonic. cardano-signer's `keygen --path calidus` derives along
// 1852H/1815H/<account>H/0/<index>, the payment path (observed: the key for
// the public test phrase equals its payment key 0/0). Upstream has no
// random-seed path, so there is no CalidusKeyGenerator: every Calidus key
// comes from a mnemonic, fresh or given. The mnemonic is the normalised
// phrase; the deriver does not keep it.
type CalidusKeyDeriver interface {
	DeriveCalidus(ctx context.Context, mnemonic *ports.Secret, account, index uint32) (KeyPair, error)
}

// VotingKeyDeriver derives the Catalyst (CIP-36) voting key pair along
// 1694H/1815H/<account>H/0/<index> and gives its bech32 `cvote_vk` public key
// text (the content of `.voting.pkey`, without the newline).
type VotingKeyDeriver interface {
	DeriveVoting(ctx context.Context, mnemonic *ports.Secret, account, index uint32) (KeyPair, string, error)
}
