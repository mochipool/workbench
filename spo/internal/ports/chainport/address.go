package chainport

import "github.com/mochipool/workbench/spo/internal/domain/chain"

// The ledger side of transaction construction is a set of narrow
// interfaces (ADR 0008), one per thing a use case asks for. The native
// adapter implements all of them; the spec's single `Ledger` port
// (spec/domain/ports.md) is this set.

// AddressKind classifies a Shelley-era or Byron address.
type AddressKind string

// Address kinds.
const (
	AddrBase       AddressKind = "base"       // payment and stake credential
	AddrPointer    AddressKind = "pointer"    // payment credential and a stake pointer
	AddrEnterprise AddressKind = "enterprise" // payment credential only
	AddrReward     AddressKind = "reward"     // stake (reward) address
	AddrByron      AddressKind = "byron"
)

// IsPayment reports whether the kind can receive a payment as upstream's
// `payment` address type: base, pointer and enterprise addresses.
func (k AddressKind) IsPayment() bool {
	return k == AddrBase || k == AddrPointer || k == AddrEnterprise
}

// Network ids as the address header carries them.
const (
	NetworkTestnet uint8 = 0
	NetworkMainnet uint8 = 1
)

// AddressInfo is what an address says about itself.
type AddressInfo struct {
	Kind      AddressKind
	NetworkID uint8
	// PaymentKeyHash is set when the payment credential is a key (not a
	// script); StakeKeyHash likewise for the stake credential.
	PaymentKeyHash *chain.KeyHash
	StakeKeyHash   *chain.KeyHash
	// PaymentIsScript is true when the payment credential is a script
	// hash: such an address cannot be spent with a key witness.
	PaymentIsScript bool
}

// AddressInspector decodes an address. It fails for a string that is not an
// address, which is how a destination is validated before anything is
// queried (SPO-Caddr-PRE-001).
type AddressInspector interface {
	InspectAddress(addr chain.Address) (AddressInfo, error)
}

// AddressBuilder builds addresses from credentials and a network id.
// The credentials are key hashes (txbuild.HashKey of the verification key).
type AddressBuilder interface {
	// BuildAddress gives an enterprise address when stake is nil, else a
	// base address.
	BuildAddress(network uint8, payment chain.KeyHash, stake *chain.KeyHash) (chain.Address, error)
	// BuildStakeAddress gives the reward address of a stake credential.
	BuildStakeAddress(network uint8, stake chain.KeyHash) (chain.StakeAddress, error)
}
