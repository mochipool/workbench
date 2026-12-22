package custody

// RequiredKey is a credential that a transaction body names and that has to
// authorise the transaction: the keys of its certificates, withdrawals and votes, the policies it mints under, and
// its list of required signers.
type RequiredKey struct {
	// Role is the role in which the body names the key; empty for a required signer,
	// of which the body gives the hash alone.
	Role Role
	// Hash is the key hash, or the script hash with Script: then the keys that the
	// script names sign in its place.
	Hash   [28]byte
	Script bool
	// Optional: the ledger takes the body without this signature.
	Optional bool
}
