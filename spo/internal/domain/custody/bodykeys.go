package custody

// BodyKeys are the keys a transaction body names, other than those of its inputs: what
// a hardware wallet must be shown as its own keys before it signs the body in its
// ordinary mode. A device refuses a certificate, a withdrawal or a vote whose credential
// it is given as a bare hash (SPO-Xcustody-INV-760).
type BodyKeys struct {
	// PoolRegistration: the body registers a pool. A device signs it either as the
	// operator, with the cold key and the paying key, or as one owner, with that
	// owner's stake key and nothing else (SPO-Xcustody-INV-761).
	PoolRegistration bool
	// Named are the keys of the certificates, withdrawals and votes, with their roles.
	// Of a pool registration it is the operator's cold key only.
	Named []KeyRef
}

// DeviceCalls splits the keys one device holds into the calls it accepts for a body. The
// indexes of keys are returned, every one exactly once, in as few calls as possible: one
// for an ordinary transaction, and for a pool registration one for the operator (cold and
// paying key) and one for each owner. A multi-signature key (path 1854H) is never put in
// a call with another kind of key.
//
// spec: SPO-Xcustody-INV-761, SPO-Xcustody-INV-762
func DeviceCalls(body BodyKeys, keys []KeyRef, multisig func(int) bool) [][]int {
	var out [][]int
	at := map[string]int{}
	for i, k := range keys {
		group := "ordinary"
		switch {
		case multisig != nil && multisig(i):
			group = "multisig"
		case body.PoolRegistration && k.Role == RoleStake:
			out = append(out, []int{i})
			continue
		}
		if j, ok := at[group]; ok {
			out[j] = append(out[j], i)
			continue
		}
		at[group] = len(out)
		out = append(out, []int{i})
	}
	return out
}
