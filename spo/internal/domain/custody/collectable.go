package custody

// Which keys sign a transaction whose signatures are collected, and by which way.
// The rule is about the key and is asked by every workflow, by the store of a
// collection and by the signer, so that no command can bend it.

// SignsElsewhere reports whether a key of this role may witness a transaction that
// was built on another computer. The operational keys (KES, VRF) and the keys that
// sign messages witness none.
//
// spec: SPO-Xparty-PRE-600
func (r Role) SignsElsewhere() bool {
	switch r {
	case RolePayment, RoleStake, RolePoolCold, RoleDRep, RoleCommitteeCold, RoleCommitteeHot, RolePolicy:
		return true
	}
	return false
}

// SignsOverSession reports whether a peer may ask for a signature of a key of this
// role over a session. Only a stake key: what a peer can ask of it is bounded by a
// scope the holder granted. Every other key signs by witness file only, which its
// holder carries, reads and names the key for:
//
//   - a pool's cold key and a committee cold key are kept off every networked computer;
//   - a paying key moves money;
//   - a DRep key speaks for everybody who delegated to it, and its retirement or a
//     vote cannot be taken back by the holder of anything else;
//   - a committee hot key casts votes that bind the committee member;
//   - a policy key makes tokens that others take for the issuer's.
//
// spec: SPO-Xparty-SEC-600
func (r Role) SignsOverSession() bool { return r == RoleStake }

// SlotSuffix is the ending of a collected signature's name, and of the word by which
// the holder names the key to sign with. A paying key has none.
func (r Role) SlotSuffix() string {
	switch r {
	case RoleStake:
		return ".staking"
	case RolePoolCold:
		return ".node"
	case RoleDRep:
		return ".drep"
	case RoleCommitteeCold:
		return ".cc-cold"
	case RoleCommitteeHot:
		return ".cc-hot"
	case RolePolicy:
		return ".policy"
	}
	return ""
}
