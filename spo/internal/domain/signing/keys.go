package signing

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// KeysOf lists the credentials that the body names and that have to authorise
// it, by the ledger's rules for Conway. The keys that spend the inputs are not among
// them: a body does not say whose its inputs are. A credential that cannot be read is
// an error and is never left out.
//
// spec: SPO-Xparty-SEC-841
func KeysOf(v txview.TxView) ([]custody.RequiredKey, error) {
	var out []custody.RequiredKey
	named := func(role custody.Role, cred string, optional bool) error {
		k := custody.RequiredKey{Role: role, Optional: optional}
		form, h, _ := strings.Cut(cred, ":")
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != len(k.Hash) || (form != "key" && form != "script") {
			return fmt.Errorf("party: %q is not a credential", cred)
		}
		copy(k.Hash[:], b)
		k.Script = form == "script"
		out = append(out, k)
		return nil
	}
	for _, c := range v.Certificates {
		var err error
		switch c.Kind {
		case txview.CertPoolRegistration:
			if c.PoolReg == nil {
				return nil, fmt.Errorf("party: a pool registration without its parameters")
			}
			out = append(out, custody.RequiredKey{Role: custody.RolePoolCold, Hash: c.PoolReg.Operator})
			for _, o := range c.PoolReg.Owners {
				out = append(out, custody.RequiredKey{Role: custody.RoleStake, Hash: o})
			}
		case txview.CertPoolRetirement:
			out = append(out, custody.RequiredKey{Role: custody.RolePoolCold, Hash: c.Pool})
		case txview.CertCommitteeAuthorize, txview.CertCommitteeResign:
			err = named(custody.RoleCommitteeCold, c.Credential, false)
		case txview.CertDRepRegistration, txview.CertDRepDeregistration, txview.CertDRepUpdate:
			err = named(custody.RoleDRep, c.Credential, false)
		case txview.CertStakeRegistration:
			// The old form (tag 0) registers without a signature.
			err = named(custody.RoleStake, c.Credential, c.Tag == 0)
		case txview.CertStakeDeregistration, txview.CertStakeDelegation, txview.CertVoteDelegation, txview.CertStakeVoteDelegation,
			txview.CertStakeRegDelegation, txview.CertVoteRegDelegation, txview.CertStakeVoteRegDeleg:
			err = named(custody.RoleStake, c.Credential, false)
		default:
			err = fmt.Errorf("party: who signs a certificate %q is not known", c.Kind)
		}
		if err != nil {
			return nil, err
		}
	}
	for _, w := range v.Withdrawals {
		k, err := accountKey(w.Account)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	for _, vote := range v.Votes {
		who, h, _ := strings.Cut(vote.Voter, ":")
		role, cred := custody.Role(""), ""
		switch who {
		case "pool":
			role, cred = custody.RolePoolCold, "key:"+h
		case "drep-key", "drep-script":
			role, cred = custody.RoleDRep, strings.TrimPrefix(who, "drep-")+":"+h
		case "committee-key", "committee-script":
			role, cred = custody.RoleCommitteeHot, strings.TrimPrefix(who, "committee-")+":"+h
		default:
			return nil, fmt.Errorf("party: %q is not a voter", vote.Voter)
		}
		if err := named(role, cred, false); err != nil {
			return nil, err
		}
	}
	for _, m := range v.Mint {
		// A policy is a script; which of its keys sign is for the script to say.
		out = append(out, custody.RequiredKey{Role: custody.RolePolicy, Hash: m.Policy, Script: true})
	}
	for _, h := range v.RequiredSigners {
		out = append(out, custody.RequiredKey{Hash: h})
	}
	return out, nil
}

// accountKey is the credential of a reward account (CIP-19: 0xe for a key, 0xf for a
// script, then the network, then the hash).
func accountKey(account string) (k custody.RequiredKey, err error) {
	_, b, err := chain.Bech32Decode(account)
	if err != nil || len(b) != 1+len(k.Hash) || (b[0]>>4 != 0xe && b[0]>>4 != 0xf) {
		return k, fmt.Errorf("party: %q is not a reward account", account)
	}
	k.Role, k.Script = custody.RoleStake, b[0]>>4 == 0xf
	copy(k.Hash[:], b[1:])
	return k, nil
}
