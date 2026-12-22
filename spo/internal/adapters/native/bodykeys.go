package native

import (
	"encoding/hex"
	"strings"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// certRoles is the role of the key that a certificate's credential names. The cold key of
// a pool is not a credential: it is added from the certificate's own field.
var certRoles = map[string]custody.Role{
	txview.CertStakeRegistration:   custody.RoleStake,
	txview.CertStakeDeregistration: custody.RoleStake,
	txview.CertStakeDelegation:     custody.RoleStake,
	txview.CertVoteDelegation:      custody.RoleStake,
	txview.CertStakeVoteDelegation: custody.RoleStake,
	txview.CertStakeRegDelegation:  custody.RoleStake,
	txview.CertVoteRegDelegation:   custody.RoleStake,
	txview.CertStakeVoteRegDeleg:   custody.RoleStake,
	txview.CertCommitteeAuthorize:  custody.RoleCommitteeCold,
	txview.CertCommitteeResign:     custody.RoleCommitteeCold,
	txview.CertDRepRegistration:    custody.RoleDRep,
	txview.CertDRepDeregistration:  custody.RoleDRep,
	txview.CertDRepUpdate:          custody.RoleDRep,
}

var voterRoles = map[string]custody.Role{
	"drep-key":      custody.RoleDRep,
	"committee-key": custody.RoleCommitteeHot,
	"pool":          custody.RolePoolCold,
}

// BodyKeys reads the keys the certificates, withdrawals and votes of a transaction name.
// Script credentials are left out: no key of a device answers for them.
//
// spec: SPO-Xcustody-INV-760
func (v TxViewer) BodyKeys(tx []byte) (custody.BodyKeys, error) {
	body, err := v.BodyOf(tx)
	if err != nil {
		return custody.BodyKeys{}, err
	}
	view, err := v.View(body)
	if err != nil {
		return custody.BodyKeys{}, err
	}
	var out custody.BodyKeys
	seen := map[custody.KeyRef]bool{}
	add := func(role custody.Role, hash []byte) error {
		id, err := identity.NewRef(identity.KindKeyHash, hash)
		if err != nil {
			return err
		}
		k := custody.KeyRef{Role: role, Identity: id}
		if !seen[k] {
			seen[k] = true
			out.Named = append(out.Named, k)
		}
		return nil
	}
	for _, c := range view.Certificates {
		switch {
		case c.PoolReg != nil:
			out.PoolRegistration = true
			if err := add(custody.RolePoolCold, c.PoolReg.Operator[:]); err != nil {
				return custody.BodyKeys{}, err
			}
			continue
		case c.Kind == txview.CertPoolRetirement && c.HasPool:
			if err := add(custody.RolePoolCold, c.Pool[:]); err != nil {
				return custody.BodyKeys{}, err
			}
			continue
		}
		role, known := certRoles[c.Kind]
		h, isKey := strings.CutPrefix(c.Credential, "key:")
		if !known || !isKey {
			continue
		}
		raw, err := hex.DecodeString(h)
		if err != nil {
			return custody.BodyKeys{}, err
		}
		if err := add(role, raw); err != nil {
			return custody.BodyKeys{}, err
		}
	}
	for _, w := range view.Withdrawals {
		_, raw, err := chain.Bech32Decode(w.Account)
		if err != nil {
			return custody.BodyKeys{}, err
		}
		if len(raw) != 29 || raw[0]&0xf0 != 0xe0 { // a script account
			continue
		}
		if err := add(custody.RoleStake, raw[1:]); err != nil {
			return custody.BodyKeys{}, err
		}
	}
	for _, vote := range view.Votes {
		kind, h, _ := strings.Cut(vote.Voter, ":")
		role, isKey := voterRoles[kind]
		if !isKey {
			continue
		}
		raw, err := hex.DecodeString(h)
		if err != nil {
			return custody.BodyKeys{}, err
		}
		if err := add(role, raw); err != nil {
			return custody.BodyKeys{}, err
		}
	}
	return out, nil
}
