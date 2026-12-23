package party

import (
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// FeaturesOf is every feature of the body that a signer has to understand to
// witness it.
func FeaturesOf(v txview.TxView) custody.Features {
	fs := custody.NewFeatures()
	for _, o := range v.Outputs {
		if len(o.Assets) > 0 {
			fs[custody.FeatMultiAssetOutput] = struct{}{}
		}
	}
	if v.AuxDataHash != nil {
		fs[custody.FeatMetadata] = struct{}{}
	}
	if len(v.Withdrawals) > 0 {
		fs[custody.FeatWithdrawal] = struct{}{}
	}
	if len(v.Mint) > 0 {
		fs[custody.FeatMint] = struct{}{}
	}
	if v.ScriptDataHash != nil {
		fs[custody.FeatPlutusScript] = struct{}{}
	}
	if len(v.Votes) > 0 {
		fs[custody.FeatVote] = struct{}{}
	}
	if len(v.Proposals) > 0 {
		fs[custody.FeatGovernanceAction] = struct{}{}
	}
	for _, c := range v.Certificates {
		switch c.Kind {
		case txview.CertStakeRegistration:
			fs[custody.FeatStakeRegistration] = struct{}{}
		case txview.CertStakeDeregistration:
			fs[custody.FeatStakeDeregistration] = struct{}{}
		case txview.CertStakeDelegation:
			fs[custody.FeatStakeDelegation] = struct{}{}
		case txview.CertPoolRegistration:
			fs[custody.FeatPoolRegistrationOper] = struct{}{}
			fs[custody.FeatPoolRegistrationOwner] = struct{}{}
		case txview.CertPoolRetirement:
			fs[custody.FeatPoolRetirement] = struct{}{}
		case txview.CertVoteDelegation:
			fs[custody.FeatVoteDelegation] = struct{}{}
		case txview.CertStakeVoteDelegation:
			fs[custody.FeatStakeDelegation] = struct{}{}
			fs[custody.FeatVoteDelegation] = struct{}{}
		case txview.CertStakeRegDelegation:
			fs[custody.FeatStakeRegistration] = struct{}{}
			fs[custody.FeatStakeDelegation] = struct{}{}
		case txview.CertVoteRegDelegation:
			fs[custody.FeatStakeRegistration] = struct{}{}
			fs[custody.FeatVoteDelegation] = struct{}{}
		case txview.CertStakeVoteRegDeleg:
			fs[custody.FeatStakeRegistration] = struct{}{}
			fs[custody.FeatStakeDelegation] = struct{}{}
			fs[custody.FeatVoteDelegation] = struct{}{}
		case txview.CertCommitteeAuthorize:
			fs[custody.FeatCommitteeAuthorize] = struct{}{}
		case txview.CertCommitteeResign:
			fs[custody.FeatCommitteeResign] = struct{}{}
		case txview.CertDRepRegistration:
			fs[custody.FeatDRepRegistration] = struct{}{}
		case txview.CertDRepUpdate:
			fs[custody.FeatDRepUpdate] = struct{}{}
		case txview.CertDRepDeregistration:
			fs[custody.FeatDRepRetirement] = struct{}{}
		}
	}
	return fs
}

// FeaturesFor is the demand a signer of one role has to meet. A pool
// registration is witnessed by the operator's cold key and by every owner's
// stake key in different modes (ADR 0008), as the coordinator's plan has it:
// the cold key is not asked for the owner mode, nor a stake key for the
// operator mode.
func FeaturesFor(v txview.TxView, role custody.Role) custody.Features {
	all := FeaturesOf(v)
	drop := custody.Feature("")
	switch role {
	case custody.RolePoolCold:
		drop = custody.FeatPoolRegistrationOwner
	case custody.RoleStake:
		drop = custody.FeatPoolRegistrationOper
	}
	out := custody.Features{}
	for f := range all {
		if f != drop {
			out[f] = struct{}{}
		}
	}
	return out
}
