package n2c

import (
	"errors"
	"fmt"
	"math"

	"github.com/blinklabs-io/gouroboros/cbor"
	lcommon "github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/protocol/localstatequery"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
)

// Decoders of the governance replies, from the bytes of a real node
// (testdata/node-*.hex) and the ledger's encoders. A sum is [tag, fields...] with
// the constructors numbered from 0 in the order the ledger declares them, and an
// optional value is [] or [value].

// tagged splits a sum.
func tagged(raw []byte) (tag uint64, fields []cbor.RawMessage, err error) {
	var parts []cbor.RawMessage
	if _, err := cbor.Decode(raw, &parts); err != nil || len(parts) == 0 {
		return 0, nil, errors.New("not a tagged value")
	}
	if _, err := cbor.Decode(parts[0], &tag); err != nil {
		return 0, nil, errors.New("not a tagged value")
	}
	return tag, parts[1:], nil
}

// optional splits an optional value.
func optional(raw []byte) (value []byte, ok bool, err error) {
	var parts []cbor.RawMessage
	if _, err := cbor.Decode(raw, &parts); err != nil || len(parts) > 1 {
		return nil, false, errors.New("not an optional value")
	}
	if len(parts) == 0 {
		return nil, false, nil
	}
	return parts[0], true, nil
}

func toCredential(raw []byte) (governance.Credential, error) {
	tag, f, err := tagged(raw)
	if err != nil || len(f) != 1 || tag > 1 {
		return governance.Credential{}, errors.New("not a credential")
	}
	var h []byte
	if _, err := cbor.Decode(f[0], &h); err != nil || len(h) != 28 {
		return governance.Credential{}, errors.New("not a credential")
	}
	return governance.Credential{Script: tag == 1, Hash: [28]byte(h)}, nil
}

// decodeConstitution reads [anchor, script hash or null].
func decodeConstitution(raw []byte) (governance.Constitution, error) {
	var c struct {
		cbor.StructAsArray
		Anchor lcommon.GovAnchor
		Script *[]byte
	}
	if _, err := cbor.Decode(raw, &c); err != nil {
		return governance.Constitution{}, fmt.Errorf("constitution: %w", err)
	}
	out := governance.Constitution{Anchor: governance.Anchor{URL: c.Anchor.Url, Hash: c.Anchor.DataHash}}
	if c.Script != nil {
		if len(*c.Script) != 28 {
			return governance.Constitution{}, fmt.Errorf("the guardrails script hash has %d bytes", len(*c.Script))
		}
		h := [28]byte(*c.Script)
		out.Script = &h
	}
	return out, nil
}

// committee is the ledger's CommitteeMembersState.
type committee struct {
	members   []governance.CommitteeMember
	threshold *chain.Rational // nil: there is no committee
}

// credentialKey makes a credential usable as the key of a decoded map.
type credentialKey struct {
	cbor.StructAsArray
	Tag  uint64
	Hash lcommon.Blake2b224
}

// decodeCommittee reads [{cold => [hot status, status, optional term, change]},
// optional threshold, epoch].
func decodeCommittee(raw []byte) (committee, error) {
	var r struct {
		cbor.StructAsArray
		Members   map[credentialKey]cbor.RawMessage
		Threshold cbor.RawMessage
		Epoch     uint64
	}
	if _, err := cbor.Decode(raw, &r); err != nil {
		return committee{}, fmt.Errorf("committee state: %w", err)
	}
	var out committee
	for k, v := range r.Members {
		if k.Tag > 1 {
			return committee{}, errors.New("committee state: a cold credential of an unknown kind")
		}
		m, err := decodeMember(v)
		if err != nil {
			return committee{}, fmt.Errorf("committee state: %w", err)
		}
		m.Cold = governance.Credential{Script: k.Tag == 1, Hash: [28]byte(k.Hash)}
		out.members = append(out.members, m)
	}
	t, ok, err := optional(r.Threshold)
	if err != nil {
		return committee{}, fmt.Errorf("committee state: threshold: %w", err)
	}
	if ok {
		var q cbor.Rat
		if _, err := cbor.Decode(t, &q); err != nil || q.Rat == nil || !q.Num().IsUint64() || !q.Denom().IsUint64() || q.Denom().Sign() == 0 {
			return committee{}, errors.New("the committee threshold is not a fraction of 64-bit numbers")
		}
		out.threshold = &chain.Rational{Num: q.Num().Uint64(), Den: q.Denom().Uint64()}
	}
	return out, nil
}

func decodeMember(raw []byte) (governance.CommitteeMember, error) {
	var m governance.CommitteeMember
	var parts []cbor.RawMessage
	if _, err := cbor.Decode(raw, &parts); err != nil || len(parts) != 4 {
		return m, errors.New("a member's state is not an array of four")
	}
	tag, f, err := tagged(parts[0])
	switch {
	case err == nil && tag == 0 && len(f) == 1:
		m.Auth = governance.HotAuthorized
		if m.Hot, err = toCredential(f[0]); err != nil {
			return m, fmt.Errorf("the hot key of a member: %w", err)
		}
	case err == nil && tag == 1 && len(f) == 0:
		m.Auth = governance.HotNotAuthorized
	case err == nil && tag == 2 && len(f) == 1:
		m.Auth = governance.HotResigned
	default:
		return m, errors.New("the authorisation of a member is of an unknown kind")
	}
	var status uint64
	if _, err := cbor.Decode(parts[1], &status); err != nil || status > 2 {
		return m, errors.New("the status of a member is unknown")
	}
	m.Status = []string{"Active", "Expired", "Unrecognized"}[status]
	term, ok, err := optional(parts[2])
	if err != nil {
		return m, fmt.Errorf("the term of a member: %w", err)
	}
	m.Expiry = chain.Unknown[uint64]("the node did not state the member's term")
	if ok {
		var e uint64
		if _, err := cbor.Decode(term, &e); err != nil {
			return m, errors.New("the term of a member is not an epoch")
		}
		if e != math.MaxUint64 { // the genesis can give a term without an end
			m.Expiry = chain.Value(e)
		}
	}
	tag, f, err = tagged(parts[3])
	if err != nil || tag > 4 || (tag == 4) != (len(f) == 1) || len(f) > 1 {
		return m, errors.New("the next change of a member is unknown")
	}
	m.NextChange = []string{"ToBeEnacted", "ToBeRemoved", "NoChange", "ToBeExpired", "TermAdjusted"}[tag]
	return m, nil
}

// prevActionIDs takes the ids of the last enacted actions out of a ratify state:
// [enact state, enacted, expired, delayed], and in the enact state
// [committee, constitution, parameters, previous parameters, treasury,
// withdrawals, previous action ids].
func prevActionIDs(raw []byte) ([]byte, error) {
	var r, enact []cbor.RawMessage
	if _, err := cbor.Decode(raw, &r); err != nil || len(r) != 4 {
		return nil, errors.New("ratify state: not an array of four")
	}
	if _, err := cbor.Decode(r[0], &enact); err != nil || len(enact) != 7 {
		return nil, errors.New("ratify state: the enact state is not an array of seven")
	}
	return enact[6], nil
}

// liveProposals takes the proposals out of a governance state: [proposals,
// committee, constitution, parameters, previous parameters, future parameters,
// DRep pulsing state], the proposals being [last enacted ids, [action state]].
func liveProposals(raw []byte) ([]localstatequery.GovActionState, error) {
	var state, props []cbor.RawMessage
	if _, err := cbor.Decode(raw, &state); err != nil || len(state) != 7 {
		return nil, errors.New("governance state: not an array of seven")
	}
	if _, err := cbor.Decode(state[0], &props); err != nil || len(props) != 2 {
		return nil, errors.New("governance state: the proposals are not an array of two")
	}
	var out []localstatequery.GovActionState
	if _, err := cbor.Decode(props[1], &out); err != nil {
		return nil, fmt.Errorf("governance state: the proposals: %w", err)
	}
	return out, nil
}
