package native

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/common"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"
)

// Vote files and the voting procedures of a body, as cardano-cli 11.2.3.0
// writes them.
//
// A vote file is a text envelope of type "Governance voting procedures"
// whose cborHex is a one-voter, one-action voting-procedures map:
//
//	{ [voter type, hash] => { [tx id, index] => [decision, anchor / null] } }
//
// with the voter type 0 (committee hot key), 1 (committee hot script), 2 (DRep
// key), 3 (DRep script), 4 (pool) and the decision 0 (no), 1 (yes), 2 (abstain).
const voteEnvelopeType = "Governance voting procedures"

func ledgerVoter(v governance.Voter) (*common.Voter, error) {
	out := &common.Voter{Hash: v.Cred.Hash}
	switch {
	case v.Role == governance.RoleCommitteeHot && v.Cred.Script:
		out.Type = common.VoterTypeConstitutionalCommitteeHotScriptHash
	case v.Role == governance.RoleCommitteeHot:
		out.Type = common.VoterTypeConstitutionalCommitteeHotKeyHash
	case v.Role == governance.RoleDRep && v.Cred.Script:
		out.Type = common.VoterTypeDRepScriptHash
	case v.Role == governance.RoleDRep:
		out.Type = common.VoterTypeDRepKeyHash
	case v.Role == governance.RolePool && v.Cred.Script:
		return nil, errors.New("a pool voter has a key credential")
	case v.Role == governance.RolePool:
		out.Type = common.VoterTypeStakingPoolKeyHash
	default:
		return nil, fmt.Errorf("unknown voter role %q", v.Role)
	}
	return out, nil
}

func domainVoter(v *common.Voter) (governance.Voter, error) {
	out := governance.Voter{Cred: governance.Credential{Hash: v.Hash}}
	switch v.Type {
	case common.VoterTypeConstitutionalCommitteeHotKeyHash:
		out.Role = governance.RoleCommitteeHot
	case common.VoterTypeConstitutionalCommitteeHotScriptHash:
		out.Role, out.Cred.Script = governance.RoleCommitteeHot, true
	case common.VoterTypeDRepKeyHash:
		out.Role = governance.RoleDRep
	case common.VoterTypeDRepScriptHash:
		out.Role, out.Cred.Script = governance.RoleDRep, true
	case common.VoterTypeStakingPoolKeyHash:
		out.Role = governance.RolePool
	default:
		return out, fmt.Errorf("unknown voter type %d", v.Type)
	}
	return out, nil
}

// The decisions, by the ledger's number.
var decisions = []governance.Decision{common.GovVoteNo: governance.No, common.GovVoteYes: governance.Yes, common.GovVoteAbstain: governance.Abstain}

// SanitizeVoteDescription is governance.SanitizeDescription.
func SanitizeVoteDescription(title string) string { return governance.SanitizeDescription(title) }

// BuildVoteFile implements governanceport.VoteFileBuilder. CLIEnvelope is the file
// `cardano-cli governance vote create` writes (four-space indent, empty
// description); Envelope is what 24a stores: the same with the description
// injected and jq's two-space indent.
//
// spec: SPO-24a-EXT-004, SPO-24a-OUT-001, SPO-Pfiles-OUT-029
func (Ledger) BuildVoteFile(v governance.Vote, description string) (governanceport.VoteFile, error) {
	if err := v.Validate(); err != nil {
		return governanceport.VoteFile{}, err
	}
	b, err := encodeVote(v)
	if err != nil {
		return governanceport.VoteFile{}, err
	}
	cli, err := textEnvelope(voteEnvelopeType, "", hex.EncodeToString(b), "    ")
	if err != nil {
		return governanceport.VoteFile{}, err
	}
	env, err := textEnvelope(voteEnvelopeType, description, hex.EncodeToString(b), "  ")
	if err != nil {
		return governanceport.VoteFile{}, err
	}
	out := governanceport.VoteFile{Vote: v, CBOR: b, Envelope: env, CLIEnvelope: cli, Description: description}
	back, err := Ledger{}.DecodeVoteFile(env)
	if err != nil || back.Vote != v {
		return governanceport.VoteFile{}, errors.New("the encoded vote does not read back as the vote it was made from")
	}
	return out, nil
}

// DecodeVoteFile implements governanceport.VoteFileBuilder. A file with more than one
// voter or one action is refused (upstream examines the first entry only), and
// so is one whose bytes are not the ones the builder writes for the vote read.
//
// spec: SPO-24b-IF-005, SPO-24b-PRE-003
func (Ledger) DecodeVoteFile(envelope []byte) (governanceport.VoteFile, error) {
	var e struct {
		Type        string `json:"type"`
		Description string `json:"description"`
		CborHex     string `json:"cborHex"`
	}
	if err := json.Unmarshal(envelope, &e); err != nil || e.CborHex == "" {
		return governanceport.VoteFile{}, errors.New("the file is not a text envelope with a cborHex")
	}
	if e.Type != voteEnvelopeType {
		return governanceport.VoteFile{}, fmt.Errorf("the envelope type is %q, not %q: not a vote file", e.Type, voteEnvelopeType)
	}
	raw, err := hex.DecodeString(e.CborHex)
	if err != nil {
		return governanceport.VoteFile{}, errors.New("the vote cborHex is not hex")
	}
	v, err := decodeVote(raw)
	if err != nil {
		return governanceport.VoteFile{}, err
	}
	return governanceport.VoteFile{Vote: v, CBOR: raw, Envelope: append([]byte(nil), envelope...), Description: e.Description}, nil
}

// encodeVote writes the voting-procedures map of one vote.
func encodeVote(v governance.Vote) ([]byte, error) {
	voter, err := ledgerVoter(v.Voter)
	if err != nil {
		return nil, err
	}
	code := slices.Index(decisions, v.Decision)
	if code < 0 {
		return nil, fmt.Errorf("unknown decision %q", v.Decision)
	}
	id, err := ledgerActionID(&v.Action)
	if err != nil {
		return nil, err
	}
	return encodeLedger(common.VotingProcedures{voter: {id: {Vote: uint8(code), Anchor: ledgerAnchor(v.Anchor)}}})
}

func decodeVote(raw []byte) (governance.Vote, error) {
	var procs common.VotingProcedures
	if _, err := cbor.DecodeExact(raw, &procs); err != nil {
		return governance.Vote{}, fmt.Errorf("the vote: %w", err)
	}
	if len(procs) != 1 {
		return governance.Vote{}, errors.New("the vote file must hold exactly one voter")
	}
	var v governance.Vote
	for voter, actions := range procs {
		if voter == nil {
			return governance.Vote{}, errors.New("the vote names no voter")
		}
		var err error
		if v.Voter, err = domainVoter(voter); err != nil {
			return governance.Vote{}, err
		}
		if len(actions) != 1 {
			return governance.Vote{}, errors.New("the vote file must hold exactly one governance action")
		}
		for id, p := range actions {
			if id == nil {
				return governance.Vote{}, errors.New("the vote names no governance action")
			}
			if int(p.Vote) >= len(decisions) {
				return governance.Vote{}, fmt.Errorf("unknown vote %d", p.Vote)
			}
			v.Action, v.Decision, v.Anchor = *domainActionID(id), decisions[p.Vote], domainAnchor(p.Anchor)
		}
	}
	want, err := encodeVote(v)
	if err != nil {
		return governance.Vote{}, err
	}
	if err := sameBytes(raw, want); err != nil {
		return governance.Vote{}, fmt.Errorf("the vote is %w", err)
	}
	return v, nil
}

// encodeVotingProcedures merges the vote files of a body into the one
// voting-procedures map of body key 19: voters in the ledger's order
// (committee hot, DRep, pool; script before key within a role; then by hash),
// each voter's actions by transaction id then index. cardano-cli writes this
// order; the oracle compares it for key voters of the three roles. A voter and
// action that occur twice are refused.
//
// spec: SPO-24b-IF-005, SPO-24b-PRE-005, SPO-24b-OUT-001
func encodeVotingProcedures(votes []txbuild.VoteAttachment) ([]byte, error) {
	voters := map[common.Voter]map[common.GovActionId]common.VotingProcedure{}
	for _, va := range votes {
		var file common.VotingProcedures
		if err := file.UnmarshalCBOR(va.CBOR); err != nil {
			return nil, fmt.Errorf("a vote has no voting-procedure encoding: %w", err)
		}
		// What is merged is what was read, so it must be all the file says.
		again, err := encodeLedger(file)
		if err != nil {
			return nil, err
		}
		if err := sameBytes(va.CBOR, again); err != nil {
			return nil, fmt.Errorf("a vote is %w", err)
		}
		for voter, actions := range file {
			if voters[*voter] == nil {
				voters[*voter] = map[common.GovActionId]common.VotingProcedure{}
			}
			for id, p := range actions {
				if _, twice := voters[*voter][*id]; twice {
					return nil, fmt.Errorf("the voter votes twice on the action %x#%d", id.TransactionId, id.GovActionIdx)
				}
				voters[*voter][*id] = p
			}
		}
	}
	all := common.VotingProcedures{}
	for voter, actions := range voters {
		m := map[*common.GovActionId]common.VotingProcedure{}
		for id, p := range actions {
			m[&id] = p
		}
		all[&voter] = m
	}
	return encodeLedger(all)
}

var _ = chain.TxID{}

var (
	_ governanceport.VoteFileBuilder = Ledger{}
)
