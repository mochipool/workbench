package native

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/ledger/conway"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// Action files, as cardano-cli 11.2.3.0 `governance action create-*` writes
// them: a text envelope of type "Governance proposal" whose cborHex is the
// proposal procedure
//
//	[deposit, reward account, governance action, anchor]
//
// with the governance action
//
//	info                [6]
//	no confidence       [3, previous id / null]
//	hard fork           [1, previous id / null, [major, minor]]
//	new constitution    [5, previous id / null, [[url, hash], guardrails script / null]]
//	update committee    [4, previous id / null, {removed credentials}, {added credential: end epoch}, threshold]
//	treasury withdrawal [2, {reward account: lovelace}, guardrails script / null]
//	parameter change    [0, previous id / null, {parameter number: value}, guardrails script / null] (govparams.go)
//
// where the committee sets and maps are ordered as the ledger orders credentials
// (script before key, then by hash) and the threshold is a tag-30 rational.
const actionEnvelopeType = "Governance proposal"

var actionDescriptions = map[governance.ActionKind]string{
	governance.InfoAction:          "Info proposal",
	governance.NoConfidenceAction:  "Motion of no confidence proposal",
	governance.HardForkInitiation:  "Hardfork initiation proposal",
	governance.NewConstitution:     "Update to the Constitution or policy proposal",
	governance.UpdateCommittee:     "New constitutional committee and/or threshold and/or terms proposal",
	governance.TreasuryWithdrawals: "Treasury withdrawal proposal",
	governance.ParameterChange:     "Update protocol parameters proposal",
}

// BuildActionFile implements ports.ActionFileBuilder.
//
// spec: SPO-25a-EXT-005, SPO-25a-EXT-006, SPO-25a-EXT-007, SPO-25a-EXT-008, SPO-25a-EXT-009, SPO-25a-EXT-010,
// spec: SPO-25a-EXT-012, SPO-25a-EXT-013, SPO-25a-OUT-002, SPO-Pfiles-OUT-030
func (Ledger) BuildActionFile(a governance.Action) (ports.ActionFile, error) {
	if err := a.Validate(); err != nil {
		return ports.ActionFile{}, err
	}
	if a.Kind == governance.ParameterChange {
		// The canonical set, in the ledger's order.
		params, err := governance.CheckParams(a.Params)
		if err != nil {
			return ports.ActionFile{}, err
		}
		a.Params = params
	}
	b, err := encodeAction(a)
	if err != nil {
		return ports.ActionFile{}, err
	}
	env, err := textEnvelope(actionEnvelopeType, actionDescriptions[a.Kind], hex.EncodeToString(b), "    ")
	if err != nil {
		return ports.ActionFile{}, err
	}
	out := ports.ActionFile{Action: a, CBOR: b, Envelope: env}
	back, err := Ledger{}.DecodeActionFile(env)
	if err != nil {
		return ports.ActionFile{}, fmt.Errorf("the encoded action does not read back: %w", err)
	}
	if !sameAction(a, back.Action) {
		return ports.ActionFile{}, errors.New("the encoded action reads back as another action")
	}
	return out, nil
}

// encodeAction writes the proposal procedure of an action in the form
// cardano-cli writes. DecodeActionFile requires a file to equal it.
func encodeAction(a governance.Action) ([]byte, error) {
	ret, _, err := stakeAddress(a.Return)
	if err != nil {
		return nil, fmt.Errorf("deposit return: %w", err)
	}
	prev, err := ledgerActionID(a.Prev)
	if err != nil {
		return nil, err
	}
	var act common.GovAction
	switch a.Kind {
	case governance.InfoAction:
		act, err = common.NewInfoGovAction()
	case governance.NoConfidenceAction:
		act, err = common.NewNoConfidenceGovAction(prev)
	case governance.HardForkInitiation:
		if a.Version.Major > maxHardForkMajor {
			return nil, fmt.Errorf("the protocol version %d is above %d, the highest the Conway ledger reads", a.Version.Major, maxHardForkMajor)
		}
		act, err = common.NewHardForkInitiationGovAction(prev, uint(a.Version.Major), uint(a.Version.Minor))
	case governance.NewConstitution:
		act, err = common.NewNewConstitutionGovAction(prev, common.GovAnchor{Url: a.Constitution.URL, DataHash: a.Constitution.Hash}, optionalHash(a.Guardrails))
	case governance.TreasuryWithdrawals:
		ws, seen := map[*common.Address]uint64{}, map[string]bool{}
		for i, w := range a.Withdrawals {
			acct, _, err := stakeAddress(w.Account)
			if err != nil {
				return nil, fmt.Errorf("withdrawal %d: %w", i, err)
			}
			if seen[acct.String()] {
				return nil, fmt.Errorf("the treasury withdrawal names the account %s twice", acct.String())
			}
			seen[acct.String()] = true
			ws[&acct] = uint64(w.Amount)
		}
		act, err = common.NewTreasuryWithdrawalGovAction(ws, optionalHash(a.Guardrails))
	case governance.ParameterChange:
		upd, uerr := ledgerParamUpdate(a.Params)
		if uerr != nil {
			return nil, uerr
		}
		act, err = conway.NewConwayParameterChangeGovAction(prev, upd, optionalHash(a.Guardrails))
	case governance.UpdateCommittee:
		quorum, qerr := ledgerRat(a.Threshold)
		if qerr != nil {
			return nil, fmt.Errorf("the committee threshold: %w", qerr)
		}
		rem := make([]common.Credential, len(a.Remove))
		for i, c := range a.Remove {
			rem[i] = ledgerCred(c.Script, c.Hash)
		}
		add := map[*common.Credential]uint64{}
		for _, m := range a.Add {
			c := ledgerCred(m.Cold.Script, m.Cold.Hash)
			add[&c] = m.Epoch
		}
		act, err = common.NewUpdateCommitteeGovAction(prev, rem, add, quorum)
	default:
		return nil, fmt.Errorf("%w: %q", governance.ErrActionKind, a.Kind)
	}
	if err != nil {
		return nil, err
	}
	wrapped, err := conway.NewConwayGovAction(act)
	if err != nil {
		return nil, err
	}
	p := &conway.ConwayProposalProcedure{PPDeposit: uint64(a.Deposit), PPRewardAccount: ret, PPGovAction: wrapped,
		PPAnchor: common.GovAnchor{Url: a.Anchor.URL, DataHash: a.Anchor.Hash}}
	if a.Kind == governance.ParameterChange {
		return cbor.Encode(p) // the ledger's cost models are indefinite-length arrays
	}
	return encodeLedger(p)
}

// maxHardForkMajor is the highest major version the Conway ledger, and so
// gouroboros, decodes in a hard-fork action.
const maxHardForkMajor = 12

func optionalHash(h *[28]byte) []byte {
	if h == nil {
		return nil
	}
	return h[:]
}

func domainHash(b []byte) (*[28]byte, error) {
	if b == nil {
		return nil, nil
	}
	if len(b) != 28 {
		return nil, fmt.Errorf("a script hash is %d bytes, not 28", len(b))
	}
	h := [28]byte(b)
	return &h, nil
}

// sameAction compares what an action file carries (the deposit-return address
// is compared by credential and network, not by spelling).
func sameAction(a, b governance.Action) bool {
	norm := func(x governance.Action) governance.Action {
		x.Return, x.ReturnKey = "", governance.Credential{}
		x.Withdrawals = append([]governance.Withdrawal(nil), x.Withdrawals...)
		sort.SliceStable(x.Withdrawals, func(i, j int) bool { return x.Withdrawals[i].Account < x.Withdrawals[j].Account })
		x.Add = append([]governance.CommitteeAdd(nil), x.Add...)
		sort.SliceStable(x.Add, func(i, j int) bool {
			return credLess(x.Add[i].Cold, x.Add[j].Cold)
		})
		x.Remove = append([]governance.Credential(nil), x.Remove...)
		sort.SliceStable(x.Remove, func(i, j int) bool {
			return credLess(x.Remove[i], x.Remove[j])
		})
		return x
	}
	na, nb := norm(a), norm(b)
	ja, _ := json.Marshal(na)
	jb, _ := json.Marshal(nb)
	if !bytes.Equal(ja, jb) {
		// A caller's order of members and withdrawals is not the file's.
		return false
	}
	ra, _, e1 := stakeAddress(a.Return)
	rb, _, e2 := stakeAddress(b.Return)
	return e1 == nil && e2 == nil && ra.String() == rb.String()
}

// credLess is any fixed order of credentials, to compare two lists as sets.
func credLess(a, b governance.Credential) bool {
	if a.Script != b.Script {
		return a.Script
	}
	return bytes.Compare(a.Hash[:], b.Hash[:]) < 0
}

// DecodeActionFile implements ports.ActionFileBuilder. A tag it does not read
// is an error, and so is a file whose bytes are not the ones the builder writes
// for the action read.
//
// spec: SPO-25b-IN-002, SPO-25b-PRE-004, SPO-25b-PRE-005, SPO-25b-PRE-006
func (Ledger) DecodeActionFile(envelope []byte) (ports.ActionFile, error) {
	var e struct {
		Type    string `json:"type"`
		CborHex string `json:"cborHex"`
	}
	if err := json.Unmarshal(envelope, &e); err != nil || e.CborHex == "" {
		return ports.ActionFile{}, errors.New("the file is not a text envelope with a cborHex")
	}
	if e.Type != actionEnvelopeType {
		return ports.ActionFile{}, fmt.Errorf("the envelope type is %q, not %q: not an action file", e.Type, actionEnvelopeType)
	}
	raw, err := hex.DecodeString(e.CborHex)
	if err != nil {
		return ports.ActionFile{}, errors.New("the action cborHex is not hex")
	}
	a, err := decodeAction(raw)
	if err != nil {
		return ports.ActionFile{}, fmt.Errorf("the action file is not a proposal procedure: %w", err)
	}
	// What is shown is what is carried: the file must be what the builder writes
	// for the action it was read as. A non-minimal integer, a duplicate map key,
	// an unsorted set or an indefinite array outside the cost models cannot be.
	want, err := encodeAction(a)
	if err != nil {
		return ports.ActionFile{}, fmt.Errorf("the action file is not a proposal procedure: %w", err)
	}
	if err := sameBytes(raw, want); err != nil {
		return ports.ActionFile{}, fmt.Errorf("the action file is %w", err)
	}
	return ports.ActionFile{Action: a, CBOR: raw, Envelope: append([]byte(nil), envelope...)}, nil
}

func decodeAction(raw []byte) (governance.Action, error) {
	var a governance.Action
	var p conway.ConwayProposalProcedure
	if _, err := cbor.DecodeExact(raw, &p); err != nil {
		return a, err
	}
	var err error
	a.Deposit = chain.Lovelace(p.PPDeposit)
	if a.Return, a.ReturnKey, err = stakeAddressOf(p.PPRewardAccount); err != nil {
		return a, err
	}
	a.Anchor = domainAnchor(&p.PPAnchor)
	switch g := p.PPGovAction.Action.(type) {
	case *common.InfoGovAction:
		a.Kind = governance.InfoAction
	case *common.NoConfidenceGovAction:
		a.Kind, a.Prev = governance.NoConfidenceAction, domainActionID(g.ActionId)
	case *common.HardForkInitiationGovAction:
		a.Kind, a.Prev = governance.HardForkInitiation, domainActionID(g.ActionId)
		a.Version = governance.Version{Major: uint64(g.ProtocolVersion.Major), Minor: uint64(g.ProtocolVersion.Minor)}
	case *common.NewConstitutionGovAction:
		a.Kind, a.Prev = governance.NewConstitution, domainActionID(g.ActionId)
		a.Constitution = domainAnchor(&g.Constitution.Anchor)
		a.Guardrails, err = domainHash(g.Constitution.ScriptHash)
	case *common.TreasuryWithdrawalGovAction:
		a.Kind = governance.TreasuryWithdrawals
		for addr, amount := range g.Withdrawals {
			if addr == nil {
				return a, errors.New("a treasury withdrawal names no account")
			}
			text, key, err := stakeAddressOf(*addr)
			if err != nil {
				return a, err
			}
			a.Withdrawals = append(a.Withdrawals, governance.Withdrawal{Account: text, Key: key, Amount: chain.Lovelace(amount)})
		}
		// The ledger's order: testnet before mainnet, script before key, then hash.
		sort.Slice(a.Withdrawals, func(i, j int) bool {
			x, y := a.Withdrawals[i], a.Withdrawals[j]
			if mx, my := strings.HasPrefix(string(x.Account), "stake1"), strings.HasPrefix(string(y.Account), "stake1"); mx != my {
				return my
			}
			return credLess(x.Key, y.Key)
		})
		a.Guardrails, err = domainHash(g.PolicyHash)
	case *common.UpdateCommitteeGovAction:
		a.Kind, a.Prev = governance.UpdateCommittee, domainActionID(g.ActionId)
		for _, c := range g.Credentials {
			a.Remove = append(a.Remove, domainCred(c))
		}
		for c, epoch := range g.CredEpochs {
			if c == nil {
				return a, errors.New("a committee member has no credential")
			}
			a.Add = append(a.Add, governance.CommitteeAdd{Cold: domainCred(*c), Epoch: epoch})
		}
		sort.Slice(a.Add, func(i, j int) bool { return credLess(a.Add[i].Cold, a.Add[j].Cold) })
		a.Threshold, err = domainRat(&g.Quorum)
	case *conway.ConwayParameterChangeGovAction:
		a.Kind, a.Prev = governance.ParameterChange, domainActionID(g.ActionId)
		if a.Params, err = domainParamUpdate(g.ParamUpdate); err != nil {
			return a, err
		}
		a.Guardrails, err = domainHash(g.PolicyHash)
	default:
		return a, fmt.Errorf("the governance action type %d is not one this adapter reads", p.PPGovAction.Type)
	}
	return a, err
}

// encodeProposals writes the proposal-procedure set of body key 20: tag 258
// over the proposals in the order given (the ledger's ordered set keeps the
// order; the oracle compares both orders of two files).
func encodeProposals(b []byte, props [][]byte) []byte {
	b = cborTag(b, 258)
	b = cborArray(b, len(props))
	for _, p := range props {
		b = append(b, p...)
	}
	return b
}

var _ ports.ActionFileBuilder = Ledger{}
