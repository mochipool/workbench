// Package txflow runs the shared transaction pipeline of the stake use
// cases (spec/upstream/patterns/Ptx.md, stages 6 to 12) over a draft the
// use case has built: fee and balance, the one body, the signing plan, the
// confirmation, the witnesses, the assembly and the submission or the queue.
//
// SendLovelaces (app/wallet) was written first and carries its own copy of
// these stages; the rules are the same and the tests of both cite the same
// ids. A use case reads its inputs and runs its own pre-checks, then hands
// the draft to Execute; nothing here knows what a certificate means beyond
// the features and witnesses the draft states.
package txflow

import (
	"context"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/keyport"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// Refusals of the pipeline.
var (
	// ErrNoSigner: a signer of the plan cannot witness transactions.
	ErrNoSigner = errors.New("a signer of the plan cannot witness transactions")
	// ErrNoConfirmer: confirmation is required and no Confirmer is wired.
	ErrNoConfirmer = errors.New("the transaction needs confirmation and no confirmer is configured; set the approval policy explicitly to skip it")
	// ErrDeclined: the operator did not approve; nothing was signed,
	// submitted or queued.
	ErrDeclined = errors.New("the transaction was not approved")
	// ErrMisconfigured: the composition is wrong (a programming error).
	ErrMisconfigured = errors.New("the transaction pipeline is not wired correctly")
	// ErrNoCanonicalizer: a slot of the plan is held by a hardware wallet and
	// no HardwareCanonicalizer is wired. The body must be brought to hardware
	// form before it is fixed, shown or signed (SPO-Xparty-INV-012, SPO-Ctx-EXT-001),
	// so the use case refuses before any effect.
	ErrNoCanonicalizer = errors.New("a key of this transaction is held by a hardware wallet and no hardware canonicalizer is configured: the transaction body cannot be brought to the form the device accepts (it needs the release set's cardano-hw-cli)")
	// ErrMixedHolders: a hardware key and a key-file key sign the same
	// transaction in a workflow that does not allow the mix (SPO-Ptx-PRE-006).
	ErrMixedHolders = errors.New("a hardware wallet key cannot be combined with a key-file key in this transaction: a hardware wallet can only pay for its own stake, node or committee operation (SPO-Ptx-PRE-006)")
)

// ErrDevicePayer: a device is asked to pay for a pool registration whose cold key it does
// not hold. The firmware signs a registration as the operator (cold and paying key) or as
// one owner (its stake key), and with a paying key alone it signs neither.
var ErrDevicePayer = errors.New("a hardware wallet can pay for a pool registration only when the pool's cold key is on the same device: pay from an address whose key is in the workspace, or from the device that holds the cold key")

// ApprovalPolicy says how the final confirmation is obtained. Skipping it
// is explicit and recorded in the result (SPO-Ptx-SEC-003). The values are
// those of wallet.ApprovalPolicy.
type ApprovalPolicy int

const (
	// ApprovalAsk asks the Confirmer. It is the zero value.
	ApprovalAsk ApprovalPolicy = iota
	// ApprovalSkip proceeds without asking: the audited replacement of
	// upstream's ENV_SKIP_PROMPT=YES.
	ApprovalSkip
)

// Pipeline holds the ports of stages 6 to 12. Exactly one of Submitter and
// Queue is set.
type Pipeline struct {
	Signers   keyport.SignerDirectory
	Min       txport.MinOutputCalculator
	Fees      txport.FeeEstimator
	Bodies    txport.TxBodyBuilder
	Assembler txport.TxAssembler
	Confirmer txport.Confirmer
	// SourceNotes are added to the summary of a transaction whose checks rest on
	// two sources (a cross-check): the sources share a host and the operator
	// declared them independent.
	SourceNotes []string
	Submitter   chainport.TxSubmitter
	Queue       txport.TxQueue
	Approval    ApprovalPolicy
	// Canonicalizer brings the body to the form a hardware wallet accepts. It
	// is needed exactly when a slot of the plan is held by hardware; nil with a
	// hardware slot is refused by Prepare (ErrNoCanonicalizer). It is never
	// called for a plan of software keys.
	Canonicalizer txport.HardwareCanonicalizer
	// Viewer decodes the built and the canonical body, which must be the same
	// transaction (SameTransaction). A canonical body that differs from the built
	// one is refused without it.
	Viewer reviewport.TxViewer
	// Collect, when set, opens a witness collection in place of the delivery: see
	// collect.go. The route stays wired, because the collection is sent by it later.
	Collect Collector
}

// Slot is one signature of the workflow: the key reference and the key hash
// the witness must prove.
type Slot struct {
	Label string
	// Name is the slot in a witness collection: the payer's name, POOL.node or
	// NAME.staking. Empty takes the label.
	Name string
	Key  custody.KeyRef
	Hash chain.KeyHash
	// VKey is the public key envelope of a slot whose key is not stored under Name.
	VKey []byte
	// Party is the co-signer the slot is assigned to (ADR 0005), if any: a
	// routing instruction for a slot that is answered through an envelope. The
	// zero fingerprint is no assignment.
	Party identity.Fingerprint
	// External is set when the operator left the slot to another signer without
	// naming a party that resolves (a descriptor owner whose ownerWitness is not
	// local, SPO-05c-INV-005).
	External bool
	// Features, when set, replaces the draft's features for this slot's
	// demand: a pool registration asks the cold key's signer for the
	// operator mode and an owner's signer for the owner mode.
	Features custody.Features
}

// Check refuses a pipeline that is not wired for exactly one route.
func (p Pipeline) Check() error {
	if (p.Submitter == nil) == (p.Queue == nil) {
		return fmt.Errorf("%w: exactly one of Submitter and Queue must be set", ErrMisconfigured)
	}
	if p.Signers == nil || p.Min == nil || p.Fees == nil || p.Bodies == nil || p.Assembler == nil {
		return fmt.Errorf("%w: a ledger or signer port is missing", ErrMisconfigured)
	}
	return nil
}

// Route is "queue" or "submit".
func (p Pipeline) Route() string {
	if p.Collect != nil {
		return RouteCollect
	}
	if p.Queue != nil {
		return "queue"
	}
	return "submit"
}

// Prepared is a signing plan with the witnessers it resolved.
type Prepared struct {
	Plan custody.Plan
	// Pending are the slots PreparePartial left to another holder.
	Pending []Slot
	// all are the slots of the workflow in order, planned here or not.
	all       []Slot
	needed    uint // see PrepareOptions.Needed
	slots     []Slot
	witnesser []txport.TxWitnesser
	// hardware is true when a planned slot is held by a hardware wallet: the
	// body is then canonicalised before it is fixed. unrestricted is the
	// operator's consent to the device's unrestricted mode.
	hardware     bool
	unrestricted bool
}

// Hardware reports whether a planned slot is held by a hardware wallet, so the
// body is canonicalised before anything is shown or signed.
func (p Prepared) Hardware() bool { return p.hardware }

// Signers are the signatures of the workflow in order, for the summary.
func (p Prepared) Signers() []txport.SummarySigner {
	var out []txport.SummarySigner
	for _, s := range p.all {
		x := txport.SummarySigner{Name: s.Name, Role: s.Key.Role, Party: s.Party}
		if x.Name == "" {
			x.Name = s.Label
		}
		for _, q := range p.Pending {
			if q.Key == s.Key && q.Name == s.Name && q.Label == s.Label {
				x.Later = true
			}
		}
		out = append(out, x)
	}
	return out
}

// PrepareOptions are the optional parts of PrepareWith.
type PrepareOptions struct {
	// Needed says that the slots are members of one script that asks for this many
	// signatures, for which the fee is counted. More slots than that can only be
	// collected (Pipeline.Collect): the first ones to sign complete it.
	Needed uint
	// AllowPending leaves a slot to be answered later when no connected signer
	// can answer it now, or when it is assigned to a co-signer (the answer
	// comes through an envelope): see PreparePartial. Without it such a slot
	// refuses the plan.
	AllowPending bool
	// Unrestricted is the operator's explicit consent to the device's
	// unrestricted signing mode (`--allow-unrestricted-mode`, SPO-21b-SEC-003,
	// SPO-24b-PR-001). It is never implied: a use case sets it only from a
	// request field the caller set after the operator agreed. It puts
	// custody.FeatUnrestricted in the demand of every hardware slot, so a
	// device that cannot do it refuses here, before any prompt; it changes
	// nothing for a software slot.
	Unrestricted bool
	// RefuseMixed refuses a plan in which a hardware key signs together with a
	// key-file key: 01_claimRewards, 03b, 06, 07b, 08b, 22b, 23c and 23e allow
	// only all-hardware or all-key-file (SPO-Ptx-PRE-006). Workflows with
	// their own combination rules (21b and 21d, 24b, 05c, 13b) leave it off.
	RefuseMixed bool
	// DeviceElsewhere is true when a slot is signed later by a hardware wallet that
	// is on another computer: the body is brought to the canonical form when a
	// Canonicalizer is here. Without one the workflow must say that it was not.
	DeviceElsewhere bool
}

// Prepare builds the signing plan from the draft's features, before the
// body is finalised, shown or confirmed (ADR 0008). A slot whose holder has
// no signer in the directory, or a signer that cannot meet the demand (a
// vendor whose device lacks a feature of the body), refuses here and nothing
// has been written; so does a hardware slot when no canonicalizer is wired. The
// count of slots is the workflow's fixed witness count (SPO-Ptx-INV-006) and
// every stake key the draft requires must have a slot.
//
// spec: SPO-Ptx-INV-006, SPO-Ptx-PRE-006
func (p Pipeline) Prepare(draft txbuild.Draft, slots []Slot, witnesses uint) (Prepared, error) {
	return p.PreparePartial(draft, slots, witnesses, false)
}

// PreparePartial is Prepare for a workflow whose slots may be signed
// later: a slot that no connected signer can answer now, or that is assigned
// to a co-signer, is not planned here and is listed in Prepared.Pending. The count of
// slots is still the fee's witness count, and every required stake key still
// has a slot. The pool registration uses it when a holder is remote and the
// caller allows a collection with an open slot.
//
// spec: SPO-Ptx-INV-006, SPO-Xparty-PRE-003
func (p Pipeline) PreparePartial(draft txbuild.Draft, slots []Slot, witnesses uint, allowPending bool) (Prepared, error) {
	return p.PrepareWith(draft, slots, witnesses, PrepareOptions{AllowPending: allowPending})
}

// PrepareWith is PreparePartial with the options of a hardware plan. A slot
// held by hardware needs a Canonicalizer in the pipeline (ErrNoCanonicalizer
// otherwise); the demand of such a slot is the draft's features, or the slot's
// own, plus FeatUnrestricted when opt.Unrestricted.
//
// spec: SPO-Ptx-INV-006, SPO-Xparty-PRE-003, SPO-Xparty-INV-012, SPO-21b-SEC-003
func (p Pipeline) PrepareWith(draft txbuild.Draft, slots []Slot, witnesses uint, opt PrepareOptions) (Prepared, error) {
	if p.Collect != nil {
		slots, opt = collectSlots(slots), collectOptions(opt)
	}
	all := slots
	if planned := uint(len(slots)); planned != witnesses && (p.Collect == nil || opt.Needed != witnesses || planned < witnesses) {
		return Prepared{}, fmt.Errorf("%w: %d signatures planned, the fee is estimated for %d", ErrMisconfigured, len(slots), witnesses)
	}
	feats, err := draft.Features()
	if err != nil {
		return Prepared{}, err
	}
	for _, k := range draft.RequiredStakeKeys() {
		found := false
		for _, s := range slots {
			if s.Key.Role == custody.RoleStake && s.Hash == chain.KeyHash(k) {
				found = true
			}
		}
		if !found {
			return Prepared{}, fmt.Errorf("%w: no signature is planned for the required stake key %x", ErrMisconfigured, k[:])
		}
	}
	// Which signer answers is decided here, from the signers connected now
	// (ADR 0010 decision 3): the slot names a key identity and no holder. An
	// operator's assignment is a routing instruction and wins over the directory
	// (SPO-05c-INV-005): a slot assigned to a co-signer, or left to another
	// signer (External), is not signed here even when its key is also in this
	// workspace. The directory chooses only among slots with no assignment.
	dir := keyport.ForPlan(p.Signers)
	var local, remote []Slot
	var assignedProblems []custody.Problem
	signers := map[int]keyport.Signer{}
	deviceDeferred := false
	devicePays, deviceCold := false, false
	for _, s := range slots {
		conn, err := dir.Connected(s.Key)
		if err != nil {
			return Prepared{}, err
		}
		var now keyport.Signer
		deferred := false
		for _, c := range conn {
			if c.Deferred {
				deferred = true
				continue
			}
			now = c.Signer
			break
		}
		assigned := s.Party != (identity.Fingerprint{}) || s.External
		// A key held on a device, connected or not, is signed on the device; with
		// AllowPending such a slot is left for the operator's later run, as before.
		onDevice := txport.IsHardware(now) || (now == nil && txport.OnDevice(dir, s.Key))
		if !assigned && onDevice {
			devicePays = devicePays || s.Key.Role == custody.RolePayment
			deviceCold = deviceCold || s.Key.Role == custody.RolePoolCold
		}
		switch {
		case opt.AllowPending && (assigned || deferred || onDevice || len(conn) == 0):
			remote = append(remote, s)
			deviceDeferred = deviceDeferred || onDevice
		case assigned:
			assignedProblems = append(assignedProblems, custody.Problem{
				Slot:   custody.Slot{Label: s.Label, Key: s.Key, Demand: custody.Demand{Role: s.Key.Role, Operation: custody.OpWitnessTx}},
				Reason: "the slot is assigned to another signer, and this operation does not open a collection for it"})
		case now != nil:
			signers[len(local)] = now
			local = append(local, s)
		case len(conn) == 0:
			// No connected signer: the plan below refuses it, with every other
			// slot it cannot meet, before anything is read.
			local = append(local, s)
		default:
			return Prepared{}, fmt.Errorf("%w: the %s is answered through an envelope only, and this operation does not open a collection for it", ErrNoSigner, s.Key)
		}
	}
	if len(assignedProblems) > 0 {
		return Prepared{}, &custody.UnsupportedError{Problems: assignedProblems}
	}
	// spec: SPO-Xcustody-INV-761
	_, registers := feats[custody.FeatPoolRegistrationOper]
	if registers && devicePays && !deviceCold {
		return Prepared{}, ErrDevicePayer
	}
	if opt.RefuseMixed {
		hw, soft := false, false
		for i := range local {
			if txport.IsHardware(signers[i]) {
				hw = true
			} else {
				soft = true
			}
		}
		if hw && soft {
			return Prepared{}, ErrMixedHolders
		}
	}
	if p.Collect != nil {
		if err := checkCollectable(remote); err != nil {
			return Prepared{}, err
		}
	}
	slots = local
	cs := make([]custody.Slot, len(slots))
	hardware := false
	for i, s := range slots {
		f := feats
		if s.Features != nil {
			f = s.Features
		}
		if txport.IsHardware(signers[i]) {
			hardware = true
			if opt.Unrestricted {
				f = withFeature(f, custody.FeatUnrestricted)
			}
		}
		cs[i] = custody.Slot{Label: s.Label, Key: s.Key, Demand: custody.Demand{Role: s.Key.Role, Operation: custody.OpWitnessTx, Features: f}}
	}
	// A hardware slot that is signed later (a pool owner's witness made by `pool
	// witness`) still needs the canonical body: the body is fixed and shown now,
	// and the device will witness exactly it.
	hardware = hardware || deviceDeferred || (opt.DeviceElsewhere && p.Canonicalizer != nil)
	if hardware && p.Canonicalizer == nil {
		return Prepared{}, ErrNoCanonicalizer
	}
	var plan custody.Plan
	if len(cs) > 0 {
		if plan, err = keyport.PlanSignatures(dir, cs); err != nil {
			return Prepared{}, err
		}
	}
	out := Prepared{Plan: plan, all: all, needed: opt.Needed, slots: slots, Pending: remote, hardware: hardware, unrestricted: opt.Unrestricted && hardware}
	for _, s := range slots {
		signer, err := keyport.SignerForOperation(dir, s.Key, custody.OpWitnessTx)
		if err != nil {
			return Prepared{}, err
		}
		w, ok := signer.(txport.TxWitnesser)
		if !ok {
			return Prepared{}, fmt.Errorf("%w: the %s", ErrNoSigner, s.Key)
		}
		out.witnesser = append(out.witnesser, w)
	}
	return out, nil
}

// CanonicalBodies wraps a body builder so that every body it builds is brought
// to the form a hardware wallet accepts (the Canonicalizer runs after the
// builder, inside the fee loop, so the fee is estimated for the canonical body
// and its id is the one displayed and signed). A canonical body that differs
// from the built one is decoded with the viewer and must be the same
// transaction (SameTransaction): the confirmation shows the built one.
//
// spec: SPO-Xcustody-SEC-993
func CanonicalBodies(ctx context.Context, c txport.HardwareCanonicalizer, v reviewport.TxViewer, build txbuild.BodyFunc, opt txport.HardwareTxOptions) txbuild.BodyFunc {
	return func(spec txbuild.BodySpec) (txbuild.TxBody, error) {
		b, err := build(spec)
		if err != nil {
			return b, err
		}
		canon, changed, err := c.Canonicalize(ctx, b, opt)
		if err != nil {
			return txbuild.TxBody{}, fmt.Errorf("bring the transaction body to hardware form: %w", err)
		}
		if changed {
			if err := SameTransaction(v, b, canon); err != nil {
				return txbuild.TxBody{}, err
			}
			return canon, nil
		}
		return b, nil
	}
}

// ErrCanonicalDiffers: the device tool answered the request for the canonical
// form with a body that is not the transaction that was built.
var ErrCanonicalDiffers = errors.New("the device tool returned a different transaction from the one that was built; nothing was signed")

// SameTransaction decodes the built and the canonical transaction with the
// viewer and refuses when they differ in any field of the view
// (txview.Differs), or when the canonical one cannot be read.
//
// spec: SPO-Xcustody-SEC-993
func SameTransaction(v reviewport.TxViewer, built, canon txbuild.TxBody) error {
	if v == nil {
		return fmt.Errorf("%w: no transaction viewer to compare the device tool's body with the built one", ErrMisconfigured)
	}
	view := func(tx []byte) (txview.TxView, error) {
		body, err := v.BodyOf(tx)
		if err != nil {
			return txview.TxView{}, err
		}
		return v.View(body)
	}
	want, err := view(built.CBOR)
	if err != nil {
		return fmt.Errorf("read the built transaction to compare it with the device tool's: %w", err)
	}
	got, err := view(canon.CBOR)
	if err != nil {
		return fmt.Errorf("%w (its body cannot be read: %v)", ErrCanonicalDiffers, err)
	}
	if d := txview.Differs(want, got); d != "" {
		return fmt.Errorf("%w (the %s differ)", ErrCanonicalDiffers, d)
	}
	return nil
}

// withFeature returns a copy of the features with one more.
func withFeature(fs custody.Features, f custody.Feature) custody.Features {
	out := custody.NewFeatures(f)
	for k := range fs {
		out[k] = struct{}{}
	}
	return out
}

// Input is what Execute works from.
type Input struct {
	Draft     txbuild.Draft
	Params    chain.ProtocolParameters
	TTL       uint64
	Prepared  Prepared
	Witnesses uint
	// Summary is the operator's view; Execute fills in the figures of the
	// balanced body (inputs, outputs, fee, TTL, size, id, route).
	Summary txport.TxSummary
	// Queued is the queue entry; Execute fills in the signed transaction.
	Queued txport.QueuedTx
	// Stage, when set, is called with the id and the validity bound of the
	// assembled transaction after every check has passed and right before it is
	// queued or submitted. A command that must keep a record for the
	// transaction (a pending update, hazard H9) writes it there, so a crash
	// after the submission cannot lose it. The fields it returns are added to
	// the queue entry; an error stops the delivery before anything leaves.
	Stage func(ctx context.Context, id chain.TxID, validUntil uint64, queued bool) ([]txport.QueuedField, error)
	// SkipSizeCheck leaves the size check out (nobody sets it today:
	// 01_claimRewards skips it upstream, SPO-01claimRewards-INV-005, and
	// the port does not).
	SkipSizeCheck bool
	// HardwareChangeKeys are keys whose hardware signing files are declared to
	// a device witness as `--change-output-key-file`, so the device recognises
	// the change output (SPO-Ptx-INV-009, SPO-01sendLovelaces-EXT-002). They are
	// used only for hardware slots and only when the body has two outputs.
	HardwareChangeKeys []custody.KeyRef
	// Consumes are the stored artefacts the transaction uses up. A collection
	// deletes them when it is sent; a workflow that delivers at once does it itself.
	Consumes []ports.NamedRef
}

// Result is what happened.
type Result struct {
	TxID      chain.TxID
	Fee       chain.Lovelace
	TTL       uint64
	Outputs   []txbuild.Output
	Inputs    int
	Size      int
	SignedTx  []byte
	Submitted bool
	Queued    bool
	// Collecting: nothing was sent, a witness collection was opened.
	Collecting      bool
	ApprovalSkipped bool
}

// Built is a balanced body that passed the size estimate.
type Built struct {
	Balanced      txbuild.Balanced
	EstimatedSize int
}

// SlotWitness is a witness produced for a planned slot, not yet verified.
type SlotWitness struct {
	Slot    Slot
	Witness txbuild.Witness
}

// Sign asks the signer of every planned (not pending) slot for its witness
// over the body. Nothing is verified here: the pool collection verifies every
// witness, local or remote, on the one path that fills a slot.
func (p Prepared) Sign(ctx context.Context, body txbuild.TxBody) ([]SlotWitness, error) {
	return p.SignWith(ctx, body, nil)
}

// SignWith is Sign for a body with the change keys of a hardware witness
// (Input.HardwareChangeKeys, already reduced to what the body needs).
func (p Prepared) SignWith(ctx context.Context, body txbuild.TxBody, changeKeys []custody.KeyRef) ([]SlotWitness, error) {
	ws := make([]*txbuild.Witness, len(p.slots))
	for i, slot := range p.slots {
		if ws[i] != nil {
			continue
		}
		got, err := p.witness(ctx, i, body, changeKeys)
		if err != nil {
			return nil, fmt.Errorf("witness for the %s key of %s: %w", slot.Key.Role, slot.Key.Identity, err)
		}
		for j, w := range got {
			ws[j] = &w
		}
	}
	out := make([]SlotWitness, len(p.slots))
	for i, slot := range p.slots {
		out[i] = SlotWitness{Slot: slot, Witness: *ws[i]}
	}
	return out, nil
}

// witness asks the signer of slot i, and answers with the witnesses by slot. A device is
// asked for all its keys at once, with the operator's unrestricted choice and the change
// keys: it signs a certificate, a withdrawal or a vote only when it is shown to hold the
// key they name, and the operator then reviews the transaction once and not once per key.
//
// spec: SPO-Xcustody-INV-760, SPO-Xcustody-INV-762
func (p Prepared) witness(ctx context.Context, i int, body txbuild.TxBody, changeKeys []custody.KeyRef) (map[int]txbuild.Witness, error) {
	opt := txport.HardwareTxOptions{Unrestricted: p.unrestricted, ChangeKeys: changeKeys}
	if hw, ok := p.witnesser[i].(txport.HardwareMultiWitnesser); ok {
		var keys []custody.KeyRef
		at := map[custody.KeyRef]int{}
		slotKey := map[int]int{}
		for j, slot := range p.slots {
			if _, same := p.witnesser[j].(txport.HardwareMultiWitnesser); !same {
				continue
			}
			if _, dup := at[slot.Key]; !dup {
				at[slot.Key] = len(keys)
				keys = append(keys, slot.Key)
			}
			slotKey[j] = at[slot.Key]
		}
		ws, err := hw.WitnessMany(ctx, keys, body, opt)
		if err != nil {
			return nil, err
		}
		if len(ws) != len(keys) {
			return nil, fmt.Errorf("%d witnesses for %d keys", len(ws), len(keys))
		}
		out := map[int]txbuild.Witness{}
		for j, k := range slotKey {
			out[j] = ws[k]
		}
		return out, nil
	}
	var w txbuild.Witness
	var err error
	if hw, ok := p.witnesser[i].(txport.HardwareWitnesser); ok {
		w, err = hw.WitnessWith(ctx, p.slots[i].Key, body, opt)
	} else {
		w, err = p.witnesser[i].Witness(ctx, p.slots[i].Key, body)
	}
	if err != nil {
		return nil, err
	}
	return map[int]txbuild.Witness{i: w}, nil
}

// changeKeys are the hardware change keys of a body: declared only when the
// body has a change output beside the destination (two outputs).
func changeKeys(in Input, spec txbuild.BodySpec) []custody.KeyRef {
	if len(spec.Outputs) < 2 {
		return nil
	}
	return in.HardwareChangeKeys
}

// DeviceChangeKeys are the change keys a device witness is told about: those of
// Input.HardwareChangeKeys that the directory says are on a device. A vault key
// is never declared to a device (it has no hardware signing file there): a
// device voter beside a vault payer is told no change key.
func (p Pipeline) DeviceChangeKeys(in Input, spec txbuild.BodySpec) []custody.KeyRef {
	var out []custody.KeyRef
	for _, k := range changeKeys(in, spec) {
		if txport.OnDevice(p.Signers, k) {
			out = append(out, k)
		}
	}
	return out
}

// Build runs stages 6 to 8: fee and balance, the one body, and the size
// estimate. Nothing is confirmed, signed or sent. The pool use cases call
// it, then collect witnesses in their own collection, then Deliver.
//
// spec: SPO-Ptx-EXT-001, SPO-Ptx-EXT-002, SPO-Ptx-INV-005, SPO-Ptx-INV-006, SPO-Ptx-INV-007, SPO-Ptx-PRE-002, SPO-Ptx-PRE-007
func (p Pipeline) Build(in Input) (Built, error) {
	return p.BuildCtx(context.Background(), in)
}

// BuildCtx is Build with the context of the command. When a planned slot is
// held by a hardware wallet the balanced body is brought to hardware form here,
// before it is shown, confirmed, queued or handed to any witness collection:
// the canonical body is the body from then on and its id is the id that is
// displayed and signed (SPO-Xparty-INV-012, SPO-Ctx-EXT-001, SPO-Ptx-EXT-005).
// Every body of the fee loop is canonical, so the fee is estimated for, and
// paid on, the body that is signed.
//
// spec: SPO-Xparty-INV-012, SPO-Ctx-EXT-001, SPO-Ptx-EXT-005
func (p Pipeline) BuildCtx(ctx context.Context, in Input) (Built, error) {
	if err := p.Check(); err != nil {
		return Built{}, err
	}
	build := p.Bodies.BuildBody
	if in.Prepared.hardware {
		if p.Canonicalizer == nil {
			return Built{}, ErrNoCanonicalizer
		}
		build = CanonicalBodies(ctx, p.Canonicalizer, p.Viewer, build, txport.HardwareTxOptions{Unrestricted: in.Prepared.unrestricted})
	}
	bal, err := in.Draft.Balance(in.TTL, txbuild.Ledger{
		MinOutput: func(o txbuild.Output) (chain.Lovelace, error) { return p.Min.MinOutput(in.Params, o) },
		Fee: func(b txbuild.TxBody) (chain.Lovelace, error) {
			return p.Fees.EstimateFee(in.Params, b, in.Witnesses)
		},
		Build: build,
	})
	if err != nil {
		return Built{}, err
	}
	est, err := p.Fees.EstimateSize(bal.Body, in.Witnesses)
	if err != nil {
		return Built{}, err
	}
	if !in.SkipSizeCheck {
		if err := txbuild.CheckSize(est, in.Params.MaxTxSize); err != nil {
			return Built{}, err
		}
	}
	return Built{Balanced: bal, EstimatedSize: est}, nil
}

// Confirm asks for the approval of the built body (stage 11), or records
// that the policy skips it. It returns whether the confirmation was skipped.
// A fee above txbuild.HighFee is said in the summary when the transaction has
// no Plutus script, and refused when nobody is asked.
//
// spec: SPO-Ptx-PR-002, SPO-Ptx-PR-003, SPO-Xchain-PR-991, SPO-Xchain-PRE-992, SPO-Xledger-OUT-997
func (p Pipeline) Confirm(ctx context.Context, in Input, b Built) (skipped bool, err error) {
	switch p.Approval {
	case ApprovalSkip:
		if err := txbuild.CheckUnconfirmedFee(b.Balanced.Spec.Fee); err != nil {
			return false, err
		}
		return true, nil
	case ApprovalAsk:
		if p.Confirmer == nil {
			return false, ErrNoConfirmer
		}
		bal := b.Balanced
		sum := in.Summary
		sum.Inputs, sum.Outputs, sum.Fee, sum.TTL = len(bal.Spec.Inputs), bal.Spec.Outputs, bal.Spec.Fee, bal.Spec.TTL
		sum.Message, sum.Size, sum.TxID, sum.Route = bal.Spec.Message, b.EstimatedSize, bal.Body.ID, p.Route()
		sum.Body, sum.Signers = bal.Body.CBOR, in.Prepared.Signers()
		if len(sum.Sources) >= 2 {
			sum.Notes = append(append([]string(nil), sum.Notes...), p.SourceNotes...)
		}
		sum.Warnings = Warnings(sum.Warnings, in.Draft, bal.Spec)
		yes, err := p.Confirmer.Confirm(ctx, sum)
		if err != nil {
			return false, fmt.Errorf("confirmation: %w", err)
		}
		if !yes {
			return false, ErrDeclined
		}
		return false, nil
	}
	return false, fmt.Errorf("%w: unknown approval policy %d", ErrMisconfigured, p.Approval)
}

// Warnings is have with the warnings of a built body added, in a new slice: a
// fee above txbuild.HighFee without a Plutus script (SPO-Xchain-PR-991), and the
// UTxOs of the payer the selection left out because they hold a reference script
// (SPO-Xledger-OUT-997).
func Warnings(have []string, draft txbuild.Draft, spec txbuild.BodySpec) []string {
	out := append([]string(nil), have...)
	if w := txbuild.HighFeeWarning(spec.Fee, spec.Plutus != nil); w != "" {
		out = append(out, w)
	}
	if w := txbuild.HeldBackNote(draft.HeldBack); w != "" {
		out = append(out, w)
	}
	return out
}

// Deliver assembles the body with the witnesses it is given, checks the
// signed size, and submits or queues exactly that transaction (stages 10 and
// 12). The witnesses must already be verified against the body. spec may be
// nil when the body was built by an earlier run: the result then carries no
// fee or outputs.
//
// spec: SPO-Ptx-PRE-007, SPO-Ptx-INV-010, SPO-Ptx-MODE-008, SPO-Ptx-MODE-010
func (p Pipeline) Deliver(ctx context.Context, in Input, body txbuild.TxBody, spec *txbuild.BodySpec, witnesses []txbuild.Witness, skipped bool) (Result, error) {
	if err := p.Check(); err != nil {
		return Result{}, err
	}
	signed, err := p.Assembler.Assemble(body, witnesses)
	if err != nil {
		return Result{}, err
	}
	if signed.ID != body.ID {
		return Result{}, errors.New("the assembled transaction has a different id from the confirmed body")
	}
	if !in.SkipSizeCheck {
		if err := txbuild.CheckSize(len(signed.CBOR), in.Params.MaxTxSize); err != nil {
			return Result{}, err
		}
	}
	res := Result{TxID: signed.ID, Size: len(signed.CBOR), SignedTx: signed.CBOR, ApprovalSkipped: skipped}
	if spec != nil {
		res.Fee, res.TTL, res.Outputs, res.Inputs = spec.Fee, spec.TTL, spec.Outputs, len(spec.Inputs)
	}
	if in.Stage != nil {
		ttl := res.TTL
		if ttl == 0 {
			ttl = in.TTL
		}
		extra, err := in.Stage(ctx, signed.ID, ttl, p.Queue != nil)
		if err != nil {
			return Result{}, err
		}
		if p.Queue != nil && len(extra) > 0 {
			in.Queued.Extra = append(append([]txport.QueuedField(nil), in.Queued.Extra...), extra...)
		}
	}
	if p.Queue != nil {
		q := in.Queued
		q.Tx = signed
		if err := p.Queue.Enqueue(ctx, q); err != nil {
			return Result{}, fmt.Errorf("queue the transaction: %w", err)
		}
		res.Queued = true
		return res, nil
	}
	id, err := p.Submitter.Submit(ctx, signed.CBOR)
	if err != nil {
		return Result{}, fmt.Errorf("submit: %w", err)
	}
	if id != signed.ID {
		return Result{}, &chain.IDMismatchError{Answered: id, Local: signed.ID}
	}
	res.Submitted = true
	return res, nil
}

// Execute runs stages 6 to 12: fee and balance, the one body, the size
// check, the confirmation, the witnesses (each verified against the body and
// the key hash of its slot), the assembly, and the submission or the queue
// entry of exactly what was confirmed.
//
// spec: SPO-Ptx-EXT-001, SPO-Ptx-EXT-002, SPO-Ptx-INV-005, SPO-Ptx-INV-006, SPO-Ptx-INV-007, SPO-Ptx-INV-010,
// spec: SPO-Ptx-PRE-002, SPO-Ptx-PRE-007, SPO-Ptx-PR-002, SPO-Ptx-PR-003, SPO-Ptx-MODE-008, SPO-Ptx-MODE-010
func (p Pipeline) Execute(ctx context.Context, in Input) (Result, error) {
	built, err := p.BuildCtx(ctx, in)
	if err != nil {
		return Result{}, err
	}
	skipped, err := p.Confirm(ctx, in, built)
	if err != nil {
		return Result{}, err
	}
	if p.Collect != nil {
		return p.collect(ctx, in, built, skipped)
	}
	bal := built.Balanced

	signed, err := in.Prepared.SignWith(ctx, bal.Body, p.DeviceChangeKeys(in, bal.Spec))
	if err != nil {
		return Result{}, err
	}
	var witnesses []txbuild.Witness
	for _, sw := range signed {
		if err := txbuild.VerifyWitness(bal.Body, sw.Witness, sw.Slot.Hash); err != nil {
			return Result{}, fmt.Errorf("witness for the %s key of %s: %w", sw.Slot.Key.Role, sw.Slot.Key.Identity, err)
		}
		witnesses = append(witnesses, sw.Witness)
	}
	spec := bal.Spec
	return p.Deliver(ctx, in, bal.Body, &spec, witnesses, skipped)
}
