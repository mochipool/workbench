package poolops

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/app/keyring"
	"github.com/mochipool/workbench/spo/internal/app/signings"
	"github.com/mochipool/workbench/spo/internal/app/txflow"
	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/identity"
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/domain/stake"
	"github.com/mochipool/workbench/spo/internal/domain/transfer"
	"github.com/mochipool/workbench/spo/internal/domain/txbuild"
	"github.com/mochipool/workbench/spo/internal/domain/txparam"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/internal/ports/poolport"
	"github.com/mochipool/workbench/spo/internal/ports/reviewport"
	"github.com/mochipool/workbench/spo/internal/ports/signingport"
	"github.com/mochipool/workbench/spo/internal/ports/transferport"
	"github.com/mochipool/workbench/spo/internal/ports/txport"
)

// MinValidFor and MaxValidFor bound RegisterPool.ValidFor. The upper one is what a
// signing request may live (SPO-Xparty-INV-009, party.MaxRequestLifetime; a test of
// app/multisig holds the two together).
const (
	MinValidFor = 10 * time.Minute
	MaxValidFor = 7 * 24 * time.Hour
)

// Refusals of RegisterPool.
var (
	// ErrValidFor: the wished validity is out of range.
	ErrValidFor = errors.New("a transaction whose signatures are collected is valid for 10 minutes to 7 days")
	// ErrCollectionOpen: a type or a message was given while a witness
	// collection is open; they are fixed by the stored body (SPO-05c-PRE-003).
	ErrCollectionOpen = errors.New("a witness collection is open: the type, the message and the end of its validity are fixed by its stored transaction; discard the collection to change them (spo pool witness clear POOL)")
	// ErrCollectionExpired: the stored collection's TTL is below the tip
	// (SPO-05c-INV-008).
	ErrCollectionExpired = errors.New("the witness collection has expired: discard it and register again")
	// ErrPayerDiffers: the paying address differs from the collection's.
	ErrPayerDiffers = errors.New("the paying address differs from the one the witness collection was made for")
	// ErrDelegationOtherPool: an owner's delegation certificate targets
	// another pool (SPO-05c-PRE-006).
	ErrDelegationOtherPool = errors.New("an owner's delegation certificate does not delegate to this pool")
	// ErrNoPoolDeposit: the protocol parameters carry no stakePoolDeposit.
	ErrNoPoolDeposit = errors.New("the protocol parameters carry no stakePoolDeposit")
	// ErrMetadataMismatch: the published metadata does not hash to poolMetaHash
	// (SPO-05c-EXT-002).
	ErrMetadataMismatch = errors.New("the published pool metadata does not match poolMetaHash")
	// ErrCertificateMismatch: the certificate file does not match the
	// descriptor or the keys.
	ErrCertificateMismatch = errors.New("the registration certificate does not match the pool's keys")
	// ErrSourcesDisagree: two independent sources gave different answers.
	ErrSourcesDisagree = errors.New("the chain sources disagree about the pool")
	// ErrSingleSource: the registration state rests on one source and the
	// policy does not acknowledge that (ADR 0006).
	ErrSingleSource = errors.New("the pool registration state rests on a single chain source: give a second independent source, or acknowledge the single source explicitly")
	// ErrUnverified: a chain check could not be made.
	ErrUnverified = errors.New("a chain check could not be made")
)

// RegisterPool registers or updates a pool (upstream 05c_regStakepoolCert):
// one transaction with the registration certificate and the owners'
// delegation certificates, signed by the pool cold key, the payer and every
// owner. The body is built once and stored with one witness slot per signer
// in a signing.Session; every slot whose signer is local is filled through
// the same verification a remote response takes (Session.Fill); when the
// collection is complete the transaction is assembled and submitted or
// queued. One workflow: which signer holds a key is the signer's business.
// A holder that no signer in the directory serves refuses up front, unless
// AllowPending is set, which leaves such a slot empty in an OpenIncomplete
// collection (the seam of multi-party signing, SPO-Xparty-INV-013).
type RegisterPool struct {
	Store      ports.NamedStore
	Addresses  chainport.AddressInspector
	Params     chainport.ProtocolParametersReader
	Tip        chainport.TipReader
	Utxos      chainport.UtxoReader
	Pipeline   txflow.Pipeline
	PoolCerts  poolport.PoolCertificateDecoder
	StakeCerts poolport.CertificateDecoder
	TxIDs      txport.TxIDCalculator
	Hasher     poolport.PoolMetadataHasher
	Clock      ports.Clock

	// Pools answers "is the pool registered" for the registration type
	// (SPO-05c-MODE-001, MODE-002); CrossCheck is a second independent
	// source. With Pools nil (offline) the descriptor decides
	// (SPO-05c-MODE-003). The read is of the harmful class (ADR 0006).
	Pools      chainport.PoolStateReader
	CrossCheck chainport.PoolStateReader
	Sources    SourcePolicy
	// OnSingle records an acknowledged single source before the registration
	// is signed, queued or submitted; required when Sources is
	// SingleSourceAcknowledged.
	OnSingle chainport.SingleSourceHook
	// Accounts and AccountCross read the owners' stake addresses; nil lists them as
	// not checked.
	Accounts     chainport.RewardAccountReader
	AccountCross chainport.RewardAccountReader
	// Metadata downloads poolMetaUrl for the hash check; nil skips the check
	// (offline: it runs at execute, SPO-05c-MODE-004).
	Metadata chainport.MetadataFetcher
	// Files and Encrypter are needed only by a request with Extras that name
	// metadata files or ask for message encryption.
	Files     txport.MetadataFileReader
	Encrypter txport.MessageEncrypter
	// Tickers is the ticker-protection list the operator chose. It is sent the
	// ticker and nothing else: the registration protection key never leaves the
	// machine (hazard H6, SPO-05c-SEC-002). Nil means no lookup, and TickersOff
	// says why (empty: none is configured).
	Tickers    chainport.TickerProtectionChecker
	TickersOff string
	// Attach stores the metadata files in the offline transfer file after a
	// transaction was queued (SPO-05c-PR-005, PR-006); nil does not.
	Attach transferport.TransferAttacher

	NetworkID uint8
	DefTTL    uint64
	// ValidFor is how long the transaction may be collected and sent, at most
	// MaxValidFor; zero means DefTTL. Genesis turns it into slots and gives the time
	// of the last one; nil shows the slot alone.
	ValidFor time.Duration
	Genesis  chainport.GenesisReader
	// Viewer decodes the stored transaction for the last question; nil shows the
	// amounts that were recorded.
	Viewer    reviewport.TxViewer
	Selection txbuild.SelectionStrategy
	// AllowUnverified goes on from the descriptor when the chain could not
	// say whether the pool is registered; the result lists it.
	AllowUnverified bool
	// FirstRegistration is the operator's word that this pool was never registered.
	// It answers one question only, when no source could, and is refused when a
	// source or the descriptor says that the pool was.
	FirstRegistration bool
	// AllowPending lets a slot that no connected signer can answer now, or that
	// is assigned to a co-signer, stay empty: the collection is OpenIncomplete
	// and a transfer file is written for it.
	AllowPending bool
	// Parties resolves a party name of the descriptor (ownerWitness, or a
	// stored collection of an older version) to its fingerprint. nil resolves
	// none: such a slot is unassigned.
	Parties func(r ports.NamedReader, name string) (identity.Fingerprint, error)
	// DiscardOnDecline removes the collection when the final confirmation is
	// declined (SPO-05c-PR-004 answered Yes).
	DiscardOnDecline bool
}

// RegisterRequest names the pool and the paying address as typed. Type is
// the optional `type:` override.
type RegisterRequest struct {
	Pool    string
	Payer   string
	Type    signing.Type
	Message []string
	// Extras are the parsed extra parameters (txparam.Parse with
	// txparam.ForCertificate); Passphrase is the `pass:` of Extras. Optional.
	Extras     *txparam.Extras
	Passphrase *ports.Secret
}

// RegisterResult is what happened. Nothing in it is secret.
type RegisterResult struct {
	txflow.Result
	Type         signing.Type
	State        signing.State
	CollectionID uint64
	// Missing lists the empty slots; TransferFiles the witness transfer
	// files written for them (artefact names, without `.witness`).
	Missing       []string
	TransferFiles []string
	Deposit       chain.Lovelace
	// RecordPending is true when the registration record waits for the
	// transaction to be confirmed.
	RecordPending bool
	Sources       []chain.Source
	SingleSource  bool
	Unchecked     []string
	// TickerCheck and TickerReserved are what the ticker-protection list said
	// (txport.TxSummary).
	TickerCheck    string
	TickerReserved bool
	// registered is what the chain holds of the pool, when it was read.
	registered *chain.PoolState
	// Decisions records where the port departs from upstream.
	Decisions []string
	// DelegateLater are the owners whose delegation certificate is not in the
	// transaction, because a hardware wallet signs it (SPO-05c-INV-006).
	DelegateLater []string
}

type ownerInfo struct {
	desc pool.DescriptorOwner
	hash chain.KeyHash
	key  custody.KeyRef
	// party is the co-signer the descriptor assigns the owner's witness to
	// (ownerWitness, resolved to its fingerprint); zero when none.
	party  identity.Fingerprint
	deleg  stake.Certificate
	hwDesc bool
}

type regInputs struct {
	d       *pool.Descriptor
	name    string
	poolID  chain.PoolID
	cert    pool.Certificate
	coldKey custody.KeyRef
	// lostParties are party names of a stored collection that no longer
	// resolve: their slots stay unassigned (reported in the result).
	lostParties []string
	coldHW      bool
	owners      []ownerInfo
	payer       payer
	coll        *signing.Session
	vkeys       map[string]ports.NamedRef // slot name to its verification key artefact
	hasMeta     bool
	hasExt      bool
}

// Run registers or continues the registration.
//
// spec: SPO-05c-IF-001, SPO-05c-IF-002, SPO-05c-IF-004, SPO-05c-IN-001, SPO-05c-IN-002, SPO-05c-IN-003,
// spec: SPO-05c-PRE-001, SPO-05c-PRE-002, SPO-05c-PRE-003, SPO-05c-PRE-004, SPO-05c-PRE-005, SPO-05c-PRE-006,
// spec: SPO-05c-INV-001, SPO-05c-INV-002, SPO-05c-INV-003, SPO-05c-INV-004, SPO-05c-INV-005, SPO-05c-INV-006,
// spec: SPO-05c-INV-007, SPO-05c-INV-008, SPO-05c-INV-009
func (uc RegisterPool) Run(ctx context.Context, req RegisterRequest) (RegisterResult, error) {
	if err := uc.Pipeline.Check(); err != nil {
		return RegisterResult{}, err
	}
	if req.Pool == "" || req.Payer == "" {
		return RegisterResult{}, errors.New("a registration needs a pool and a paying address")
	}
	if err := txbuild.ValidateMessage(req.Message); err != nil {
		return RegisterResult{}, err
	}
	// spec: SPO-Pparam-IF-010, SPO-Pparam-IF-016
	meta, err := txflow.ResolveExtras(txflow.ExtrasPorts{Files: uc.Files, Encrypter: uc.Encrypter}, req.Extras, req.Message, req.Passphrase)
	if err != nil {
		return RegisterResult{}, err
	}
	if uc.ValidFor != 0 && (uc.ValidFor < MinValidFor || uc.ValidFor > MaxValidFor) {
		return RegisterResult{}, fmt.Errorf("%w, not %s", ErrValidFor, uc.ValidFor)
	}
	name, err := poolName(req.Pool)
	if err != nil {
		return RegisterResult{}, err
	}
	pn, err := payerName(req.Payer)
	if err != nil {
		return RegisterResult{}, fmt.Errorf("payer: %w", err)
	}
	var in regInputs
	if err := uc.Store.View(ctx, func(r ports.NamedReader) error {
		var err error
		in, err = uc.read(r, name, pn)
		return err
	}); err != nil {
		return RegisterResult{}, err
	}

	res := RegisterResult{}
	for _, n := range in.lostParties {
		res.Unchecked = append(res.Unchecked, fmt.Sprintf("the stored collection names the party %q, who is no longer enrolled: its slot is unassigned", n))
	}
	// The signing plan refuses a key that no signer serves before any
	// chain read, with a draft that has the features of the certificates
	// (ADR 0008); a stored collection is already planned.
	if in.coll == nil {
		if err := uc.early(in, req.Message); err != nil {
			return RegisterResult{}, err
		}
	}
	// The published metadata is compared on every invocation, resumed or not,
	// before the pipeline (SPO-05c-EXT-002).
	if err := uc.thirdParty(ctx, in, &res); err != nil {
		return RegisterResult{}, err
	}
	params, err := uc.params(ctx)
	if err != nil {
		return RegisterResult{}, err
	}
	tip, err := uc.Tip.Tip(ctx)
	if err != nil {
		return RegisterResult{}, fmt.Errorf("current slot: %w", err)
	}

	if in.coll != nil {
		if req.Type != "" || len(req.Message) > 0 || req.Extras != nil || uc.ValidFor != 0 {
			return RegisterResult{}, ErrCollectionOpen
		}
		coll := *in.coll
		if coll.State(tip.Slot) == signing.Expired {
			return RegisterResult{}, fmt.Errorf("%w: ttl %d, tip %d", ErrCollectionExpired, coll.TTL, tip.Slot)
		}
		if coll.PayName != pn {
			return RegisterResult{}, fmt.Errorf("%w: %s, not %s", ErrPayerDiffers, coll.PayName, pn)
		}
		if coll, err = uc.bind(coll, in); err != nil {
			return RegisterResult{}, err
		}
		need, err := signings.Required(uc.Viewer, coll.Body.CBOR)
		if err != nil {
			return RegisterResult{}, err
		}
		if err := need.Check(coll.Slots); err != nil {
			return RegisterResult{}, err
		}
		inp := txflow.Input{Params: params, Queued: uc.queued(in, coll.Type), Witnesses: uint(len(coll.Slots))}
		res.Type = coll.Type
		// The report runs on every invocation: a witness transfer file for
		// every empty slot that has none (SPO-05c-OUT-003).
		if len(coll.Missing()) > 0 {
			if res.TransferFiles, err = uc.store(ctx, in, coll, coll.Version, uc.Clock.Now()); err != nil {
				return RegisterResult{}, err
			}
		}
		return uc.finish(ctx, in, inp, coll, nil, res, tip)
	}
	{
		typ, err := uc.decideType(ctx, in, req.Type, &res)
		if err != nil {
			return RegisterResult{}, err
		}
		res.Type = typ
		// The ticker list is asked here, before anything is signed.
		uc.checkTicker(ctx, in, typ, &res)
		deposit := chain.Lovelace(0)
		if typ == signing.PoolRegistration {
			if deposit = params.StakePoolDeposit; deposit == 0 {
				return RegisterResult{}, ErrNoPoolDeposit
			}
		}
		res.Deposit = deposit
		certs := []stake.Certificate{in.cert.Attachment(deposit)}
		if !in.hardware() { // SPO-05c-INV-006
			for _, o := range in.owners {
				certs = append(certs, o.deleg)
			}
			if err := uc.ownerAccounts(ctx, in, &res); err != nil {
				return RegisterResult{}, err
			}
		}
		slots := uc.DefTTL
		if uc.ValidFor != 0 {
			if slots, err = uc.slotsIn(ctx, uc.ValidFor); err != nil {
				return RegisterResult{}, err
			}
		}
		ttl, err := txbuild.TTL(tip, slots)
		if err != nil {
			return RegisterResult{}, err
		}
		utxos, err := uc.Utxos.Utxos(ctx, in.payer.addr)
		if err != nil {
			return RegisterResult{}, fmt.Errorf("the UTxOs of %s: %w", in.payer.name, err)
		}
		strategy := uc.Selection
		if strategy == "" {
			strategy = txbuild.SelectAll
		}
		inputs, err := strategy.Select(utxos)
		if err != nil {
			return RegisterResult{}, fmt.Errorf("%s: %w", in.payer.name, err)
		}
		draft, err := txbuild.NewCertificateDraft(in.payer.addr, inputs, certs, req.Message)
		if err != nil {
			return RegisterResult{}, err
		}
		draft.HeldBack = txbuild.HeldBack(utxos)
		if req.Extras != nil {
			if draft, err = meta.Attach(draft); err != nil {
				return RegisterResult{}, err
			}
		}
		wslots, err := uc.slots(draft, in)
		if err != nil {
			return RegisterResult{}, err
		}
		// SPO-05c-INV-007: the fee is estimated for 2 + owners witnesses.
		witnesses := uint(2 + len(in.owners))
		prep, err := uc.Pipeline.PrepareWith(draft, wslots, witnesses, txflow.PrepareOptions{AllowPending: uc.AllowPending, DeviceElsewhere: in.hardware()})
		if err != nil {
			return RegisterResult{}, err
		}
		if in.hardware() && !prep.Hardware() {
			res.Unchecked = append(res.Unchecked, "a signature comes from a hardware wallet on another computer, and whether the transaction has the form that a device accepts was not checked: cardano-hw-cli is not here")
		}
		inp := txflow.Input{Draft: draft, Params: params, TTL: ttl, Prepared: prep, Witnesses: witnesses, Queued: uc.queued(in, typ),
			Summary: uc.summary(in, typ, "body", nil)}
		inp.Summary.Sources, inp.Summary.SingleSource, inp.Summary.Unchecked = res.Sources, res.SingleSource, res.Unchecked
		inp.Summary.TickerCheck, inp.Summary.TickerReserved = res.TickerCheck, res.TickerReserved
		inp.Summary.Source, inp.Summary.SourceAddr = in.payer.name, in.payer.addr
		names := map[stake.KeyHash]string{}
		for _, o := range in.owners {
			names[stake.KeyHash(o.hash)] = o.desc.Name + ".staking"
		}
		inp.Summary.Attachments = draft.AttachmentLines(names)
		inp.Summary.ValidUntil, inp.Summary.ValidFor = uc.validity(ctx, ttl, tip)
		inp.Summary.Notes = append(inp.Summary.Notes, waitNote(len(prep.Pending), inp.Summary.ValidFor)...)
		inp.Summary.Deposit, err = draft.Deposits()
		if err != nil {
			return RegisterResult{}, err
		}
		b, err := uc.Pipeline.BuildCtx(ctx, inp)
		if err != nil {
			return RegisterResult{}, err
		}
		bs := b.Balanced.Spec
		// The first confirmation: nothing is stored when it is declined
		// (SPO-05c-PR-001).
		skipped, err := uc.Pipeline.Confirm(ctx, inp, b)
		if err != nil {
			return RegisterResult{}, err
		}
		res.ApprovalSkipped = skipped

		return uc.open(ctx, in, inp, b, prep, typ, tip, ttl, &bs, res)
	}
}

func (uc RegisterPool) slotsIn(ctx context.Context, d time.Duration) (uint64, error) {
	if uc.Genesis == nil {
		return 0, errors.New("the length of a slot is not known here (no genesis), so a validity time cannot be turned into a slot")
	}
	g, err := uc.Genesis.Genesis(ctx)
	if err != nil {
		return 0, err
	}
	return g.SlotsIn(d)
}

// validity is when a slot starts and how long that is after the tip, zero where the
// genesis cannot say.
//
// spec: SPO-Xparty-OUT-201
func (uc RegisterPool) validity(ctx context.Context, ttl uint64, tip chain.Tip) (time.Time, time.Duration) {
	if uc.Genesis == nil || ttl < tip.Slot {
		return time.Time{}, 0
	}
	g, err := uc.Genesis.Genesis(ctx)
	if err != nil || g.SlotLength <= 0 {
		return time.Time{}, 0
	}
	at, err := g.SlotTime(ttl)
	if err != nil {
		return time.Time{}, 0
	}
	return at, time.Duration(ttl-tip.Slot) * g.SlotLength
}

// waitNote says, before anything is signed, what the wait for others means.
func waitNote(open int, left time.Duration) []string {
	if open == 0 {
		return nil
	}
	out := []string{"leave the paying address alone until this is sent: the transaction spends all it holds, and another payment from it makes every signature worthless"}
	if left > 0 && left < 48*time.Hour {
		out = append(out, fmt.Sprintf("%d signature(s) come from elsewhere: they must arrive, and you must send the transaction, within %d h. More time: --valid-for 3d (at most 7d)", open, int(left/time.Hour)))
	}
	return out
}

// early plans the signatures against a draft that has the certificates but
// no inputs yet, so a hardware or remote holder with no signer refuses
// before anything is read.
func (uc RegisterPool) early(in regInputs, message []string) error {
	certs := []stake.Certificate{in.cert.Attachment(1)}
	if !in.hardware() {
		for _, o := range in.owners {
			certs = append(certs, o.deleg)
		}
	}
	draft := txbuild.Draft{Certificates: certs, Message: message}
	slots, err := uc.slots(draft, in)
	if err != nil {
		return err
	}
	_, err = uc.Pipeline.PreparePartial(draft, slots, uint(len(slots)), uc.AllowPending)
	return err
}

// open creates the collection, fills the local slots, stores it and goes on
// to assembly when it is complete.
//
// spec: SPO-05c-OUT-001, SPO-05c-OUT-002, SPO-05c-OUT-003, SPO-05c-PRE-010, SPO-05c-INV-001
func (uc RegisterPool) open(ctx context.Context, in regInputs, inp txflow.Input, b txflow.Built, prep txflow.Prepared, typ signing.Type,
	tip chain.Tip, ttl uint64, spec *txbuild.BodySpec, res RegisterResult) (RegisterResult, error) {
	now := uc.Clock.Now()
	need, err := signings.Required(uc.Viewer, b.Balanced.Body.CBOR)
	if err != nil {
		return RegisterResult{}, err
	}
	coll, err := signing.Open(signing.Session{
		ID: uint64(now.Unix()), Type: typ, TTL: ttl, PayName: in.payer.name, PayAmount: res.Deposit + b.Balanced.Spec.Fee,
		PayReturn: changeOf(b.Balanced.Spec), Body: b.Balanced.Body, HardwareWalletIncluded: in.hardware(), Slots: uc.allSlots(in),
	}, need)
	if err != nil {
		return RegisterResult{}, err
	}
	// Every local witness goes through Session.Fill, the path a remote
	// response takes: the signature must verify over the body hash and the
	// key must hash to the slot's key.
	sws, err := prep.Sign(ctx, b.Balanced.Body)
	if err != nil {
		return RegisterResult{}, err
	}
	for _, sw := range sws {
		if coll, err = coll.Fill(signing.Fill{Slot: sw.Slot.Label, Witness: sw.Witness, ExpectVersion: coll.Version}, tip.Slot); err != nil {
			return RegisterResult{}, err
		}
	}
	// Stored only now: an abort or a refusal while signing leaves the
	// descriptor unchanged (SPO-05c-OUT-001).
	files, err := uc.store(ctx, in, coll, 0, now)
	if err != nil {
		return RegisterResult{}, err
	}
	res.CollectionID, res.TransferFiles = coll.ID, files
	return uc.finish(ctx, in, inp, coll, spec, res, tip)
}

// stored fills the last question from the transaction that will be sent: its bytes
// are decoded again, and the deposit is what its inputs hold beyond its outputs and
// its fee, so an amount written in the descriptor cannot stand for another.
//
// spec: SPO-Xparty-OUT-202
func (uc RegisterPool) stored(ctx context.Context, in regInputs, coll signing.Session, sum *txport.TxSummary) error {
	if uc.Viewer == nil {
		sum.Leaving, sum.Recorded = coll.PayAmount, true
		return nil
	}
	body, err := uc.Viewer.BodyOf(coll.Body.CBOR)
	if err != nil {
		return fmt.Errorf("the stored transaction cannot be shown, so it is not sent: %w", err)
	}
	v, err := uc.Viewer.View(body)
	if err != nil {
		return fmt.Errorf("the stored transaction cannot be shown, so it is not sent: %w", err)
	}
	sum.Inputs, sum.Fee, sum.Outputs = len(v.Inputs), chain.Lovelace(v.Fee), nil
	var out, back uint64
	for _, o := range v.Outputs {
		sum.Outputs = append(sum.Outputs, txbuild.Output{Address: chain.Address(o.Address), Lovelace: chain.Lovelace(o.Lovelace)})
		out += o.Lovelace
		if o.Address == string(in.payer.addr) {
			back += o.Lovelace
		}
	}
	recorded := func(why string) error {
		sum.Leaving, sum.Recorded = coll.PayAmount, true
		sum.Deposit = 0
		if coll.PayAmount >= sum.Fee {
			sum.Deposit = coll.PayAmount - sum.Fee
		}
		sum.Unchecked = append(slices.Clone(sum.Unchecked), "the deposit and the total, which are as recorded when the transaction was built: "+why)
		return nil
	}
	utxos, err := uc.Utxos.Utxos(ctx, in.payer.addr)
	if err != nil {
		return recorded("the paying address could not be read (" + err.Error() + ")")
	}
	held := map[txview.ViewInput]uint64{}
	for _, u := range utxos {
		held[txview.ViewInput{TxID: u.TxID, Index: u.Index}] = uint64(u.Lovelace)
	}
	var spent uint64
	for _, i := range v.Inputs {
		n, ok := held[i]
		if !ok {
			return recorded(fmt.Sprintf("the input %x#%d is not at the paying address (any more). If it was spent, the network refuses this transaction: start again with spo pool witness clear %s", i.TxID[:], i.Index, in.name))
		}
		spent += n
	}
	if spent < out+v.Fee {
		return fmt.Errorf("the stored transaction does not add up: its inputs hold %d lovelace, its outputs and its fee are %d", spent, out+v.Fee)
	}
	sum.Deposit, sum.Leaving = chain.Lovelace(spent-out-v.Fee), chain.Lovelace(spent-back)
	return nil
}

func changeOf(s txbuild.BodySpec) chain.Lovelace {
	if len(s.Outputs) == 0 {
		return 0
	}
	return s.Outputs[0].Lovelace
}

// store writes the session and a transfer file for every empty slot that has none
// yet, in one transaction. from is the version that was read, 0 for a new session.
//
// spec: SPO-Xparty-INV-845
func (uc RegisterPool) store(ctx context.Context, in regInputs, coll signing.Session, from uint64, now time.Time) ([]string, error) {
	var written []string
	err := uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := signings.In(w, uc.TxIDs).Save(in.session(), signingport.Record{Session: coll}, from); err != nil {
			return err
		}
		d, err := readDescriptor(w, in.name)
		if err != nil {
			return err
		}
		written = nil
		for _, slot := range coll.Missing() {
			ref := ports.NamedRef{Name: pool.TransferFileName(in.name, slot, coll.ID), Kind: ports.PoolWitnessFile}
			if ok, err := w.Exists(ref); err != nil {
				return err
			} else if ok {
				continue // never overwritten (SPO-05c-OUT-003)
			}
			vk, err := w.Get(in.vkeys[slot])
			if err != nil {
				return fmt.Errorf("the verification key of slot %s: %w", slot, err)
			}
			tf, err := newTransferFile(coll, slot, in.name, d, now.Location(), vk)
			if err != nil {
				return err
			}
			if err := w.Put(ref, tf.Render()); err != nil {
				return err
			}
			written = append(written, ref.Name)
		}
		return nil
	})
	return written, err
}

func newTransferFile(coll signing.Session, slot, name string, d *pool.Descriptor, loc *time.Location, vk []byte) (pool.TransferFile, error) {
	return pool.NewTransferFile(coll, slot, name, d.Text(pool.FieldMetaTicker), rfc5322(time.Unix(int64(coll.ID), 0).In(loc)), vk)
}

// finish reports an incomplete collection, or assembles and delivers a
// complete one.
//
// spec: SPO-05c-EXT-007, SPO-05c-PRE-011, SPO-05c-PR-003, SPO-05c-PR-004, SPO-05c-OUT-005, SPO-05c-OUT-006
func (uc RegisterPool) finish(ctx context.Context, in regInputs, inp txflow.Input, coll signing.Session, spec *txbuild.BodySpec,
	res RegisterResult, tip chain.Tip) (RegisterResult, error) {
	res.CollectionID = coll.ID
	res.State = coll.State(tip.Slot)
	res.Missing = coll.Missing()
	res.TTL = coll.TTL
	if res.State == signing.OpenIncomplete {
		return res, nil
	}
	if res.State != signing.OpenComplete {
		return res, fmt.Errorf("%w: it is %s", signing.ErrNotOpen, res.State)
	}
	ws, err := coll.Witnesses()
	if err != nil {
		return res, err
	}
	// The second confirmation never honours a skip policy (SPO-Ptx-PR-004,
	// SPO-05c-PR-003): the deposit and the pledge are at stake.
	if uc.Pipeline.Confirmer == nil {
		return res, txflow.ErrNoConfirmer
	}
	sum := uc.summary(in, coll.Type, "submit", nil)
	sum.Source, sum.SourceAddr = in.payer.name, in.payer.addr
	sum.ValidUntil, sum.ValidFor = uc.validity(ctx, coll.TTL, tip)
	sum.TxID, sum.TTL, sum.Route, sum.Deposit = coll.Body.ID, coll.TTL, uc.Pipeline.Route(), res.Deposit
	// A collection of an earlier run was not reviewed in this one, so the list is
	// asked again; a ticker acknowledged a moment ago is not asked about twice.
	if spec == nil {
		uc.checkTicker(ctx, in, coll.Type, &res)
	}
	sum.Body = coll.Body.CBOR
	sum.Sources, sum.SingleSource, sum.Unchecked = res.Sources, res.SingleSource, res.Unchecked
	sum.TickerCheck = res.TickerCheck
	sum.TickerReserved = res.TickerReserved && (spec == nil || res.ApprovalSkipped)
	if spec != nil {
		sum.Inputs, sum.Outputs, sum.Fee, sum.Message = len(spec.Inputs), spec.Outputs, spec.Fee, spec.Message
		sum.Leaving = coll.PayAmount
	} else if err := uc.stored(ctx, in, coll, &sum); err != nil {
		return res, err
	}
	yes, err := uc.Pipeline.Confirmer.Confirm(ctx, sum)
	if err != nil {
		return res, fmt.Errorf("confirmation: %w", err)
	}
	if !yes {
		if uc.DiscardOnDecline {
			if derr := uc.discard(ctx, in.name); derr != nil {
				return res, derr
			}
			res.State = signing.Discarded
		}
		return res, txflow.ErrDeclined
	}
	// The registration record (regEpoch, regSubmitted) waits until the
	// transaction is confirmed: the update is kept as a pending record under the
	// transaction's id, written before the transaction leaves so that a crash
	// after the submit cannot lose it, and applied by `spo tx settle` or by the
	// wait of this command (hazard H9, SPO-Xconfirm-PR-001). A refused
	// submission removes it again; one whose outcome is unknown keeps it.
	queued := uc.Pipeline.Queue != nil
	stamp := rfc5322(uc.Clock.Now())
	if queued {
		stamp += " (only offline, no proof)"
	}
	ttl := coll.TTL
	pend := assets.Pending{Kind: assets.PendingPoolRegistration, TxID: coll.Body.ID.String(), ValidUntil: &ttl, Queued: queued,
		Date: uc.Clock.Now().Format(time.RFC3339Nano), Pool: in.name, Epoch: strconv.FormatUint(tip.Epoch, 10), Stamp: stamp}
	pref := ports.NamedRef{Name: pend.TxID, Kind: ports.PendingUpdate}
	pb, err := pend.Marshal()
	if err != nil {
		return res, err
	}
	if err := uc.Store.Update(ctx, func(w ports.NamedWriter) error { return w.Put(pref, pb) }); err != nil {
		return res, fmt.Errorf("keep the registration record until the transaction is confirmed: %w", err)
	}
	if queued {
		var compact bytes.Buffer
		if err := json.Compact(&compact, pb); err != nil {
			return res, err
		}
		inp.Queued.Extra = append(inp.Queued.Extra, txport.QueuedField{Key: transfer.KeyAssetPending, Value: compact.String()})
	}
	out, err := uc.Pipeline.Deliver(ctx, inp, coll.Body, spec, ws, res.ApprovalSkipped)
	if err != nil {
		if !queued && errors.Is(err, chain.ErrSubmitOutcomeUnknown) {
			return res, fmt.Errorf("%w\nThe registration record of pool %s stays pending under transaction %s: spo tx settle applies it once the transaction is confirmed, and drops it when it has expired", err, in.name, pend.TxID)
		}
		_ = uc.Store.Update(ctx, func(w ports.NamedWriter) error { return w.Delete(pref) })
		return res, err
	}
	res.Result = out
	res.RecordPending = true
	// What the submission consumed goes in one transaction (SPO-05c-OUT-006: a
	// crash between the two must not leave a reusable certificate): the witness
	// collection and the certificate, and the id of what was sent.
	if err := uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		if err := signings.In(w, uc.TxIDs).Clear(in.session()); err != nil {
			return err
		}
		// The id of what was submitted, so that a coordinator that asked others to
		// sign can tell this submission from a discard (SPO-Xparty-INV-035).
		if err := w.Put(ports.NamedRef{Name: in.name, Kind: ports.MultisigSubmitted}, []byte(hex.EncodeToString(out.TxID[:]))); err != nil {
			return err
		}
		return w.Delete(ports.NamedRef{Name: in.name, Kind: ports.PoolCert})
	}); err != nil {
		return res, fmt.Errorf("the transaction was sent (%s), but the registration could not be recorded as pending in the descriptor: %w", out.TxID, err)
	}
	res.State = signing.Submitted
	if in.hardware() {
		for _, o := range in.owners {
			res.DelegateLater = append(res.DelegateLater, o.desc.Name)
		}
	}
	if out.Queued && uc.Attach != nil {
		if err := uc.attach(ctx, in.name); err != nil {
			return res, fmt.Errorf("the transaction was queued, but a metadata file could not be attached: %w", err)
		}
	}
	res.Decisions = append(res.Decisions,
		"the certificate file is deleted in the transaction that consumes the witness collection (SPO-05c-OUT-006, port note)",
		"regEpoch and regSubmitted are written when the transaction is confirmed, not when it is sent (SPO-Xconfirm-PR-001, port note)",
		"an empty set of UTxOs or too small a change is an error, where upstream exits 0 (SPO-05c-PRE-007, SPO-05c-PRE-008)")
	return res, nil
}

func (uc RegisterPool) attach(ctx context.Context, name string) error {
	return uc.Store.View(ctx, func(r ports.NamedReader) error {
		for _, k := range []ports.Kind{ports.PoolMetadata, ports.PoolExtendedMetadata} {
			b, err := r.Get(ports.NamedRef{Name: name, Kind: k})
			if errors.Is(err, ports.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			file := name + ".metadata.json"
			if k == ports.PoolExtendedMetadata {
				file = name + ".extended-metadata.json"
			}
			if err := uc.Attach.Attach(ctx, file, b); err != nil {
				return err
			}
		}
		return nil
	})
}

func (uc RegisterPool) discard(ctx context.Context, name string) error {
	return uc.Store.Update(ctx, func(w ports.NamedWriter) error {
		return signings.In(w, uc.TxIDs).Clear(signing.Ref{Kind: signing.KindPool, Name: name})
	})
}

func (uc RegisterPool) params(ctx context.Context) (chain.ProtocolParameters, error) {
	p, err := uc.Params.ProtocolParameters(ctx)
	if err != nil {
		return chain.ProtocolParameters{}, fmt.Errorf("protocol parameters: %w", err)
	}
	if p.ProtocolMajor < 9 {
		return chain.ProtocolParameters{}, ErrProtocolTooOld
	}
	return p, nil
}

func (in regInputs) hardware() bool {
	if in.coldHW {
		return true
	}
	for _, o := range in.owners {
		if o.hwDesc {
			return true
		}
	}
	return false
}

func (uc RegisterPool) summary(in regInputs, typ signing.Type, stage string, missing []string) txport.TxSummary {
	kind := "pool registration"
	if typ == signing.PoolReRegistration {
		kind = "pool re-registration"
	}
	pledge, _ := pool.ParseLovelace(in.d.Text(pool.FieldPledge))
	return txport.TxSummary{Kind: kind, Stage: stage, Pool: in.poolID.Bech32(), Pledge: pledge, Missing: missing, Account: in.name}
}

func (uc RegisterPool) queued(in regInputs, typ signing.Type) txport.QueuedTx {
	ticker := in.d.Text(pool.FieldMetaTicker)
	return txport.QueuedTx{Type: string(typ), FromName: in.payer.name, FromAddr: in.payer.addr, ToName: in.payer.name, ToAddr: in.payer.addr,
		Description: fmt.Sprintf("signed pool registration transaction for '%s', payment via '%s'", ticker, in.payer.name),
		Extra: []txport.QueuedField{{Key: "poolMetaTicker", Value: ticker}, {Key: "regProtectionKey", Value: in.d.Text(pool.FieldRegProtection)},
			{Key: "poolMetaUrl", Value: in.d.Text(pool.FieldMetaURL)}, {Key: "poolMetaHash", Value: in.d.Text(pool.FieldMetaHash)}}}
}

// allSlots lists the collection's slots in SPO-05c-INV-005 order: the cold
// key, the payer, then every owner.
func (uc RegisterPool) allSlots(in regInputs) []signing.Slot {
	out := []signing.Slot{
		{Name: in.name + ".node", Role: custody.RolePoolCold, KeyHash: chain.KeyHash(in.poolID)},
		{Name: in.payer.name, Role: custody.RolePayment, KeyHash: in.payer.hash},
	}
	for _, o := range in.owners {
		s := signing.Slot{Name: o.desc.Name + ".staking", Role: custody.RoleStake, KeyHash: o.hash, PartyFingerprint: o.party}
		out = append(out, s)
	}
	return out
}

// slots is the signing plan's input: the same slots, with the per-role
// features of the demand (a device signs the operator and the owner of a pool
// registration in different modes).
func (uc RegisterPool) slots(draft txbuild.Draft, in regInputs) ([]txflow.Slot, error) {
	feats, err := draft.Features()
	if err != nil {
		return nil, err
	}
	without := func(drop custody.Feature) custody.Features {
		f := custody.Features{}
		for k := range feats {
			if k != drop {
				f[k] = struct{}{}
			}
		}
		return f
	}
	var out []txflow.Slot
	for _, s := range uc.allSlots(in) {
		sl := txflow.Slot{Label: s.Name, Key: in.keyOf(s), Hash: s.KeyHash, Party: s.PartyFingerprint, External: in.external(s)}
		switch s.Role {
		case custody.RolePoolCold:
			sl.Features = without(custody.FeatPoolRegistrationOwner)
		case custody.RoleStake:
			sl.Features = without(custody.FeatPoolRegistrationOper)
		}
		out = append(out, sl)
	}
	return out, nil
}

// session is where the registration's signatures are collected.
func (in regInputs) session() signing.Ref {
	return signing.Ref{Kind: signing.KindPool, Name: in.name}
}

// bind gives every slot of a session read from the store its key and who is asked for
// it, from the keys here; one made by the upstream script carries neither. A key that
// is stored and differs is an error.
func (uc RegisterPool) bind(c signing.Session, in regInputs) (signing.Session, error) {
	want := map[string]signing.Key{}
	for _, s := range uc.allSlots(in) {
		want[s.Name] = signing.Key{Role: s.Role, KeyHash: s.KeyHash, Party: s.PartyFingerprint}
	}
	for _, s := range c.Slots {
		k, ok := want[s.Name]
		if !ok {
			return c, fmt.Errorf("%w: the collection has a slot %q that the pool does not", signing.ErrMalformed, s.Name)
		}
		var err error
		if c, err = c.Bind(s.Name, k); err != nil {
			return c, err
		}
	}
	return c, nil
}

// read gathers what the registration needs from the store.
//
// spec: SPO-Xparty-PRE-202, SPO-05c-IN-001, SPO-05c-IN-003, SPO-05c-PRE-001, SPO-05c-PRE-002, SPO-05c-PRE-005, SPO-05c-PRE-006, SPO-05c-INV-004, SPO-05c-INV-006
func (uc RegisterPool) read(r ports.NamedReader, name, pn string) (regInputs, error) {
	in := regInputs{name: name, vkeys: map[string]ports.NamedRef{}}
	var err error
	if in.d, err = readDescriptor(r, name); err != nil {
		return in, err
	}
	if err := in.d.Require(pool.FieldName, pool.FieldOwner, pool.FieldRewards, pool.FieldPledge, pool.FieldCost, pool.FieldMargin,
		pool.FieldRegCertFile, pool.FieldMetaURL, pool.FieldMetaHash, pool.FieldMetaTicker, pool.FieldPoolIDBech); err != nil {
		return in, fmt.Errorf("%w (run the certificate generation again)", err)
	}
	if in.d.Text(pool.FieldRegCertFile) != name+".pool.cert" {
		return in, fmt.Errorf("%w: regCertFile is %q", ErrCertificateMismatch, in.d.Text(pool.FieldRegCertFile))
	}
	nodeRef := ports.NamedRef{Name: name, Kind: ports.NodeVKey}
	nodeEnv, err := get(r, nodeRef)
	if err != nil {
		return in, err
	}
	if in.poolID, err = poolIDOf(nodeEnv); err != nil {
		return in, fmt.Errorf("%s.node.vkey: %w", name, err)
	}
	if hws, err := r.Exists(ports.NamedRef{Name: name, Kind: ports.NodeHwsFile}); err != nil {
		return in, err
	} else {
		in.coldHW = hws
	}
	// The collection of an earlier run: it carries its own body (SPO-05c-INV-003).
	switch rec, err := signings.From(r, uc.TxIDs).Load(in.session()); {
	case err == nil:
		in.coll = &rec.Session
	case !errors.Is(err, signingport.ErrNone):
		return in, err
	}
	in.coldKey, err = keyring.Held(r, custody.RolePoolCold, name, ErrNoSigningKey)
	if errors.Is(err, ErrNoSigningKey) && (uc.AllowPending || in.coll != nil) {
		// The cold key is on another computer and only its public half is here: its
		// slot stays open and is signed by file (SPO-Xparty-PRE-202).
		in.coldKey, err = keyring.Resolve(r, custody.RolePoolCold, name)
		if e, perr := keyfile.ParseEnvelope(nodeEnv); perr == nil && strings.Contains(e.Description, "Hardware") {
			in.coldHW = true
		}
	}
	if errors.Is(err, ErrNoSigningKey) {
		return in, fmt.Errorf("%w: %v", ErrNoColdSigner, err)
	}
	if err != nil {
		return in, err
	}
	if in.coll != nil {
		// A collection stored by an older version names its parties; the name
		// is resolved to a fingerprint now and never written back.
		in.lostParties = in.coll.ResolveLegacyParties(func(n string) (identity.Fingerprint, bool) {
			if uc.Parties == nil {
				return identity.Fingerprint{}, false
			}
			fp, err := uc.Parties(r, n)
			return fp, err == nil
		})
	}
	in.vkeys[name+".node"] = nodeRef

	// The certificate. It is read when the collection is new, and always
	// present: its absence means "not generated or already submitted"
	// (SPO-05c-PRE-002).
	certEnv, err := get(r, ports.NamedRef{Name: name, Kind: ports.PoolCert})
	if err != nil {
		return in, fmt.Errorf("%w (not generated, or already submitted)", err)
	}
	if in.cert, err = uc.PoolCerts.DecodePoolCertificate(certEnv); err != nil {
		return in, fmt.Errorf("%s.pool.cert: %w", name, err)
	}
	if in.cert.Registration == nil || in.cert.Registration.Operator != in.poolID {
		return in, fmt.Errorf("%w: it is not a registration of %s", ErrCertificateMismatch, in.poolID.Bech32())
	}

	if in.payer, err = readPayer(r, uc.Addresses, uc.NetworkID, pn, false); err != nil {
		return in, err
	}
	in.vkeys[pn] = ports.NamedRef{Name: pn, Kind: ports.AddrVKey}

	owners, _, err := in.d.Owners()
	if err != nil {
		return in, err
	}
	seen := map[string]bool{}
	for _, o := range owners {
		if seen[o.Name] {
			return in, fmt.Errorf("%w: %s", ErrDuplicateOwner, o.Name)
		}
		seen[o.Name] = true
		oi := ownerInfo{desc: o}
		vkRef := ports.NamedRef{Name: o.Name, Kind: ports.StakingVKey}
		vk, err := get(r, vkRef)
		if err != nil {
			return in, err
		}
		if _, oi.hash, err = keyOf(vk); err != nil {
			return in, fmt.Errorf("%s.staking.vkey: %w", o.Name, err)
		}
		if e, err := keyfile.ParseEnvelope(vk); err == nil && strings.Contains(e.Description, "Hardware") {
			oi.hwDesc = true
		}
		in.vkeys[o.Name+".staking"] = vkRef
		raw, err := get(r, ports.NamedRef{Name: o.Name, Kind: ports.DelegCert})
		if err != nil {
			return in, err
		}
		if oi.deleg, err = uc.StakeCerts.DecodeCertificate(raw); err != nil {
			return in, fmt.Errorf("%s.deleg.cert: %w", o.Name, err)
		}
		if oi.deleg.Kind != stake.CertPoolDelegation || oi.deleg.Pool != in.poolID {
			return in, fmt.Errorf("%w: %s.deleg.cert", ErrDelegationOtherPool, o.Name)
		}
		if o.IsLocal() {
			if oi.key, err = keyring.Held(r, custody.RoleStake, o.Name, ErrNoSigningKey); err != nil {
				return in, err
			}
		} else {
			// An owner whose witness a co-signer makes: only its verification key
			// is here. The slot is assigned to the party's fingerprint (ADR 0005).
			if oi.key, err = keyring.Resolve(r, custody.RoleStake, o.Name); err != nil {
				return in, err
			}
			if uc.Parties != nil {
				if fp, err := uc.Parties(r, o.Witness); err == nil {
					oi.party = fp
				}
			}
		}
		in.owners = append(in.owners, oi)
	}
	return in, nil
}

// checkTicker asks the ticker list, for a first registration and for a
// re-registration that the chain does not show to carry the ticker it already
// has. It never fails: the chain does not enforce tickers, so a reservation is a
// warning to acknowledge and a silent service is a check that was not made.
//
// spec: SPO-05c-EXT-001, SPO-05c-SEC-002, SPO-Xhosts-OUT-540, SPO-Xhosts-INV-541
func (uc RegisterPool) checkTicker(ctx context.Context, in regInputs, typ signing.Type, res *RegisterResult) {
	const unchecked = "the ticker was not checked against a protection list: "
	ticker := in.d.Text(pool.FieldMetaTicker)
	if uc.Tickers == nil {
		why := uc.TickersOff
		if why == "" {
			why = "none is configured; to check, set url in the [tickers] section of config.toml to a service you trust"
		}
		res.Unchecked = append(res.Unchecked, unchecked+why)
		return
	}
	if p := res.registered; typ == signing.PoolReRegistration && p != nil &&
		(p.Ticker != "" && p.Ticker == ticker || p.MetaHash != "" && strings.EqualFold(p.MetaHash, in.d.Text(pool.FieldMetaHash))) {
		res.TickerCheck = fmt.Sprintf("ticker %s is the one the pool is registered with: the protection list was not asked", ticker)
		return
	}
	host := uc.Tickers.Service()
	a, err := uc.Tickers.CheckTicker(ctx, ticker)
	switch {
	case err != nil:
		res.Unchecked = append(res.Unchecked, unchecked+fmt.Sprintf("the service did not answer: %v", err))
	case !a.Reserved:
		res.TickerCheck = fmt.Sprintf("ticker %s is free (the list at %s)", ticker, host)
	case a.Pool == in.poolID.Bech32():
		res.TickerCheck = fmt.Sprintf("ticker %s is registered to this pool (the list at %s)", ticker, host)
	case a.Pool != "":
		res.TickerCheck = fmt.Sprintf("ticker %s is registered to pool %s (the list at %s)", ticker, a.Pool, host)
		res.TickerReserved = true
	default:
		res.TickerCheck = fmt.Sprintf("ticker %s is not confirmed free: the list at %s answers %q", ticker, host, a.Said)
		res.TickerReserved = true
	}
}

// thirdParty compares the published metadata with the descriptor.
//
// spec: SPO-05c-EXT-002, SPO-05c-MODE-004, SPO-05c-SEC-005
func (uc RegisterPool) thirdParty(ctx context.Context, in regInputs, res *RegisterResult) error {
	if uc.Metadata == nil {
		res.Unchecked = append(res.Unchecked, "the published metadata was not compared with poolMetaHash: no fetcher in this mode")
		return nil
	}
	doc, err := uc.Metadata.Fetch(ctx, in.d.Text(pool.FieldMetaURL))
	if err != nil {
		return fmt.Errorf("download %s: %w", in.d.Text(pool.FieldMetaURL), err)
	}
	if len(doc) > pool.MaxMetadataBytes {
		return fmt.Errorf("%w: the download is %d bytes, the limit is %d", ErrMetadataMismatch, len(doc), pool.MaxMetadataBytes)
	}
	h, err := uc.Hasher.MetadataHash(doc)
	if err != nil {
		return fmt.Errorf("the published metadata is not valid pool metadata: %w", err)
	}
	if hexOf(h[:]) != strings.ToLower(in.d.Text(pool.FieldMetaHash)) {
		return fmt.Errorf("%w: published %s, descriptor %s", ErrMetadataMismatch, hexOf(h[:]), in.d.Text(pool.FieldMetaHash))
	}
	return nil
}

// decideType decides registration or re-registration once, from the type
// override, the descriptor and the chain.
//
// spec: SPO-05c-INV-002, SPO-05c-PRE-004, SPO-05c-MODE-001, SPO-05c-MODE-002, SPO-05c-MODE-003
func (uc RegisterPool) decideType(ctx context.Context, in regInputs, forced signing.Type, res *RegisterResult) (signing.Type, error) {
	const newPool = "that this pool was never registered"
	if uc.FirstRegistration {
		switch {
		case forced != "":
			return "", fmt.Errorf("%w: say either the type or that this is the first registration", ErrNotFirst)
		case in.d.Has(pool.FieldRegSubmitted) || in.d.Has(pool.FieldDeregSubmit):
			return "", fmt.Errorf("%w: the descriptor records that it was registered before", ErrNotFirst)
		}
	}
	ti := pool.TypeInput{Forced: forced, DeregSubmitted: in.d.Has(pool.FieldDeregSubmit), DescriptorRegistered: in.d.Has(pool.FieldRegSubmitted)}
	if forced != "" || ti.DeregSubmitted {
		return pool.DecideType(ti) // the chain is not consulted
	}
	if uc.Pools == nil {
		res.Unchecked = append(res.Unchecked, "the registration type comes from the descriptor: no chain reader in this mode")
		return pool.DecideType(ti)
	}
	rd, srcs, single, err := uc.readPool(ctx, in.poolID)
	if err != nil {
		if errors.Is(err, errUnknown) && uc.FirstRegistration {
			res.Unchecked = append(res.Unchecked, newPool+", which you said: "+err.Error())
			return signing.PoolRegistration, nil
		}
		if errors.Is(err, errUnknown) && uc.AllowUnverified {
			res.Unchecked = append(res.Unchecked, "the registration type comes from the descriptor: "+err.Error())
			return pool.DecideType(ti)
		}
		return "", err
	}
	if uc.FirstRegistration && !rd.IsNone() {
		return "", fmt.Errorf("%w: %s says %s", ErrNotFirst, srcs[0], describePool(rd))
	}
	if rd.IsNone() && len(srcs) == 1 && !single {
		res.Unchecked = append(res.Unchecked, newPool+", with a second source: "+string(srcs[0])+" reads it from the state of the ledger. Were it wrong, the network refuses the transaction and nothing is paid")
	}
	ti.Chain = &rd
	if p, ok := rd.Get(); ok {
		res.registered = &p
	}
	res.Sources, res.SingleSource = srcs, single
	return pool.DecideType(ti)
}

// ErrNotFirst refuses --first-registration where something says otherwise.
var ErrNotFirst = errors.New("this is not the first registration of the pool")

var errUnknown = errors.New("the pool state is unknown")

// readPool reads the registration state of the harmful class: Unknown is an
// error and never "not registered"; one source needs the policy's
// acknowledgement, two must agree (ADR 0006). One reading needs no second source:
// "never registered", which only a source that reads the state of the ledger gives.
// Were it false, the ledger would count no deposit for a pool that exists, the
// amounts of the transaction would not add up, and it would be refused at no cost.
//
// spec: SPO-Xparty-MODE-201
func (uc RegisterPool) readPool(ctx context.Context, id chain.PoolID) (chain.Reading[chain.PoolState], []chain.Source, bool, error) {
	var zero chain.Reading[chain.PoolState]
	r, err := uc.Pools.PoolState(ctx, id)
	if err != nil {
		return zero, nil, false, fmt.Errorf("the pool state from %s: %w", uc.Pools.Source(), err)
	}
	if r.IsUnknown() {
		if uc.CrossCheck != nil {
			switch r2, err := uc.CrossCheck.PoolState(ctx, id); {
			case err != nil || r2.IsUnknown():
			case r2.IsNone():
				return r2, []chain.Source{uc.CrossCheck.Source()}, false, nil
			default:
				return zero, nil, false, fmt.Errorf("%w: %s says %s, but %s did not answer: %s", ErrSingleSource, uc.CrossCheck.Source(), describePool(r2), uc.Pools.Source(), r.Why())
			}
		}
		return zero, nil, false, fmt.Errorf("%w: %s: %s", errUnknown, uc.Pools.Source(), r.Why())
	}
	srcs := []chain.Source{uc.Pools.Source()}
	corroborated := false
	if uc.CrossCheck != nil {
		r2, err := uc.CrossCheck.PoolState(ctx, id)
		if err != nil {
			return zero, nil, false, fmt.Errorf("the pool state from %s: %w", uc.CrossCheck.Source(), err)
		}
		if !r2.IsUnknown() {
			if diff := chain.DiffPoolReadings(r, r2); diff != "" {
				return zero, nil, false, fmt.Errorf("%w: they differ on the pool's %s: %s says %s, %s says %s", ErrSourcesDisagree, diff,
					uc.Pools.Source(), chain.DescribePoolFor(r, diff), uc.CrossCheck.Source(), chain.DescribePoolFor(r2, diff))
			}
			corroborated = true
			srcs = append(srcs, uc.CrossCheck.Source())
		} else if uc.Sources != SingleSourceAcknowledged && !r.IsNone() {
			return zero, nil, false, fmt.Errorf("%w: %s says %s, but %s did not answer: %s", ErrSingleSource,
				uc.Pools.Source(), describePool(r), uc.CrossCheck.Source(), r2.Why())
		}
	}
	if !corroborated && r.IsNone() && uc.Sources != SingleSourceAcknowledged {
		return r, srcs, false, nil
	}
	if !corroborated {
		if uc.Sources != SingleSourceAcknowledged {
			return zero, nil, false, fmt.Errorf("%w: %s", ErrSingleSource, uc.Pools.Source())
		}
		if err := uc.OnSingle.Accept(ctx, "the pool registration state", uc.Pools.Source()); err != nil {
			return zero, nil, false, err
		}
		return r, srcs, true, nil
	}
	return r, srcs, false, nil
}

func describePool(r chain.Reading[chain.PoolState]) string { return chain.DescribePool(r) }

// keyOf is the key reference a slot demands: the key identity of the cold key,
// the payer or the owner whose slot it is.
func (in regInputs) keyOf(s signing.Slot) custody.KeyRef {
	switch s.Role {
	case custody.RolePoolCold:
		return in.coldKey
	case custody.RolePayment:
		return in.payer.key
	}
	for _, o := range in.owners {
		if o.hash == s.KeyHash {
			return o.key
		}
	}
	return custody.KeyRef{Role: s.Role}
}

// external reports a stake slot whose owner the descriptor leaves to another
// signer (ownerWitness is not local): the operator's assignment wins over any
// signer that could answer here (SPO-05c-INV-005).
func (in regInputs) external(s signing.Slot) bool {
	if s.Role != custody.RoleStake {
		return false
	}
	for _, o := range in.owners {
		if o.hash == s.KeyHash {
			return !o.desc.IsLocal()
		}
	}
	return false
}
