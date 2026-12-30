// Package overview is the operator's overview of a workspace (spo status, and the
// glance of an interactive driver): for each pool the KES key in use and when it
// expires, the transactions that wait for confirmation, and what the mail lists and
// the workspace say of themselves. It is read only from what the workspace holds:
// it asks no chain and no provider, and it writes nothing.
//
// The reading (Read) and the judgement (Compose) are apart, so that a driver that
// shows the overview often can keep what it read and judge it again at each look:
// a severity moves with the clock, the records only when somebody writes.
package overview

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// poolKinds are the kinds whose owner names are pools: the ones spo list lists
// a pool by (cli nameClasses), so that both name the same pools.
var poolKinds = []ports.Kind{ports.NodeVKey, ports.NodeSKey, ports.NodeHwsFile, ports.PoolDescriptor}

// pendingKinds are where a pending update is stored: the current kind and the first
// version's (app/assets).
var pendingKinds = []ports.Kind{ports.PendingUpdate, ports.AssetPending}

// Reader reads the facts from the workspace: one listing and one read transaction.
type Reader struct {
	Store  ports.NamedStore
	Lister ports.SourceLister
}

// ErrNoLister: the workspace's store cannot list what it holds.
var ErrNoLister = errors.New("this workspace's store cannot list what it holds, so it has no overview")

// Facts are what the workspace holds, as read. Nothing in them depends on the time.
type Facts struct {
	Pools   []PoolFacts
	Pending []PendingFacts
	// DamagedPending are the pending records that could not be read, by transaction
	// id as the store names them.
	DamagedPending []string
}

// PoolFacts are the KES records of one pool.
type PoolFacts struct {
	Name string
	// Expiry is the kes-expire record, nil when there is none; ExpiryBad says why a
	// record that is there cannot be read. DateKnown: its date could be placed in
	// time on this computer.
	Expiry    *pool.KesExpiry
	ExpiryBad string
	DateKnown bool
	// Kes are the KES counters; KesBad says why one cannot be read.
	Kes    pool.KesState
	KesBad string
	// KeyElsewhere: the workspace holds the verification key of the key in use and
	// not its signing key, which a KES agent made and keeps.
	KeyElsewhere bool
	// CertCounter is the counter of the certificate of the key in use, nil when that
	// certificate is not stored or cannot be read.
	CertCounter *uint64
	// NextCertCounter is what the issue counter says the next certificate carries;
	// nil without one. CounterBad says why one that is there cannot be read.
	NextCertCounter *uint64
	CounterBad      string
}

// PendingFacts are one pending update: a transaction whose confirmation applies it.
type PendingFacts struct {
	TxID   string
	Kind   string // assets.PendingAsset, PendingPoolRegistration or PendingPoolRetirement
	Target string // the asset record or the pool, as stored
	Action string // what an asset update does, as stored
	// Since is when it was recorded, zero when the record does not say.
	Since      time.Time
	Queued     bool
	ValidUntil *uint64
}

// Read reads the facts: the listing, then every record in one read transaction.
//
// spec: SPO-Xcustody-IF-017
func (r Reader) Read(ctx context.Context) (Facts, error) {
	if r.Lister == nil || r.Store == nil {
		return Facts{}, ErrNoLister
	}
	l, err := r.Lister.List(ctx)
	if err != nil {
		return Facts{}, err
	}
	pools, pend := map[string]bool{}, map[string]bool{}
	held := map[ports.NamedRef]bool{} // the numbered KES records
	for _, e := range l.Entries {
		switch {
		case slices.Contains(poolKinds, e.Ref.Kind):
			pools[e.Ref.Name] = true
		case slices.Contains(pendingKinds, e.Ref.Kind):
			pend[e.Ref.Name] = true
		case e.Ref.Kind == ports.OpCert, e.Ref.Kind == ports.KesVKey, e.Ref.Kind == ports.KesSKey, e.Ref.Kind == ports.UpstreamEncryptedSKey:
			held[e.Ref] = true
		}
	}
	var f Facts
	err = r.Store.View(ctx, func(rd ports.NamedReader) error {
		for _, name := range sortedKeys(pools) {
			p, err := readPool(rd, name, held)
			if err != nil {
				return err
			}
			f.Pools = append(f.Pools, p)
		}
		for _, id := range sortedKeys(pend) {
			p, ok, err := readPending(rd, id)
			switch {
			case err != nil && errors.Is(err, errDamaged):
				f.DamagedPending = append(f.DamagedPending, id)
			case err != nil:
				return err
			case ok:
				f.Pending = append(f.Pending, p)
			}
		}
		return nil
	})
	return f, err
}

var errDamaged = errors.New("damaged")

// get is a record, nil when it is not there.
func get(rd ports.NamedReader, ref ports.NamedRef) ([]byte, error) {
	b, err := rd.Get(ref)
	if errors.Is(err, ports.ErrNotFound) {
		return nil, nil
	}
	return b, err
}

func readPool(rd ports.NamedReader, name string, held map[ports.NamedRef]bool) (PoolFacts, error) {
	p := PoolFacts{Name: name}
	b, err := get(rd, ports.NamedRef{Name: name, Kind: ports.KesExpire})
	if err != nil {
		return p, err
	}
	if b != nil {
		// the date is in the zone of the computer that wrote it (pool.KesExpiry.JSON)
		e, known, err := pool.ParseKesExpiry(b, time.Local)
		if err != nil {
			p.ExpiryBad = err.Error()
		} else {
			p.Expiry, p.DateKnown = &e, known
		}
	}
	counter := func(k ports.Kind) (*int, error) {
		b, err := get(rd, ports.NamedRef{Name: name, Kind: k})
		if err != nil || b == nil {
			return nil, err
		}
		n, err := pool.ParseCounter(b)
		if err != nil {
			p.KesBad = fmt.Sprintf("the KES counter %s: %v", k, err)
			return nil, nil
		}
		return &n, nil
	}
	cur, err := counter(ports.KesCounter)
	if err != nil {
		return p, err
	}
	next, err := counter(ports.KesCounterNext)
	if err != nil {
		return p, err
	}
	p.Kes = pool.NewKesState(cur, next)
	if p.Expiry != nil {
		n := p.Expiry.LatestKESFileIndex
		p.KeyElsewhere = held[ports.NamedRef{Name: name, Kind: ports.KesVKey, Num: n}] && !held[ports.NamedRef{Name: name, Kind: ports.KesSKey, Num: n}] &&
			!held[ports.NamedRef{Name: fmt.Sprintf("%s.kes-%03d", name, n), Kind: ports.UpstreamEncryptedSKey}]
	}
	if p.Expiry != nil && held[ports.NamedRef{Name: name, Kind: ports.OpCert, Num: p.Expiry.LatestKESFileIndex}] {
		b, err := get(rd, ports.NamedRef{Name: name, Kind: ports.OpCert, Num: p.Expiry.LatestKESFileIndex})
		if err != nil {
			return p, err
		}
		if oc, err := pool.ParseOpCert(b); err == nil && b != nil {
			c := oc.Counter
			p.CertCounter = &c
		}
	}
	if b, err = get(rd, ports.NamedRef{Name: name, Kind: ports.NodeCounter}); err != nil {
		return p, err
	}
	if b != nil {
		if c, err := pool.ParseIssueCounter(b); err != nil {
			p.CounterBad = err.Error()
		} else {
			n := c.Next
			p.NextCertCounter = &n
		}
	}
	return p, nil
}

func readPending(rd ports.NamedReader, id string) (PendingFacts, bool, error) {
	for _, k := range pendingKinds {
		b, err := get(rd, ports.NamedRef{Name: id, Kind: k})
		if err != nil {
			return PendingFacts{}, false, err
		}
		if b == nil {
			continue
		}
		p, err := assets.ParsePending(b)
		if err != nil {
			return PendingFacts{}, false, errDamaged
		}
		f := PendingFacts{TxID: p.TxID, Kind: p.KindOrAsset(), Target: p.Target(), Action: p.Action, Queued: p.Queued, ValidUntil: p.ValidUntil}
		if f.TxID == "" {
			f.TxID = id
		}
		if t, err := time.Parse(time.RFC3339Nano, p.Date); err == nil {
			f.Since = t
		}
		return f, true, nil
	}
	return PendingFacts{}, false, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- the judgement -----------------------------------------------------------------

// Source says where the time a KES key expires comes from.
type Source string

const (
	// FromGenesis: the stored expiry period, placed in time with the genesis values.
	FromGenesis Source = "genesis"
	// FromStored: the date the record holds. Upstream computes it from the time of
	// the issue, not from the start of the period, so it can be up to one KES period
	// late (SPO-04d-INV-002).
	FromStored Source = "stored"
)

// Step is what moves a pool's KES rotation on.
type Step string

const (
	// StepGenerate: generate the next KES key (spo pool kes generate).
	StepGenerate Step = "kes-generate"
	// StepIssue: a key waits for its certificate (spo pool opcert issue).
	StepIssue Step = "opcert-issue"
	// StepElsewhere: the key in use is held by a KES agent, so the next one is made
	// there and certified here (spo pool opcert issue --kes-vkey-file).
	StepElsewhere Step = "opcert-issue-elsewhere"
)

// Pool is the KES row of one pool.
type Pool struct {
	Name     string
	Severity pool.KesSeverity
	// Why says why the severity is unknown, or what else is wrong with the records.
	Why string
	// Key is the KES key the newest certificate names, with the period it starts in
	// and the period it expires in; nil without an expiry record.
	Key          *int
	KeyElsewhere bool // see PoolFacts
	StartPeriod  *uint64
	ExpirePeriod *uint64
	// CurrentPeriod is the period now, nil without genesis values.
	CurrentPeriod *uint64
	// ExpiresAt is when the key can no longer sign, zero when not known; Left is the
	// time until then (negative after).
	ExpiresAt time.Time
	Left      time.Duration
	Source    Source
	// CertCounter and NextCertCounter: see PoolFacts.
	CertCounter     *uint64
	NextCertCounter *uint64
	// Waiting is the number of a KES key that was generated and has no certificate
	// yet, nil for none.
	Waiting *int
	// NextKey is the number the next KES key gets.
	NextKey int
	Next    Step
}

// Pending is the list of transactions that wait for confirmation.
type Pending struct {
	Count int
	// Oldest is when the oldest of them was recorded, zero when none says.
	Oldest time.Time
	// Items are the first MaxPending of them, the oldest first; More counts the rest.
	Items []PendingFacts
	More  int
	// Damaged are the records that could not be read.
	Damaged []string
}

// Mail is what the mail lists hold, as counts. It is not read here: the Mail and
// Collaboration contexts read it, and the caller hands it in.
type Mail struct {
	// Requests are signing requests that wait for a decision; Decisions the other
	// things that wait for one (a new identity, a wallet proof asked or offered, a
	// renewal asked for).
	Requests, Decisions int
	Unread              int
	// OutboxWaiting are the items that were not delivered and have not expired;
	// OutboxSoonest is when the first of them expires, zero for none.
	OutboxWaiting int
	OutboxSoonest time.Time
}

// Workspace is what the workspace says of itself; the caller reads it (the file's
// slot table, the place it is at) and hands it in.
type Workspace struct {
	// Where is the directory, or the location of a workspace kept elsewhere.
	Where string
	// Kind is "directory", "location" or "layout"; Access how this command holds it.
	Kind, Access string
	Policy       string
	Slots        int
	Recovery     bool
	// Checkpoint is the time of the signed checkpoint the place keeps, zero when the
	// workspace records none; CheckpointKey: a checkpoint key is enrolled.
	Checkpoint    time.Time
	CheckpointKey bool
	// Unread says what of this could not be read, "" when all was.
	Unread string
}

// Overview is the whole of it.
type Overview struct {
	At         time.Time
	Thresholds pool.KesThresholds
	Pools      []Pool
	// Worst is the worst severity of the pools, ok for none.
	Worst pool.KesSeverity
	// GenesisWhy says why no expiry was placed in time with genesis values.
	GenesisWhy string
	Pending    Pending
	Mail       *Mail
	Workspace  *Workspace
}

// MaxPending is how many pending transactions an overview names one by one.
const MaxPending = 20

// Input is what Compose judges.
type Input struct {
	Facts Facts
	// Genesis is the network's genesis values when this computer has them without
	// asking anybody; GenesisWhy says why not.
	Genesis    *chain.Genesis
	GenesisWhy string
	Now        time.Time
	Thresholds pool.KesThresholds
	// Pools, when not empty, are the only pools judged.
	Pools     []string
	Mail      *Mail
	Workspace *Workspace
}

// ErrNoSuchPool: a pool asked for is not in the workspace.
var ErrNoSuchPool = errors.New("the workspace has no pool of that name")

// Compose judges the facts at a time. It reads nothing.
//
// spec: SPO-Xcustody-INV-024, SPO-Xcustody-INV-025, SPO-Xcustody-OUT-014
func Compose(in Input) (Overview, error) {
	o := Overview{At: in.Now, Thresholds: in.Thresholds, Worst: pool.KesOK, GenesisWhy: in.GenesisWhy, Mail: in.Mail, Workspace: in.Workspace}
	if in.Genesis == nil && o.GenesisWhy == "" {
		o.GenesisWhy = "no genesis values"
	}
	have := map[string]bool{}
	for _, p := range in.Facts.Pools {
		have[p.Name] = true
	}
	for _, n := range in.Pools {
		if !have[n] {
			return Overview{}, fmt.Errorf("%w: %q", ErrNoSuchPool, n)
		}
	}
	for _, f := range in.Facts.Pools {
		if len(in.Pools) > 0 && !slices.Contains(in.Pools, f.Name) {
			continue
		}
		p := judge(f, in)
		o.Pools = append(o.Pools, p)
		o.Worst = pool.WorstKes(o.Worst, p.Severity)
	}
	pend := slices.Clone(in.Facts.Pending)
	slices.SortStableFunc(pend, func(a, b PendingFacts) int {
		switch {
		case a.Since.IsZero() && b.Since.IsZero():
			return 0
		case a.Since.IsZero():
			return 1
		case b.Since.IsZero():
			return -1
		}
		return a.Since.Compare(b.Since)
	})
	o.Pending = Pending{Count: len(pend), Damaged: in.Facts.DamagedPending}
	if len(pend) > 0 {
		o.Pending.Oldest = pend[0].Since
	}
	if len(pend) > MaxPending {
		o.Pending.More = len(pend) - MaxPending
		pend = pend[:MaxPending]
	}
	o.Pending.Items = pend
	return o, nil
}

func judge(f PoolFacts, in Input) Pool {
	p := Pool{Name: f.Name, CertCounter: f.CertCounter, NextCertCounter: f.NextCertCounter, NextKey: f.Kes.NextNumber(), Next: StepGenerate}
	if f.KeyElsewhere {
		p.KeyElsewhere, p.Next = true, StepElsewhere
	}
	if cur, ok := f.Kes.Current(); ok && cur == f.Kes.NextNumber() {
		n := cur
		p.Waiting, p.Next = &n, StepIssue
	}
	var notes []string
	switch e := f.Expiry; {
	case e == nil && f.ExpiryBad != "":
		notes = append(notes, f.ExpiryBad)
	case e == nil:
		notes = append(notes, "no KES expiry record: no operational certificate was issued in this workspace")
	default:
		key, start, exp := e.LatestKESFileIndex, e.CurrentKESPeriod, e.ExpireKESPeriod
		p.Key, p.StartPeriod, p.ExpirePeriod = &key, &start, &exp
		var why string
		if g := in.Genesis; g != nil && g.MaxKESEvolutions > 0 && (start > exp || exp-start > g.MaxKESEvolutions) {
			// A record that does not agree with the genesis values is not believed,
			// and not clamped either: neither its periods nor its stored date say
			// when the key ends (SPO-Xcustody-INV-026).
			if start > exp {
				notes = append(notes, fmt.Sprintf("the KES expiry record does not agree with the genesis values: its start period %d is after its expiry period %d", start, exp))
			} else {
				notes = append(notes, fmt.Sprintf("the KES expiry record does not agree with the genesis values: its expiry period %d is beyond its start period %d plus the %d periods a key lives (maxKESEvolutions), %d", exp, start, g.MaxKESEvolutions, start+g.MaxKESEvolutions))
			}
			if cur, err := pool.KesPeriodAt(*g, in.Now); err == nil {
				p.CurrentPeriod = &cur
			}
			break
		}
		if g := in.Genesis; g != nil {
			if at, err := pool.KesExpiryTime(*g, exp); err == nil {
				p.ExpiresAt, p.Source = at, FromGenesis
			} else {
				why = "the genesis values cannot place the period in time: " + err.Error()
			}
			if cur, err := pool.KesPeriodAt(*g, in.Now); err == nil {
				p.CurrentPeriod = &cur
			}
		} else {
			why = in.GenesisWhy
			if why == "" {
				why = "no genesis values"
			}
		}
		if p.ExpiresAt.IsZero() && f.DateKnown {
			p.ExpiresAt, p.Source = e.ExpireKESDate, FromStored
		}
		if p.ExpiresAt.IsZero() {
			notes = append(notes, "the expiry cannot be placed in time: the stored date cannot be read here, and "+why)
		}
	}
	if !p.ExpiresAt.IsZero() {
		p.Left = p.ExpiresAt.Sub(in.Now)
	}
	p.Severity = in.Thresholds.Severity(p.ExpiresAt, in.Now)
	for _, bad := range []string{f.KesBad, f.CounterBad} {
		if bad != "" {
			notes = append(notes, bad)
		}
	}
	for i, n := range notes {
		if i > 0 {
			p.Why += "; "
		}
		p.Why += n
	}
	return p
}

// ---- the use case ------------------------------------------------------------------

// Status reads and judges the overview of the open workspace.
type Status struct {
	Reader
	Clock ports.Clock
	// Genesis gives the genesis values. It must be one that asks nobody (built in,
	// or a file): the overview asks no chain. Nil places the expiry by the stored
	// date only.
	Genesis chainport.GenesisReader
}

// Options are the caller's part of the overview.
type Options struct {
	Thresholds pool.KesThresholds
	Pools      []string
	Mail       *Mail
	Workspace  *Workspace
}

// Run reads the facts and the genesis values and judges them now.
//
// spec: SPO-Xcustody-IF-017, SPO-Xcustody-MODE-006
func (s Status) Run(ctx context.Context, opts Options) (Overview, error) {
	if s.Clock == nil {
		return Overview{}, errors.New("overview: no clock")
	}
	f, err := s.Read(ctx)
	if err != nil {
		return Overview{}, err
	}
	g, why := LocalGenesis(ctx, s.Genesis)
	return Compose(Input{Facts: f, Genesis: g, GenesisWhy: why, Now: s.Clock.Now(), Thresholds: opts.Thresholds, Pools: opts.Pools, Mail: opts.Mail, Workspace: opts.Workspace})
}

// LocalGenesis reads the genesis values from a reader that asks nobody, and says
// why there are none.
func LocalGenesis(ctx context.Context, r chainport.GenesisReader) (*chain.Genesis, string) {
	if r == nil {
		return nil, "this computer has no genesis values of the network (give --shelley-genesis FILE for a private network)"
	}
	g, err := r.Genesis(ctx)
	if err != nil {
		return nil, "the genesis values cannot be read: " + err.Error()
	}
	return &g, ""
}
