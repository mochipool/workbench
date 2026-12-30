package overview

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

var t0 = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// testGenesis has one-second slots and KES periods of a day, so period n starts at
// start + n days.
var testStart = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

var testGenesis = chain.Genesis{SystemStart: testStart, SlotLength: time.Second, SlotsPerKESPeriod: 86400, MaxKESEvolutions: 62}

func periodAt(t time.Time) uint64 { return uint64(t.Sub(testStart) / (24 * time.Hour)) }

type fixedGenesis struct {
	g   chain.Genesis
	err error
}

func (f fixedGenesis) Genesis(context.Context) (chain.Genesis, error) { return f.g, f.err }

// counting counts the read transactions and the listings of a store, and refuses a
// write.
type counting struct {
	*plainstore.Store
	views, lists int
}

func (c *counting) View(ctx context.Context, fn func(ports.NamedReader) error) error {
	c.views++
	return c.Store.View(ctx, fn)
}

func (c *counting) List(ctx context.Context) (ports.SourceListing, error) {
	c.lists++
	return c.Store.List(ctx)
}

func (c *counting) Update(context.Context, func(ports.NamedWriter) error) error {
	return errors.New("the overview wrote")
}

func newStore(t *testing.T) *plainstore.Store {
	t.Helper()
	st, err := plainstore.OpenTestnet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func put(t *testing.T, st *plainstore.Store, recs map[ports.NamedRef][]byte) {
	t.Helper()
	if err := st.Update(context.Background(), func(w ports.NamedWriter) error {
		for r, b := range recs {
			if err := w.Put(r, b); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// addPool stores a pool whose key n was certified in period start, with the
// counters as 04c and 04d leave them, and the stored date given.
func addPool(t *testing.T, st *plainstore.Store, name string, n int, start uint64, date time.Time) {
	t.Helper()
	e := pool.KesExpiry{LatestKESFileIndex: n, CurrentKESPeriod: start, ExpireKESPeriod: start + testGenesis.MaxKESEvolutions, ExpireKESDate: date}
	put(t, st, map[ports.NamedRef][]byte{
		{Name: name, Kind: ports.NodeVKey}:       []byte("vkey"),
		{Name: name, Kind: ports.KesExpire}:      e.JSON(),
		{Name: name, Kind: ports.KesCounter}:     pool.FormatCounter(n),
		{Name: name, Kind: ports.KesCounterNext}: pool.FormatCounter(n + 1),
		{Name: name, Kind: ports.NodeCounter}:    pool.IssueCounter{Next: uint64(n + 1)}.Envelope(),
	})
}

func run(t *testing.T, st *counting, g *chain.Genesis, opts Options) Overview {
	t.Helper()
	var gr fixedGenesis
	s := Status{Reader: Reader{Store: st, Lister: st}, Clock: ports.ClockFunc(func() time.Time { return t0 })}
	if g != nil {
		gr.g = *g
		s.Genesis = gr
	}
	if opts.Thresholds == (pool.KesThresholds{}) {
		opts.Thresholds = pool.DefaultKesThresholds()
	}
	o, err := s.Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func byName(o Overview) map[string]Pool {
	m := map[string]Pool{}
	for _, p := range o.Pools {
		m[p.Name] = p
	}
	return m
}

// Each pool gets the severity of its key, from the genesis values when there are
// some; one listing and one read transaction read all of it, and nothing is written.
//
// spec: SPO-Xcustody-IF-017, SPO-Xcustody-INV-024, SPO-Xcustody-INV-025, SPO-Xcustody-MODE-006
func TestTheOverviewOfThePools(t *testing.T) {
	st := newStore(t)
	now := periodAt(t0)
	day := 24 * time.Hour
	// a key expires at the start of period start+62
	addPool(t, st, "fresh", 3, now, t0.Add(62*day))    // 62 periods left
	addPool(t, st, "soon", 1, now-55, t0.Add(7*day))   // 7 periods left
	addPool(t, st, "urgent", 2, now-60, t0.Add(2*day)) // 2 left
	addPool(t, st, "gone", 0, now-70, t0.Add(-8*day))  // expired 8 periods ago
	put(t, st, map[ports.NamedRef][]byte{{Name: "bare", Kind: ports.NodeVKey}: []byte("vkey")})
	c := &counting{Store: st}
	o := run(t, c, &testGenesis, Options{})
	if c.lists != 1 || c.views != 1 {
		t.Errorf("%d listings and %d read transactions, want one each", c.lists, c.views)
	}
	got := byName(o)
	for name, want := range map[string]pool.KesSeverity{"fresh": pool.KesOK, "soon": pool.KesSoon, "urgent": pool.KesUrgent, "gone": pool.KesExpired, "bare": pool.KesUnknown} {
		if got[name].Severity != want {
			t.Errorf("%s: %s, want %s (%+v)", name, got[name].Severity, want, got[name])
		}
	}
	if o.Worst != pool.KesExpired {
		t.Errorf("worst %s", o.Worst)
	}
	s := got["soon"]
	periodStart := testStart.Add(time.Duration(now) * day)
	if s.Source != FromGenesis || !s.ExpiresAt.Equal(periodStart.Add(7*day)) || *s.Key != 1 || *s.StartPeriod != now-55 || *s.ExpirePeriod != now+7 || *s.CurrentPeriod != now {
		t.Errorf("soon: %+v", s)
	}
	if pool.DaysLeft(s.Left) != 6 { // t0 is noon: six days and a half
		t.Errorf("days left %d", pool.DaysLeft(s.Left))
	}
	if *s.NextCertCounter != 2 || s.NextKey != 2 || s.Waiting != nil || s.Next != StepGenerate {
		t.Errorf("counters: %+v", s)
	}
	if b := got["bare"]; !b.ExpiresAt.IsZero() || b.Key != nil || !strings.Contains(b.Why, "no KES expiry record") || b.NextKey != 0 {
		t.Errorf("bare: %+v", b)
	}
	// a filter judges only the pools named, and refuses one that is not there
	if o := run(t, c, &testGenesis, Options{Pools: []string{"fresh"}}); len(o.Pools) != 1 || o.Worst != pool.KesOK {
		t.Errorf("filtered: %+v", o.Pools)
	}
	if _, err := (Status{Reader: Reader{Store: c, Lister: c}, Clock: ports.ClockFunc(func() time.Time { return t0 })}).Run(context.Background(),
		Options{Thresholds: pool.DefaultKesThresholds(), Pools: []string{"nope"}}); !errors.Is(err, ErrNoSuchPool) {
		t.Errorf("an unknown pool: %v", err)
	}
}

// Without genesis values the stored date is used and said to be stored; a date that
// cannot be placed in time is unknown, never ok.
//
// spec: SPO-Xcustody-INV-025
func TestTheStoredDateWithoutGenesis(t *testing.T) {
	st := newStore(t)
	addPool(t, st, "p", 4, 100, t0.Add(30*24*time.Hour))
	o := run(t, &counting{Store: st}, nil, Options{})
	p := o.Pools[0]
	if p.Source != FromStored || p.Severity != pool.KesOK || !p.ExpiresAt.Equal(t0.Add(30*24*time.Hour)) || p.CurrentPeriod != nil {
		t.Errorf("%+v", p)
	}
	if !strings.Contains(o.GenesisWhy, "--shelley-genesis") {
		t.Errorf("why: %q", o.GenesisWhy)
	}
	// genesis values that cannot place the period: the stored date again
	bad := testGenesis
	bad.SlotsPerKESPeriod = 0
	if p := run(t, &counting{Store: st}, &bad, Options{}).Pools[0]; p.Source != FromStored || p.Severity != pool.KesOK {
		t.Errorf("bad genesis: %+v", p)
	}
	// a date this computer cannot read, and no genesis values: unknown
	put(t, st, map[ports.NamedRef][]byte{{Name: "p", Kind: ports.KesExpire}: []byte(`{"latestKESfileindex":"004","currentKESperiod":"100","expireKESperiod":"162","expireKESdate":"jeu. 4 mars 2027 05:06:07 CET"}`)})
	p = run(t, &counting{Store: st}, nil, Options{}).Pools[0]
	if p.Severity != pool.KesUnknown || p.Key == nil || *p.ExpirePeriod != 162 || !strings.Contains(p.Why, "cannot be placed in time") {
		t.Errorf("unreadable date: %+v", p)
	}
	// with genesis values the period alone is enough
	if p := run(t, &counting{Store: st}, &testGenesis, Options{}).Pools[0]; p.Severity == pool.KesUnknown || p.Source != FromGenesis {
		t.Errorf("with genesis: %+v", p)
	}
	// a record that is no record: unknown, and the overview still comes
	put(t, st, map[ports.NamedRef][]byte{{Name: "p", Kind: ports.KesExpire}: []byte("not json"), {Name: "p", Kind: ports.KesCounter}: []byte("x")})
	p = run(t, &counting{Store: st}, &testGenesis, Options{}).Pools[0]
	if p.Severity != pool.KesUnknown || !strings.Contains(p.Why, "cannot be read") || !strings.Contains(p.Why, "KES counter") {
		t.Errorf("damaged: %+v", p)
	}
}

// A kes-expire record (imported from upstream's files, or edited) whose expiry
// period is beyond its start period plus the evolutions of the genesis values, or
// whose start is after its expiry, is not believed: the pool is unknown, which
// --check reports as 31, and the reason gives the numbers. It is not clamped to
// the life of the key. A record that agrees exactly, and one that ends early, are
// judged as before; without genesis values the stored date is used.
//
// spec: SPO-Xcustody-INV-026
func TestARecordThatOutlivesItsKeyIsNotBelieved(t *testing.T) {
	judgeRecord := func(t *testing.T, start, exp uint64, g *chain.Genesis) Pool {
		t.Helper()
		b := []byte(fmt.Sprintf(`{"latestKESfileindex": "001", "currentKESperiod": "%d", "expireKESperiod": "%d", "expireKESdate": "Thu Jan  1 00:00:00 UTC 2099"}`, start, exp))
		e, known, err := pool.ParseKesExpiry(b, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		in := Input{Facts: Facts{Pools: []PoolFacts{{Name: "p", Expiry: &e, DateKnown: known}}}, Genesis: g, Now: t0, Thresholds: pool.DefaultKesThresholds()}
		if g == nil {
			in.GenesisWhy = "no genesis values"
		}
		ov, err := Compose(in)
		if err != nil {
			t.Fatal(err)
		}
		if p := ov.Pools[0]; p.Severity != ov.Worst {
			t.Fatalf("worst %s, pool %s", ov.Worst, p.Severity)
		}
		return ov.Pools[0]
	}
	now := periodAt(t0)
	start := now - 200 // a key issued 200 periods ago ended 138 periods ago
	g := testGenesis
	for name, c := range map[string]struct {
		start, exp uint64
		says       string
	}{
		"beyond the key's life": {start, start + 300, fmt.Sprintf("its expiry period %d is beyond its start period %d plus the 62 periods a key lives (maxKESEvolutions), %d", start+300, start, start+62)},
		"one period too many":   {now - 10, now - 10 + 63, "plus the 62 periods"},
		"start after expiry":    {now + 5, now + 1, fmt.Sprintf("its start period %d is after its expiry period %d", now+5, now+1)},
	} {
		p := judgeRecord(t, c.start, c.exp, &g)
		if p.Severity != pool.KesUnknown || !p.ExpiresAt.IsZero() || !strings.Contains(p.Why, "does not agree with the genesis values") || !strings.Contains(p.Why, c.says) {
			t.Errorf("%s: %s, expires %s, why %q", name, p.Severity, p.ExpiresAt, p.Why)
		}
		if p.ExpirePeriod == nil || *p.ExpirePeriod != c.exp || p.CurrentPeriod == nil || *p.CurrentPeriod != now {
			t.Errorf("%s: the periods are not shown: %+v", name, p)
		}
	}
	if p := judgeRecord(t, now-10, now-10+62, &g); p.Severity != pool.KesOK || p.Source != FromGenesis {
		t.Errorf("a record as 04d writes it: %+v", p)
	}
	if p := judgeRecord(t, now-10, now+40, &g); p.Severity != pool.KesOK || p.Source != FromGenesis {
		t.Errorf("a record that ends before the key could: %+v", p)
	}
	// Without genesis values the periods cannot be held against anything: the
	// stored date stands in, and is said to be the stored one.
	if p := judgeRecord(t, start, start+300, nil); p.Severity != pool.KesOK || p.Source != FromStored {
		t.Errorf("no genesis values: %+v", p)
	}
}

// A KES key that was generated and not certified yet is named, and the next step is
// the certificate.
func TestAKeyThatWaitsForItsCertificate(t *testing.T) {
	st := newStore(t)
	addPool(t, st, "p", 4, periodAt(t0)-10, t0.Add(50*24*time.Hour))
	put(t, st, map[ports.NamedRef][]byte{{Name: "p", Kind: ports.KesCounter}: pool.FormatCounter(5)}) // 04c made key 005
	p := run(t, &counting{Store: st}, &testGenesis, Options{}).Pools[0]
	if p.Waiting == nil || *p.Waiting != 5 || p.Next != StepIssue || *p.Key != 4 || p.NextKey != 5 {
		t.Errorf("%+v", p)
	}
}

// A key whose signing key is not in the workspace is held elsewhere: its expiry is
// judged as any other, and the next key is certified, not generated here. A key kept
// in upstream's encrypted form is in the workspace.
//
// spec: SPO-Xcustody-OUT-014
func TestAKeyHeldElsewhere(t *testing.T) {
	st := newStore(t)
	now := periodAt(t0)
	vkey := pool.KesVKeyEnvelope(make([]byte, 32))
	addPool(t, st, "agent", 4, now-55, t0.Add(7*24*time.Hour))
	put(t, st, map[ports.NamedRef][]byte{{Name: "agent", Kind: ports.KesVKey, Num: 4}: vkey, {Name: "agent", Kind: ports.KesVKey, Num: 3}: vkey})
	p := run(t, &counting{Store: st}, &testGenesis, Options{}).Pools[0]
	if !p.KeyElsewhere || p.Next != StepElsewhere || p.Severity != pool.KesSoon || *p.Key != 4 {
		t.Errorf("%+v", p)
	}
	// a key of the workspace that waits comes first
	put(t, st, map[ports.NamedRef][]byte{{Name: "agent", Kind: ports.KesCounter}: pool.FormatCounter(5)})
	if p := run(t, &counting{Store: st}, &testGenesis, Options{}).Pools[0]; !p.KeyElsewhere || p.Next != StepIssue {
		t.Errorf("%+v", p)
	}
	for name, held := range map[string]map[ports.NamedRef]bool{
		"the signing key":  {{Name: "agent", Kind: ports.KesVKey, Num: 4}: true, {Name: "agent", Kind: ports.KesSKey, Num: 4}: true},
		"an encrypted one": {{Name: "agent", Kind: ports.KesVKey, Num: 4}: true, {Name: "agent.kes-004", Kind: ports.UpstreamEncryptedSKey}: true},
		"no key at all":    {},
	} {
		if err := st.View(context.Background(), func(r ports.NamedReader) error {
			f, err := readPool(r, "agent", held)
			if f.KeyElsewhere {
				t.Errorf("%s: said to be held elsewhere", name)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func addPending(t *testing.T, st *plainstore.Store, n int, kind string, since time.Time) string {
	t.Helper()
	id := fmt.Sprintf("%064x", n)
	p := assets.Pending{Kind: kind, TxID: id, Pool: fmt.Sprintf("pool%d", n), Record: fmt.Sprintf("asset%d", n), Action: "mint 5"}
	if !since.IsZero() {
		p.Date = since.Format(time.RFC3339Nano)
	}
	b, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	put(t, st, map[ports.NamedRef][]byte{{Name: id, Kind: ports.PendingUpdate}: b})
	return id
}

// Every pending record is counted, the oldest first; the list is bounded, a damaged
// record is named and does not stop the overview.
//
// spec: SPO-Xcustody-IF-017
func TestTheTransactionsThatWait(t *testing.T) {
	st := newStore(t)
	if o := run(t, &counting{Store: st}, nil, Options{}); o.Pending.Count != 0 || len(o.Pending.Items) != 0 || !o.Pending.Oldest.IsZero() {
		t.Errorf("none: %+v", o.Pending)
	}
	addPending(t, st, 1, assets.PendingPoolRegistration, t0.Add(-time.Hour))
	oldest := addPending(t, st, 2, assets.PendingPoolRetirement, t0.Add(-48*time.Hour))
	undated := addPending(t, st, 3, "", time.Time{}) // the first version wrote no kind and maybe no date
	for i := 10; i < 10+MaxPending; i++ {
		addPending(t, st, i, assets.PendingAsset, t0.Add(-time.Duration(i)*time.Minute))
	}
	put(t, st, map[ports.NamedRef][]byte{{Name: strings.Repeat("e", 64), Kind: ports.PendingUpdate}: []byte("{")})
	o := run(t, &counting{Store: st}, nil, Options{})
	pd := o.Pending
	if pd.Count != 3+MaxPending || len(pd.Items) != MaxPending || pd.More != 3 || !pd.Oldest.Equal(t0.Add(-48*time.Hour)) {
		t.Fatalf("%d %d %d %s", pd.Count, len(pd.Items), pd.More, pd.Oldest)
	}
	if pd.Items[0].TxID != oldest || pd.Items[0].Kind != assets.PendingPoolRetirement || pd.Items[0].Target != "pool2" {
		t.Errorf("first: %+v", pd.Items[0])
	}
	for _, it := range pd.Items {
		if it.TxID == undated {
			t.Error("an undated record comes last, beyond the bound here")
		}
	}
	if len(pd.Damaged) != 1 || pd.Damaged[0] != strings.Repeat("e", 64) {
		t.Errorf("damaged: %v", pd.Damaged)
	}
}

// What the caller reads of mail and of the workspace is carried as it is.
func TestMailAndWorkspaceAreCarried(t *testing.T) {
	st := newStore(t)
	m := &Mail{Requests: 1, Decisions: 2, Unread: 3, OutboxWaiting: 4, OutboxSoonest: t0}
	w := &Workspace{Where: "/x", Kind: "directory", Policy: "standard", Slots: 2, Recovery: true}
	o := run(t, &counting{Store: st}, nil, Options{Mail: m, Workspace: w})
	if o.Mail != m || o.Workspace != w || o.Worst != pool.KesOK || len(o.Pools) != 0 {
		t.Errorf("%+v", o)
	}
}

// A store that cannot list is refused, and a failing listing or read is the error.
func TestReadErrors(t *testing.T) {
	if _, err := (Reader{}).Read(context.Background()); !errors.Is(err, ErrNoLister) {
		t.Error(err)
	}
	if _, err := (Status{Reader: Reader{Store: &counting{Store: newStore(t)}}}).Run(context.Background(), Options{}); err == nil {
		t.Error("no clock")
	}
	if g, why := LocalGenesis(context.Background(), fixedGenesis{err: errors.New("bad file")}); g != nil || !strings.Contains(why, "bad file") {
		t.Errorf("%v %q", g, why)
	}
}
