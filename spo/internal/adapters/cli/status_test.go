package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/overview"
	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/test/multiparty/partyrig"
)

// statusGenesis puts the start of KES period 100 at partyT0: periods of a day.
type statusGenesis struct{}

func (statusGenesis) Genesis(context.Context) (chain.Genesis, error) {
	return chain.Genesis{SystemStart: partyT0.Add(-100 * 24 * time.Hour), SlotLength: time.Second, SlotsPerKESPeriod: 86400, MaxKESEvolutions: 62}, nil
}

// withKes gives the fixture's Env the genesis values above, and a slot table.
func withKes(f *pfix) {
	f.edit = func(env *Env, _ *PartyKit) { env.Genesis = statusGenesis{} }
}

func statusDeps(f *pfix, term Terminal) Deps {
	d := f.deps(term)
	d.Sealed.Describe = func(string) (WorkspaceInfo, error) {
		return WorkspaceInfo{Policy: "standard", Slots: []Slot{{Kind: "passphrase"}, {Kind: "recovery"}}}, nil
	}
	return d
}

func runStatus(f *pfix, term Terminal, args ...string) (string, error) {
	f.t.Helper()
	f.out.Reset()
	f.err.Reset()
	root := NewRoot(statusDeps(f, term))
	root.SetArgs(append([]string{"-C", f.dir, "status"}, args...))
	err := root.ExecuteContext(context.Background())
	return f.out.String(), err
}

func putAll(t *testing.T, st ports.NamedStore, recs map[ports.NamedRef][]byte) {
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

// statusPool stores a pool whose key n has `left` whole KES periods (days) to live
// at partyT0, as 04c and 04d leave the records.
func statusPool(t *testing.T, st ports.NamedStore, name string, n, left int) {
	t.Helper()
	start := uint64(100 + left - 62)
	e := pool.KesExpiry{LatestKESFileIndex: n, CurrentKESPeriod: start, ExpireKESPeriod: start + 62, ExpireKESDate: partyT0.Add(time.Duration(left) * 24 * time.Hour)}
	putAll(t, st, map[ports.NamedRef][]byte{
		{Name: name, Kind: ports.NodeVKey}:       []byte("vkey"),
		{Name: name, Kind: ports.KesExpire}:      e.JSON(),
		{Name: name, Kind: ports.KesCounter}:     pool.FormatCounter(n),
		{Name: name, Kind: ports.KesCounterNext}: pool.FormatCounter(n + 1),
		{Name: name, Kind: ports.NodeCounter}:    pool.IssueCounter{Next: uint64(n + 3)}.Envelope(),
	})
}

// A pool whose key a KES agent holds is told to rotate there: in words, in the JSON
// shape and in the command an interactive driver opens.
//
// spec: SPO-Xcustody-OUT-014
func TestStatusOfAKeyHeldElsewhere(t *testing.T) {
	f := newPfix(t)
	withKes(f)
	statusPool(t, f.st, "hurry", 2, 2)
	putAll(t, f.st, map[ports.NamedRef][]byte{{Name: "hurry", Kind: ports.KesVKey, Num: 2}: pool.KesVKeyEnvelope(make([]byte, 32))})
	out, err := runStatus(f, f.term())
	if err != nil {
		t.Fatal(err)
	}
	wantText(t, "text", out, "pool hurry URGENT: key 002 (held elsewhere), periods 40 to 102", "make the next key where this one is held (kes-agent-control gen-staged-key); next: spo pool opcert issue hurry --kes-vkey-file FILE --out FILE")
	if strings.Contains(out, "kes generate") {
		t.Errorf("a key of the workspace is suggested:\n%s", out)
	}
	js, err := runStatus(f, f.term(), "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var j statusJSON
	if err := json.Unmarshal([]byte(js), &j); err != nil {
		t.Fatal(err)
	}
	if p := j.Pools[0]; !p.KeyElsewhere || strings.Join(p.Next, " ") != "pool opcert issue hurry --kes-vkey-file FILE --out FILE" {
		t.Errorf("%+v", p)
	}
	g := glanceOf(overview.Overview{Pools: []overview.Pool{{Name: "hurry", Next: overview.StepElsewhere}}}, partyT0)
	if n := g.Pools[0].Next; strings.Join(n.Path, " ") != "pool opcert issue" || strings.Join(n.Args, " ") != "hurry" {
		t.Errorf("%+v", n)
	}
}

func statusPending(t *testing.T, st ports.NamedStore, id string, p assets.Pending) {
	t.Helper()
	b, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	putAll(t, st, map[ports.NamedRef][]byte{{Name: id, Kind: ports.PendingUpdate}: b})
}

// tree is every file of a directory with its size and time: what a command that
// writes nothing leaves as it was.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		m[p] = fmt.Sprint(fi.Size(), fi.ModTime().UnixNano())
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

// The overview leads with what needs attention and then shows each section, in
// words and in its JSON shape; it writes nothing.
//
// spec: SPO-Xcustody-IF-017, SPO-Xcustody-OUT-012, SPO-Xcustody-MODE-006
func TestStatusSaysWhatNeedsAttention(t *testing.T) {
	f := newPfix(t)
	withKes(f)
	statusPool(t, f.st, "fine", 4, 40)
	statusPool(t, f.st, "hurry", 2, 2)
	id := strings.Repeat("ab", 32)
	statusPending(t, f.st, id, assets.Pending{Kind: assets.PendingPoolRegistration, TxID: id, Pool: "fine", Date: partyT0.Add(-time.Hour).Format(time.RFC3339Nano)})
	if err := f.st.Update(context.Background(), func(w ports.NamedWriter) error {
		return appmail.Add(w, mail.Entry{ID: party.MessageID{1}, From: party.Fingerprint{2}, Type: party.TypeNote, SentAt: partyT0, ReceivedAt: partyT0, Text: "hello"})
	}); err != nil {
		t.Fatal(err)
	}
	before := tree(t, f.dir)
	out, err := runStatus(f, f.term())
	if err != nil {
		t.Fatalf("%v\n%s%s", err, out, f.err.String())
	}
	wantText(t, "text", out,
		"Needs attention:\n  pool hurry URGENT: key 002, periods 40 to 102 (now 100), expires ", ", 2 days left; next: spo pool kes generate hurry",
		"1 transaction waits for confirmation, the oldest recorded ", "; next: spo tx settle",
		"Pools (soon within 14 days, urgent within 3):", "  fine   ok       key 004, periods 78 to 140 (now 100)", "40 days left", "next certificate counter 7",
		"Waiting for confirmation: 1\n  pool registration "+id+"  fine, since ",
		fmt.Sprintf("  %-16s 1\n", "unread"), fmt.Sprintf("  %-16s 0\n", "outbox waiting"), fmt.Sprintf("  %-16s 0 signing, 0 other\n", "decisions"),
		fmt.Sprintf("  %-16s standard, 2 slots, a recovery slot\n", "unlock"), fmt.Sprintf("  %-16s not recorded; no checkpoint key\n", "checkpoint"))
	if strings.Index(out, "Needs attention") > strings.Index(out, "Pools (") {
		t.Error("the attention section does not come first")
	}
	if strings.Contains(out, "pool fine OK") || strings.Contains(out, "hello") {
		t.Errorf("an ok pool or a message's text is in the attention section:\n%s", out)
	}
	js, err := runStatus(f, f.term(), "--format", "json")
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(js), &top); err != nil {
		t.Fatalf("%v\n%s", err, js)
	}
	var keys []string
	for k := range top {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if strings.Join(keys, " ") != "at attention mail pending pools thresholds version workspace worst" {
		t.Errorf("the top-level keys are %v", keys)
	}
	var j statusJSON
	if err := json.Unmarshal([]byte(js), &j); err != nil {
		t.Fatal(err)
	}
	if j.Version != 1 || j.Worst != "urgent" || j.Thresholds != (thresholdsJSON{14, 3}) || len(j.Pools) != 2 || j.At != partyT0.UTC().Format(time.RFC3339) {
		t.Fatalf("%+v", j)
	}
	h := j.Pools[1]
	if h.Name != "hurry" || h.Severity != "urgent" || *h.Key != 2 || *h.ExpirePeriod != 102 || *h.DaysLeft != 2 || h.ExpirySource != "genesis" ||
		*h.ExpiresAt != partyT0.Add(48*time.Hour).UTC().Format(time.RFC3339) || *h.NextCertCounter != 5 || h.NextKey != 3 || h.WaitingKey != nil ||
		strings.Join(h.Next, " ") != "pool kes generate hurry" {
		t.Errorf("hurry: %+v", h)
	}
	if j.Pending.Count != 1 || j.Pending.Items[0].TxID != id || j.Pending.Items[0].Kind != assets.PendingPoolRegistration || !j.Mail.Read || j.Mail.Unread != 1 {
		t.Errorf("pending and mail: %+v %+v", j.Pending, j.Mail)
	}
	if j.Workspace == nil || j.Workspace.Kind != "directory" || j.Workspace.Policy != "standard" || !j.Workspace.Recovery || j.Workspace.Slots != 2 || j.Workspace.Checkpoint != nil {
		t.Errorf("workspace: %+v", j.Workspace)
	}
	if len(j.Attention) != 2 || j.Attention[0].Kind != "pool" || j.Attention[1].Kind != "pending" {
		t.Errorf("attention: %+v", j.Attention)
	}
	if after := tree(t, f.dir); !maps(before, after) {
		t.Error("status changed the workspace directory")
	}
}

func maps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// --check exits with the worst severity: 0, 30 for soon, 31 for urgent, expired and
// unknown; --pool narrows it.
//
// spec: SPO-Xcustody-IF-018
func TestStatusCheckExitCodes(t *testing.T) {
	f := newPfix(t)
	withKes(f)
	out, err := runStatus(f, f.term(), "--check")
	if err != nil || !strings.Contains(out, "Nothing needs attention.") || !strings.Contains(out, "Pools (soon within 14 days, urgent within 3):\n  none") {
		t.Fatalf("an empty workspace: %v\n%s", err, out)
	}
	statusPool(t, f.st, "fine", 1, 30)
	if _, err := runStatus(f, f.term(), "--check"); ExitCode(err) != 0 {
		t.Errorf("ok: %v", err)
	}
	statusPool(t, f.st, "soonish", 1, 10)
	if _, err := runStatus(f, f.term(), "--check"); ExitCode(err) != ExitStatusSoon || !strings.Contains(err.Error(), "soonish") {
		t.Errorf("soon: %d %v", ExitCode(err), err)
	}
	// the same without --check succeeds: the severity is in the output only
	if _, err := runStatus(f, f.term()); err != nil {
		t.Errorf("without --check: %v", err)
	}
	if _, err := runStatus(f, f.term(), "--check", "--pool", "fine"); ExitCode(err) != 0 {
		t.Errorf("--pool fine: %v", err)
	}
	if _, err := runStatus(f, f.term(), "--check", "--pool", "nope"); ExitCode(err) != 1 || !strings.Contains(err.Error(), "no pool of that name") {
		t.Errorf("--pool nope: %v", err)
	}
	for name, left := range map[string]int{"urgent": 1, "expired": -3} {
		g := newPfix(t)
		withKes(g)
		statusPool(t, g.st, "p", 1, left)
		if _, err := runStatus(g, g.term(), "--check"); ExitCode(err) != ExitStatusAttention || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %d %v", name, ExitCode(err), err)
		}
	}
	// a pool with no expiry record is unknown, which is never ok
	g := newPfix(t)
	withKes(g)
	putAll(t, g.st, map[ports.NamedRef][]byte{{Name: "bare", Kind: ports.NodeVKey}: []byte("vkey")})
	out, err = runStatus(g, g.term(), "--check")
	if ExitCode(err) != ExitStatusAttention || !strings.Contains(out, "pool bare UNKNOWN: no KES expiry record") {
		t.Errorf("unknown: %d %v\n%s", ExitCode(err), err, out)
	}
	// thresholds move the boundary: 30 days left is soon with --soon-days 31
	if _, err := runStatus(f, f.term(), "--check", "--pool", "fine", "--soon-days", "31", "--urgent-days", "5"); ExitCode(err) != ExitStatusSoon {
		t.Errorf("--soon-days 31: %v", err)
	}
}

// Thresholds and the format are checked before the workspace is opened: nothing is
// asked.
//
// spec: SPO-Xcustody-IF-019
func TestStatusRefusesBadThresholds(t *testing.T) {
	f := newPfix(t)
	for _, args := range [][]string{
		{"--soon-days", "3", "--urgent-days", "3"}, {"--soon-days", "3", "--urgent-days", "7"}, {"--urgent-days", "0"},
		{"--soon-days", "-1"}, {"--soon-days", "4000"}, {"--format", "yaml"},
	} {
		_, err := runStatus(f, forbid{t}, args...)
		if err == nil || ExitCode(err) != 1 || (!errors.Is(err, pool.ErrThresholds) && !strings.Contains(err.Error(), "--format")) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// What a file or a peer chose is shown escaped, in text and JSON, and no message
// text, key or address is printed.
//
// spec: SPO-Xcustody-SEC-006
func TestStatusShowsHostileTextEscaped(t *testing.T) {
	f := newPfix(t)
	withKes(f)
	evil := "\x1b]0;owned\x07‮pool\x1b[2J"
	id := strings.Repeat("cd", 32)
	statusPending(t, f.st, id, assets.Pending{Kind: assets.PendingAsset, TxID: "\x1b[31m" + id, Record: evil, Action: "\x1b[1mmint 5"})
	statusPool(t, f.st, "p", 1, 20)
	putAll(t, f.st, map[ports.NamedRef][]byte{{Name: "p", Kind: ports.KesExpire}: []byte(`{"latestKESfileindex":"001","currentKESperiod":"x` + "\x1b[2J" + `"}`)})
	if err := f.st.Update(context.Background(), func(w ports.NamedWriter) error {
		return appmail.Add(w, mail.Entry{ID: party.MessageID{9}, From: party.Fingerprint{2}, Type: party.TypeNote, SentAt: partyT0, ReceivedAt: partyT0, Text: "secret plan \x1b[2J"})
	}); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"text", "json"} {
		out, err := runStatus(f, f.term(), "--format", format)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if strings.ContainsAny(out, "\x1b\x07‮") || strings.Contains(out, "secret plan") || strings.Contains(out, "vkey") {
			t.Errorf("%s: unescaped or private text:\n%q", format, out)
		}
		if format == "text" && !strings.Contains(out, `\u{1b}]0;owned\u{7}\u{202e}pool`) {
			t.Errorf("the hostile name is not shown escaped:\n%s", out)
		}
		if format == "json" {
			var j statusJSON
			if err := json.Unmarshal([]byte(out), &j); err != nil {
				t.Fatal(err)
			}
			it := j.Pending.Items[0]
			if it.Target != shown(evil) || strings.ContainsAny(it.Target+it.TxID+it.Action, "\x1b\x07‮") || j.Pools[0].Severity != "unknown" {
				t.Errorf("json: %+v %+v", it, j.Pools)
			}
		}
	}
}

// While the lists are open, the view carries the glance: the KES rows with their
// severity and next step, the pending count. What was read is kept until a command
// has had the handle.
//
// spec: SPO-Xcustody-OUT-013
func TestTheDeskCarriesTheGlance(t *testing.T) {
	clock := partyrig.NewClock(partyT0)
	w := partyrig.New(t, "bob", clock, partyrig.NewChain(clock.Now()))
	f := newPfixOf(t, w)
	withKes(f)
	statusPool(t, f.st, "hurry", 2, 2)
	statusPool(t, f.st, "fine", 5, 50)
	putAll(t, f.st, map[ports.NamedRef][]byte{{Name: "fine", Kind: ports.KesCounter}: pool.FormatCounter(6)}) // key 006 waits for its certificate
	shared := NewShared()
	d := statusDeps(f, f.term())
	d.Shared = shared
	ctx, cancel := context.WithCancel(context.Background())
	root := NewRoot(d)
	root.SetArgs([]string{"-C", f.dir, "desk"})
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	defer func() { cancel(); <-done }()
	awaitText(t, f, "The lists are open")
	v, err := shared.View(context.Background())
	if err != nil || v.Glance == nil {
		t.Fatalf("%v %+v", err, v.Glance)
	}
	g := v.Glance
	if g.Worst != uidesk.SeverityUrgent || len(g.Pools) != 2 || g.Pending != 0 || g.Settle != nil || strings.Join(g.Status.Path, " ") != "status" {
		t.Fatalf("%+v", g)
	}
	byName := map[string]uidesk.PoolGlance{}
	for _, p := range g.Pools {
		byName[p.Name] = p
	}
	h, fi := byName["hurry"], byName["fine"]
	if h.Severity != uidesk.SeverityUrgent || h.Key != 2 || h.DaysLeft != 2 || h.Stored || !h.ExpiresAt.Equal(partyT0.Add(48*time.Hour)) ||
		strings.Join(h.Next.Path, " ") != "pool kes generate" || strings.Join(h.Next.Args, " ") != "hurry" {
		t.Errorf("hurry: %+v", h)
	}
	if fi.Severity != uidesk.SeverityOK || strings.Join(fi.Next.Path, " ") != "pool opcert issue" {
		t.Errorf("fine: %+v %+v", fi, fi.Next)
	}
	// a pending record written by another program is not read again at once
	id := strings.Repeat("ef", 32)
	statusPending(t, f.st, id, assets.Pending{Kind: assets.PendingPoolRetirement, TxID: id, Pool: "fine"})
	clock.Advance(time.Minute)
	if v, _ := shared.View(context.Background()); v.Glance == nil || v.Glance.Pending != 0 {
		t.Errorf("read again before anybody had the handle: %+v", v.Glance)
	}
	// a command beside the session has the handle: the next view reads again
	d2 := statusDeps(f, f.term())
	d2.Shared = shared
	r2 := NewRoot(d2)
	r2.SetArgs([]string{"-C", f.dir, "list"})
	if err := r2.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	v, _ = shared.View(context.Background())
	if v.Glance == nil || v.Glance.Pending != 1 || v.Glance.Settle == nil || strings.Join(v.Glance.Settle.Path, " ") != "tx settle" {
		t.Errorf("after a command: %+v", v.Glance)
	}
	// the severity is judged at the time of each view
	clock.Advance(2 * 24 * time.Hour)
	if v, _ := shared.View(context.Background()); v.Glance == nil || v.Glance.Worst != uidesk.SeverityExpired {
		t.Errorf("two days later: %+v", v.Glance)
	}
}
