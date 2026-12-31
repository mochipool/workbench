package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/checkpointkey"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/app/overview"
	"github.com/mochipool/workbench/spo/internal/domain/assets"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/workflow"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// spo status: the operator's overview (app/overview). It reads what the workspace
// holds, asks no chain and no provider, and writes nothing.

type statusFlags struct {
	format       string
	check        bool
	soon, urgent int
	pools        []string
	chain        chainFlags
}

const statusLong = `What needs attention first, then the whole overview of this workspace:

  pools      the KES key each pool's newest operational certificate names, the
             period it expires in and when that is, the days left, and the next
             certificate counter; a KES key that was generated and has no
             certificate yet. Each pool is ok, soon (within --soon-days),
             urgent (within --urgent-days), expired, or unknown when the
             workspace cannot say (no expiry record, or one that cannot be read):
             unknown is never ok.
  waiting    the transactions whose confirmation applies a record (an asset mint
             or burn, a pool registration or retirement): spo tx settle
  mail       signing requests and other decisions that wait, unread messages,
             what waits in the outbox and when the first of it expires
  workspace  where it is and how it is held, the unlock policy and slots, and the
             signed checkpoint of its location, if it has one

The expiry is placed in time from the stored expiry period and the network's
genesis values, which are built in for the public networks (--shelley-genesis
for a private one); without them the date the record holds is used and said to
be stored. It asks no chain and no provider and changes nothing.

--check makes the exit status the worst severity of the pools: 0 ok (or no pool),
30 soon, 31 urgent, expired or unknown; 1 is any other failure. With
--passphrase-fd it needs no terminal, for a scheduled job.`

// spec: SPO-Xcustody-IF-017, SPO-Xcustody-IF-018, SPO-Xcustody-IF-019, SPO-Xcustody-MODE-006
func (a *app) statusCommand() *cobra.Command {
	f := statusFlags{format: "text", soon: pool.DefaultSoonDays, urgent: pool.DefaultUrgentDays}
	cmd := &cobra.Command{
		Use:   "status [--check] [--format text|json] [--pool NAME]... [--soon-days N] [--urgent-days N]",
		Short: "What needs attention: KES keys that expire, transactions that wait for confirmation, mail that waits",
		Long:  statusLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if f.format != "text" && f.format != "json" {
				return fmt.Errorf("--format is text or json, not %q", f.format)
			}
			th, err := pool.KesThresholdsInDays(f.soon, f.urgent)
			if err != nil {
				return fmt.Errorf("--soon-days %d and --urgent-days %d: %w", f.soon, f.urgent, err)
			}
			// No chain is asked whatever the mode: the Env is the offline one, whose
			// genesis values are built in or a file, and no provider token is read.
			f.chain.offline = true
			show := func(ov overview.Overview, mailErr, err error) error {
				if err != nil {
					return err
				}
				if f.format == "json" {
					err = printStatusJSON(a.d.Out, ov, mailErr)
				} else {
					printStatus(a.d.Out, ov, mailErr)
				}
				if err != nil || !f.check {
					return err
				}
				return statusExit(ov)
			}
			return a.party(cmd, &f.chain, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				ov, mailErr, err := r.overview(ctx, th, f.pools, true)
				return show(ov, mailErr, err)
			})
		},
	}
	fl := cmd.Flags()
	fl.BoolVar(&f.check, "check", false, "exit 30 when the worst pool is soon, 31 when it is urgent, expired or unknown, 0 otherwise")
	fl.StringVar(&f.format, "format", f.format, "text, or json (a stable shape, docs/reference/spo-cli.md)")
	fl.StringArrayVar(&f.pools, "pool", nil, "only this pool (repeat for more); a pool the workspace does not hold is an error")
	fl.IntVar(&f.soon, "soon-days", f.soon, "a key with this many days left or fewer is soon")
	fl.IntVar(&f.urgent, "urgent-days", f.urgent, "a key with this many days left or fewer is urgent (fewer than --soon-days)")
	fl.StringVar(&f.chain.shelley, "shelley-genesis", "", "path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)")
	fl.StringVar(&f.chain.byron, "byron-genesis", "", "path of a Byron genesis file, for a private network")
	fl.Uint64Var(&f.chain.byronEpochs, "byron-to-shelley-epochs", 0, "Byron epochs before the hard fork (default: the network's preset)")
	return cmd
}

// overview reads the overview of the open workspace and what it says of itself;
// withMail adds the counts of the mail lists, whose error is returned apart, because
// the rest stands without them.
func (r *partyRun) overview(ctx context.Context, th pool.KesThresholds, pools []string, withMail bool) (overview.Overview, error, error) {
	lister, ok := r.s.Store.(ports.SourceLister)
	if !ok {
		return overview.Overview{}, nil, overview.ErrNoLister
	}
	st := overview.Status{Reader: overview.Reader{Store: r.s.Store, Lister: lister}, Clock: r.env.Clock}
	if r.env.Has(CapGenesis) {
		st.Genesis = r.env.Genesis
	}
	opts := overview.Options{Thresholds: th, Pools: pools}
	var mailErr error
	opts.Workspace = r.a.statusWorkspace(ctx, r.s)
	if withMail {
		opts.Mail, mailErr = r.mailCounts(ctx)
	}
	ov, err := st.Run(ctx, opts)
	if err == nil && ov.GenesisWhy != "" && !r.env.Has(CapGenesis) {
		ov.GenesisWhy = r.env.Reason(CapGenesis)
	}
	return ov, mailErr, err
}

// mailCounts are the counts of the mail lists, read as spo inbox and spo outbox
// read them, and marking nothing.
func (r *partyRun) mailCounts(ctx context.Context) (*overview.Mail, error) {
	node := r.node()
	now := r.env.Clock.Now()
	reqs, err := multisig.Signer{Node: node}.Pending(ctx)
	if err != nil {
		return nil, err
	}
	m := &overview.Mail{Requests: len(reqs)}
	rots, err := node.PendingRotations(ctx)
	if err != nil {
		return nil, err
	}
	asks, err := node.ProofRequests(ctx)
	if err != nil {
		return nil, err
	}
	offers, err := node.ProofOffers(ctx)
	if err != nil {
		return nil, err
	}
	wants, _, err := node.Renewals(ctx)
	if err != nil {
		return nil, err
	}
	m.Decisions = len(rots) + len(asks) + len(offers) + len(wants)
	es, err := r.entries(ctx)
	if err != nil {
		return nil, err
	}
	listed := map[party.MessageID]bool{}
	for _, q := range reqs {
		listed[q.ID] = true
	}
	for _, e := range es {
		if !e.Read && !listed[e.ID] {
			m.Unread++
		}
	}
	items, err := node.Outbox().Look(ctx)
	if err != nil {
		return nil, err
	}
	for _, it := range items {
		if it.State(now).Done() {
			continue
		}
		m.OutboxWaiting++
		if exp := time.Unix(it.Expires, 0); m.OutboxSoonest.IsZero() || exp.Before(m.OutboxSoonest) {
			m.OutboxSoonest = exp
		}
	}
	return m, nil
}

// statusWorkspace is what the workspace says of itself: where it is, how this
// command holds it, its slot table (read from the file, keyless), the checkpoint its
// place keeps and whether a checkpoint key is enrolled.
func (a *app) statusWorkspace(ctx context.Context, s *session) *overview.Workspace {
	w := &overview.Workspace{Kind: "directory", Access: "on this computer"}
	var bad []string
	switch {
	case a.inLayout():
		w.Kind, w.Access, w.Where = "layout", "read-only", a.workspace
	case a.place != nil:
		w.Where = a.place.String()
		if _, here := a.place.OnThisComputer(); !here {
			w.Kind, w.Access = "location", "kept at a location, opened here"
		}
	default:
		w.Where = a.workspace
	}
	if abs, err := filepath.Abs(w.Where); err == nil && w.Kind != "location" {
		w.Where = abs
	}
	if info, err := a.workspaceInfo(); err != nil {
		bad = append(bad, "the slot table: "+err.Error())
	} else {
		w.Policy, w.Slots = info.Policy, len(info.Slots)
		for _, sl := range info.Slots {
			if sl.Kind == "recovery" || slices.Contains(sl.Factors, "recovery") {
				w.Recovery = true
			}
		}
	}
	if cs, ok := a.state.(CheckpointedState); ok {
		if c := cs.Checkpoint(); c != nil {
			w.Checkpoint = c.Time
		}
	}
	if rec, err := (checkpointkey.StoreRecords{Store: s.Store}).Load(ctx); err != nil {
		bad = append(bad, err.Error())
	} else {
		w.CheckpointKey = rec != nil
	}
	w.Unread = strings.Join(bad, "; ")
	return w
}

// statusExit is the exit status of --check.
//
// spec: SPO-Xcustody-IF-018
func statusExit(ov overview.Overview) error {
	var names []string
	for _, p := range ov.Pools {
		if p.Severity == ov.Worst {
			names = append(names, shown(p.Name))
		}
	}
	switch ov.Worst {
	case pool.KesOK:
		return nil
	case pool.KesSoon:
		return exitErr(ExitStatusSoon, "a KES key expires soon: %s", strings.Join(names, ", "))
	}
	return exitErr(ExitStatusAttention, "a KES key needs attention now (%s): %s", ov.Worst, strings.Join(names, ", "))
}

// nextPath is the command that moves a pool's rotation on, without the pool.
func nextPath(p overview.Pool) []string {
	if p.Next == overview.StepGenerate {
		return []string{"pool", "kes", "generate"}
	}
	return []string{"pool", "opcert", "issue"}
}

// nextStep is that command as words after spo. For a key held elsewhere the files
// are the operator's to name.
func nextStep(p overview.Pool) []string {
	w := append(nextPath(p), p.Name)
	if p.Next == overview.StepElsewhere {
		w = append(w, "--kes-vkey-file", "FILE", "--out", "FILE")
	}
	return w
}

// makeKeyElsewhere is what an operator does before nextStep when a KES agent holds
// the key.
const makeKeyElsewhere = "make the next key where this one is held (kes-agent-control gen-staged-key)"

func daysText(left time.Duration) string {
	if left <= 0 {
		if n := int(-left / (24 * time.Hour)); n > 0 {
			return "EXPIRED " + nOf(n, "day", "days") + " ago"
		}
		return "EXPIRED less than a day ago"
	}
	return nOf(pool.DaysLeft(left), "day", "days") + " left"
}

// keyText is what a pool's KES row says of its key.
func keyText(p overview.Pool) string {
	if p.Key == nil {
		return shown(p.Why)
	}
	s := fmt.Sprintf("key %03d", *p.Key)
	if p.KeyElsewhere {
		s += " (held elsewhere)"
	}
	s += fmt.Sprintf(", periods %d to %d", *p.StartPeriod, *p.ExpirePeriod)
	if p.CurrentPeriod != nil {
		s += fmt.Sprintf(" (now %d)", *p.CurrentPeriod)
	}
	if p.ExpiresAt.IsZero() {
		return s + ": " + shown(p.Why)
	}
	s += ", expires " + mail.Clock(p.ExpiresAt) + ", " + daysText(p.Left)
	if p.Source == overview.FromStored {
		s += " (the stored date: it can be up to one KES period late)"
	}
	if p.Why != "" {
		s += "; " + shown(p.Why)
	}
	return s
}

func pendingKindText(p overview.PendingFacts) string {
	switch p.Kind {
	case assets.PendingPoolRegistration:
		return "pool registration"
	case assets.PendingPoolRetirement:
		return "pool retirement"
	}
	return "asset " + shown(strings.Fields(p.Action + " update")[0])
}

func nOf(n int, one, many string) string { // "1 day", "2 days"
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// attention is what needs a look, worst first: the pools that are not ok, the
// transactions that wait, the decisions that wait.
func attention(ov overview.Overview) []attentionJSON {
	var out []attentionJSON
	for _, rank := range []pool.KesSeverity{pool.KesExpired, pool.KesUnknown, pool.KesUrgent, pool.KesSoon} {
		for _, p := range ov.Pools {
			if p.Severity != rank {
				continue
			}
			text := keyText(p)
			if p.Next == overview.StepElsewhere {
				text += "; " + makeKeyElsewhere
			}
			out = append(out, attentionJSON{Kind: "pool", Name: shown(p.Name), Severity: string(p.Severity), Text: text, Command: shownWords(nextStep(p))})
		}
	}
	if n := ov.Pending.Count; n > 0 {
		t := nOf(n, "transaction waits", "transactions wait") + " for confirmation"
		if !ov.Pending.Oldest.IsZero() {
			t += ", the oldest recorded " + mail.Clock(ov.Pending.Oldest)
		}
		out = append(out, attentionJSON{Kind: "pending", Text: t, Command: []string{"tx", "settle"}})
	}
	if n := len(ov.Pending.Damaged); n > 0 {
		out = append(out, attentionJSON{Kind: "pending", Text: nOf(n, "pending record cannot be read", "pending records cannot be read") + ": " + shown(strings.Join(ov.Pending.Damaged, ", "))})
	}
	if m := ov.Mail; m != nil && m.Requests+m.Decisions > 0 {
		out = append(out, attentionJSON{Kind: "mail", Text: nOf(m.Requests, "signing request", "signing requests") + " and " + nOf(m.Decisions, "other decision", "other decisions") + " wait for you", Command: []string{"inbox"}})
	}
	return out
}

func shownWords(w []string) []string {
	out := make([]string, len(w))
	for i, x := range w {
		out[i] = shown(x)
	}
	return out
}

// printStatus is the summary for a person: what needs attention, then the sections.
//
// spec: SPO-Xcustody-OUT-012, SPO-Xcustody-SEC-006
func printStatus(w io.Writer, ov overview.Overview, mailErr error) {
	att := attention(ov)
	if len(att) == 0 {
		fmt.Fprintln(w, "Nothing needs attention.")
	} else {
		fmt.Fprintln(w, "Needs attention:")
		for _, x := range att {
			line := "  " + x.Text
			if x.Kind == "pool" {
				line = fmt.Sprintf("  pool %s %s: %s", x.Name, strings.ToUpper(x.Severity), x.Text)
			}
			if len(x.Command) > 0 {
				line += "; next: spo " + strings.Join(x.Command, " ")
			}
			fmt.Fprintln(w, line)
		}
	}
	soon, urgent := ov.Thresholds.Days()
	fmt.Fprintf(w, "\nPools (soon within %d days, urgent within %d):\n", soon, urgent)
	if len(ov.Pools) == 0 {
		fmt.Fprintln(w, "  none")
	}
	width := 0
	for _, p := range ov.Pools {
		width = max(width, len([]rune(shown(p.Name))))
	}
	for _, p := range ov.Pools {
		fmt.Fprintf(w, "  %-*s  %-7s  %s\n", width, shown(p.Name), p.Severity, keyText(p))
		var more []string
		if p.Waiting != nil {
			more = append(more, fmt.Sprintf("KES key %03d waits for its certificate", *p.Waiting))
		}
		if p.NextCertCounter != nil {
			more = append(more, fmt.Sprintf("next certificate counter %d", *p.NextCertCounter))
		}
		if p.CertCounter != nil {
			more = append(more, fmt.Sprintf("the certificate in use has counter %d", *p.CertCounter))
		}
		if len(more) > 0 {
			fmt.Fprintf(w, "  %-*s  %-7s  %s\n", width, "", "", strings.Join(more, "; "))
		}
	}
	if ov.GenesisWhy != "" && len(ov.Pools) > 0 {
		fmt.Fprintf(w, "  (no genesis values here: %s)\n", shown(ov.GenesisWhy))
	}
	pd := ov.Pending
	fmt.Fprintf(w, "\nWaiting for confirmation: %d\n", pd.Count)
	for _, it := range pd.Items {
		since := "when not recorded"
		if !it.Since.IsZero() {
			since = "since " + mail.Clock(it.Since)
		}
		q := ""
		if it.Queued {
			q = ", queued in a transfer file"
		}
		fmt.Fprintf(w, "  %-17s %s  %s, %s%s\n", pendingKindText(it), shown(it.TxID), shown(it.Target), since, q)
	}
	if pd.More > 0 {
		fmt.Fprintf(w, "  and %d more\n", pd.More)
	}
	fmt.Fprintln(w, "\nMail:")
	switch m := ov.Mail; {
	case mailErr != nil:
		fmt.Fprintf(w, "  cannot be read: %s\n", shown(mailErr.Error()))
	case m != nil:
		fmt.Fprintf(w, "  %-16s %d signing, %d other\n", "decisions", m.Requests, m.Decisions)
		fmt.Fprintf(w, "  %-16s %d\n", "unread", m.Unread)
		out := fmt.Sprint(m.OutboxWaiting)
		if !m.OutboxSoonest.IsZero() {
			out += ", the first expires " + mail.Clock(m.OutboxSoonest)
		}
		fmt.Fprintf(w, "  %-16s %s\n", "outbox waiting", out)
	}
	if ws := ov.Workspace; ws != nil {
		fmt.Fprintln(w, "\nWorkspace:")
		kind := map[string]string{"directory": "a directory", "location": "a location", "layout": "a sealed layout"}[ws.Kind]
		fmt.Fprintf(w, "  %-16s %s (%s, %s)\n", "where", shown(ws.Where), kind, ws.Access)
		if ws.Policy != "" {
			rec := "no recovery slot"
			if ws.Recovery {
				rec = "a recovery slot"
			}
			fmt.Fprintf(w, "  %-16s %s, %s, %s\n", "unlock", shown(ws.Policy), nOf(ws.Slots, "slot", "slots"), rec)
		}
		cp := "not recorded"
		if !ws.Checkpoint.IsZero() {
			cp = "signed " + mail.Clock(ws.Checkpoint)
		}
		key := "no checkpoint key"
		if ws.CheckpointKey {
			key = "a checkpoint key is enrolled"
		}
		fmt.Fprintf(w, "  %-16s %s; %s\n", "checkpoint", cp, key)
		if ws.Unread != "" {
			fmt.Fprintf(w, "  %-16s %s\n", "not read", shown(ws.Unread))
		}
	}
}

// ---- --format json -------------------------------------------------------------------

// statusVersion is the version of the JSON shape; a change that is not an addition
// raises it.
const statusVersion = 1

type statusJSON struct {
	Version    int             `json:"version"`
	At         string          `json:"at"`
	Worst      string          `json:"worst"`
	Thresholds thresholdsJSON  `json:"thresholds"`
	Attention  []attentionJSON `json:"attention"`
	Pools      []poolJSON      `json:"pools"`
	// GenesisNote says why no expiry was placed in time with genesis values.
	GenesisNote string         `json:"genesisNote,omitempty"`
	Pending     pendingJSON    `json:"pending"`
	Mail        mailJSON       `json:"mail"`
	Workspace   *workspaceJSON `json:"workspace"`
}

type thresholdsJSON struct {
	SoonDays   int `json:"soonDays"`
	UrgentDays int `json:"urgentDays"`
}

type attentionJSON struct {
	Kind     string   `json:"kind"` // pool, pending or mail
	Name     string   `json:"name,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Text     string   `json:"text"`
	Command  []string `json:"command,omitempty"` // words after spo
}

type poolJSON struct {
	Name            string   `json:"name"`
	Severity        string   `json:"severity"`
	Why             string   `json:"why,omitempty"`
	Key             *int     `json:"key"`
	KeyElsewhere    bool     `json:"keyElsewhere"`
	StartPeriod     *uint64  `json:"startPeriod"`
	ExpirePeriod    *uint64  `json:"expirePeriod"`
	CurrentPeriod   *uint64  `json:"currentPeriod"`
	ExpiresAt       *string  `json:"expiresAt"`
	DaysLeft        *int     `json:"daysLeft"`
	ExpirySource    string   `json:"expirySource,omitempty"` // genesis or stored
	CertCounter     *uint64  `json:"certCounter"`
	NextCertCounter *uint64  `json:"nextCertCounter"`
	WaitingKey      *int     `json:"waitingKey"`
	NextKey         int      `json:"nextKey"`
	Next            []string `json:"next"`
}

type pendingJSON struct {
	Count   int               `json:"count"`
	Oldest  *string           `json:"oldest"`
	Items   []pendingItemJSON `json:"items"`
	More    int               `json:"more"`
	Damaged []string          `json:"damaged"`
}

type pendingItemJSON struct {
	Kind       string  `json:"kind"`
	TxID       string  `json:"txid"`
	Target     string  `json:"target"`
	Action     string  `json:"action,omitempty"`
	Since      *string `json:"since"`
	Queued     bool    `json:"queued"`
	ValidUntil *uint64 `json:"validUntil"`
}

type mailJSON struct {
	Read                bool    `json:"read"`
	Error               string  `json:"error,omitempty"`
	Requests            int     `json:"requests"`
	Decisions           int     `json:"decisions"`
	Unread              int     `json:"unread"`
	OutboxWaiting       int     `json:"outboxWaiting"`
	OutboxSoonestExpiry *string `json:"outboxSoonestExpiry"`
}

type workspaceJSON struct {
	Where         string  `json:"where"`
	Kind          string  `json:"kind"`
	Access        string  `json:"access"`
	Policy        string  `json:"policy"`
	Slots         int     `json:"slots"`
	Recovery      bool    `json:"recovery"`
	Checkpoint    *string `json:"checkpoint"`
	CheckpointKey bool    `json:"checkpointKey"`
	Error         string  `json:"error,omitempty"`
}

func jsonTime(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// printStatusJSON is the overview in the shape of docs/reference/spo-cli.md.
//
// spec: SPO-Xcustody-OUT-012, SPO-Xcustody-SEC-006
func printStatusJSON(w io.Writer, ov overview.Overview, mailErr error) error {
	soon, urgent := ov.Thresholds.Days()
	j := statusJSON{Version: statusVersion, At: ov.At.UTC().Format(time.RFC3339), Worst: string(ov.Worst),
		Thresholds: thresholdsJSON{soon, urgent}, Attention: attention(ov), Pools: []poolJSON{},
		Pending: pendingJSON{Count: ov.Pending.Count, Oldest: jsonTime(ov.Pending.Oldest), Items: []pendingItemJSON{}, More: ov.Pending.More, Damaged: shownWords(ov.Pending.Damaged)}}
	if j.Attention == nil {
		j.Attention = []attentionJSON{}
	}
	if len(ov.Pools) > 0 && ov.GenesisWhy != "" {
		j.GenesisNote = shown(ov.GenesisWhy)
	}
	for _, p := range ov.Pools {
		x := poolJSON{Name: shown(p.Name), Severity: string(p.Severity), Why: shown(p.Why), Key: p.Key, KeyElsewhere: p.KeyElsewhere, StartPeriod: p.StartPeriod, ExpirePeriod: p.ExpirePeriod,
			CurrentPeriod: p.CurrentPeriod, ExpiresAt: jsonTime(p.ExpiresAt), ExpirySource: string(p.Source), CertCounter: p.CertCounter,
			NextCertCounter: p.NextCertCounter, WaitingKey: p.Waiting, NextKey: p.NextKey, Next: shownWords(nextStep(p))}
		if !p.ExpiresAt.IsZero() {
			d := pool.DaysLeft(p.Left)
			x.DaysLeft = &d
		}
		j.Pools = append(j.Pools, x)
	}
	for _, it := range ov.Pending.Items {
		j.Pending.Items = append(j.Pending.Items, pendingItemJSON{Kind: shown(it.Kind), TxID: shown(it.TxID), Target: shown(it.Target), Action: shown(it.Action),
			Since: jsonTime(it.Since), Queued: it.Queued, ValidUntil: it.ValidUntil})
	}
	if j.Pending.Damaged == nil {
		j.Pending.Damaged = []string{}
	}
	switch m := ov.Mail; {
	case mailErr != nil:
		j.Mail.Error = shown(mailErr.Error())
	case m != nil:
		j.Mail = mailJSON{Read: true, Requests: m.Requests, Decisions: m.Decisions, Unread: m.Unread, OutboxWaiting: m.OutboxWaiting, OutboxSoonestExpiry: jsonTime(m.OutboxSoonest)}
	}
	if ws := ov.Workspace; ws != nil {
		j.Workspace = &workspaceJSON{Where: shown(ws.Where), Kind: ws.Kind, Access: ws.Access, Policy: shown(ws.Policy), Slots: ws.Slots, Recovery: ws.Recovery,
			Checkpoint: jsonTime(ws.Checkpoint), CheckpointKey: ws.CheckpointKey, Error: shown(ws.Unread)}
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(j)
}

// ---- the glance of an interactive driver --------------------------------------------

// glanceMaxAge is how long the records read for a glance are kept when no command
// was lent the handle meanwhile: a computer that shares the workspace may write too.
const glanceMaxAge = 5 * time.Minute

// glanceCache keeps what a glance read, so that a view that is refreshed often
// reads the workspace again only after a command had the handle, or after
// glanceMaxAge. The severities are judged again at every view.
type glanceCache struct {
	facts   *overview.Facts
	held    map[string][]string
	genesis *chain.Genesis
	why     string
	lends   uint64
	readAt  time.Time
}

// glance is the overview's part of a view: it reads the records when the cache is
// stale and judges them at now. An error leaves the glance out of the view.
//
// spec: SPO-Xcustody-OUT-013
func (l *liveDesk) glance(ctx context.Context, sh *Shared, now time.Time) *uidesk.Glance {
	l.glanceMu.Lock()
	defer l.glanceMu.Unlock()
	c, lends := &l.glanceKept, sh.lendCount()
	if c.facts == nil || c.lends != lends || now.Sub(c.readAt) > glanceMaxAge || now.Before(c.readAt) {
		lister, ok := l.r.s.Store.(ports.SourceLister)
		if !ok {
			return nil
		}
		f, err := (overview.Reader{Store: l.r.s.Store, Lister: lister}).Read(ctx)
		if err != nil {
			return nil
		}
		if c.facts == nil { // the genesis values do not change while the desk is open
			c.genesis, c.why = l.r.a.localGenesis(ctx, l.r.o)
		}
		held, err := heldIn(ctx, l.r.s.Store, lister)
		if err != nil {
			return nil
		}
		c.facts, c.held, c.lends, c.readAt = &f, held, lends, now
	}
	ov, err := overview.Compose(overview.Input{Facts: *c.facts, Genesis: c.genesis, GenesisWhy: c.why, Now: now, Thresholds: pool.DefaultKesThresholds()})
	if err != nil {
		return nil
	}
	g := glanceOf(ov, c.readAt)
	g.Held = map[string][]string{}
	for name, held := range c.held {
		g.Held[name] = held
	}
	for _, p := range ov.Pools {
		if p.Waiting != nil {
			g.Held[p.Name] = append(slices.Clone(g.Held[p.Name]), workflow.KESWaiting)
		}
	}
	return g
}

// glanceOf is the overview as plain values for a driver.
func glanceOf(ov overview.Overview, readAt time.Time) *uidesk.Glance {
	g := &uidesk.Glance{Worst: string(ov.Worst), Pending: ov.Pending.Count, PendingOldest: ov.Pending.Oldest, Status: *command([]string{"status"}), ReadAt: readAt}
	if ov.Pending.Count > 0 {
		g.Settle = command([]string{"tx", "settle"})
	}
	for _, p := range ov.Pools {
		x := uidesk.PoolGlance{Name: safePlain(p.Name), Severity: string(p.Severity), Key: -1, ExpiresAt: p.ExpiresAt,
			Stored: p.Source == overview.FromStored, Why: safePlain(cut(p.Why, 200)), Next: command(nextPath(p), p.Name), Elsewhere: p.KeyElsewhere}
		if p.Next == overview.StepElsewhere {
			x.First = makeKeyElsewhere
		}
		if p.Key != nil {
			x.Key = *p.Key
		}
		if !p.ExpiresAt.IsZero() {
			x.DaysLeft = pool.DaysLeft(p.Left)
		}
		g.Pools = append(g.Pools, x)
	}
	return g
}

// localGenesis is the genesis values of an Env wired offline: built in, or the file
// given. It asks nobody, whatever the mode of the session.
func (a *app) localGenesis(ctx context.Context, o WireOptions) (*chain.Genesis, string) {
	o.Mode, o.Offline = ModeOffline, true
	env, err := a.d.Wire(nil, o)
	if err != nil {
		return nil, err.Error()
	}
	defer env.Close()
	if !env.Has(CapGenesis) {
		return nil, env.Reason(CapGenesis)
	}
	return overview.LocalGenesis(ctx, env.Genesis)
}
