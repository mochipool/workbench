package tui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/workflow"
)

// The home: the Commands tab at the root opens on what needs the operator, in a
// block of rows above the places and the commands. The rows come from the glance
// of the open workspace (uidesk.Glance: the KES keys of the pools, the
// transactions that wait for confirmation) and from the counts of the lists; the
// TUI works nothing out of its own. Each row is an entry of the menu: the cursor
// stands on it and enter opens what the row names, as uidesk allows it: the next
// step of a KES rotation and the settling of transactions are opened as forms,
// filled in, and never run; only the overview itself (spo status) is run.
//
// The block is above the list, at every width, and not in place of the detail
// pane: one list with one cursor and the same keys at 80 and at 120 columns, and
// the pane, from 100 columns, says the facts of the row under the cursor and what
// enter does with it.
//
// spec: SPO-Xmail-IF-706, SPO-Xmail-IF-707, SPO-Xmail-SEC-705, SPO-Xmail-SEC-706

// staleAfter is how old a glance may be before the block says when it was read.
const staleAfter = 10 * time.Minute

// attention is a row of the block.
type attention struct {
	id   string // the same row from one view to the next
	word string // what the badge says
	tone theme.Tone
	text string // cleaned
	// facts and does are what the detail pane says: the facts of the row, and
	// what enter does with it.
	facts []ui.KV
	does  string
}

// The words of the badges.
const (
	wordExpired = "EXPIRED"
	wordUnknown = "UNKNOWN"
	wordUrgent  = "URGENT"
	wordSoon    = "SOON"
	wordSigning = "SIGNING"
	wordWaiting = "WAITING"
	wordDecide  = "TO DECIDE"
	wordUnread  = "UNREAD"
	wordOK      = "OK"
	wordClosed  = "NOT OPEN"
)

// severityRank orders the severities worst first; ok is not shown.
var severityRank = map[string]int{uidesk.SeverityExpired: 0, uidesk.SeverityUnknown: 1, uidesk.SeverityUrgent: 2, uidesk.SeveritySoon: 3}

// severityBadge is the word and the tone of a severity. Never colour alone: the
// word is on the badge in every theme.
func severityBadge(s string) (string, theme.Tone) {
	switch s {
	case uidesk.SeverityExpired:
		return wordExpired, toneDanger
	case uidesk.SeverityUnknown:
		return wordUnknown, toneWarn
	case uidesk.SeverityUrgent:
		return wordUrgent, toneWarn
	}
	return wordSoon, toneInfo
}

// statusCommand is the overview, for when there is no glance to name it: it is
// read-only, and asks for the credential itself.
var statusCommand = uidesk.Command{Path: []string{"status"}}

// homeEntries are the rows of the block, as entries of the menu at the root.
func (m *model) homeEntries() []entry {
	if m.opts.Desk == nil || m.status.Empty || len(m.group) > 0 {
		return nil
	}
	var out []entry
	add := func(a attention, act func(*model)) {
		out = append(out, entry{label: a.text, short: a.does, act: act, home: &a})
	}
	d := &m.desk
	if !d.have {
		a := attention{id: "closed", word: wordClosed, tone: toneNeutral,
			// short enough for a row of 80 columns; the pane says the rest
			text: "Open the workspace: s starts the session, or enter runs spo status",
			does: "The overview needs the workspace open. enter runs spo status, which asks for the credential and shows the whole overview; s starts the session, and this block then shows what needs you.",
		}
		act := func(m *model) { m.runCommand(statusCommand) }
		if d.on() {
			a.text = "The workspace is being opened; the overview follows (5 activity)."
			a.does = "enter shows the activity, where the session asks what it needs."
			act = func(m *model) { m.show(scActivity) }
		}
		add(a, act)
		return out
	}
	v := &d.view
	g := v.Glance
	if g == nil {
		add(attention{id: "noglance", word: wordUnknown, tone: toneWarn,
			text: "The KES keys and the pending transactions could not be read with the lists: enter runs spo status, which says why.",
			does: "enter runs spo status, which shows the whole overview and says what could not be read."},
			func(m *model) { m.runCommand(statusCommand) })
	} else {
		pools := slices.Clone(g.Pools)
		slices.SortStableFunc(pools, func(a, b uidesk.PoolGlance) int {
			return severityRank[a.Severity] - severityRank[b.Severity]
		})
		for _, p := range pools {
			if _, shown := severityRank[p.Severity]; !shown {
				continue
			}
			word, tone := severityBadge(p.Severity)
			a := attention{id: "pool:" + p.Name, word: word, tone: tone, text: poolText(p), facts: poolFacts(p)}
			act := func(m *model) { m.notice = "spo status shows what is known of this pool" }
			if p.Next != nil {
				next := *p.Next
				if w := workflow.Find(workflow.RenewKeys); w != nil && !p.Elsewhere {
					name := p.Name
					a.does = "enter opens the workflow " + w.Title + " for it. Nothing runs until you start it."
					act = func(m *model) { m.startFlow(w, workflow.Values{"pool": name}) }
				} else {
					a.does = "enter opens the form of " + CleanLine(commandLine(next)) + ", filled in. Nothing runs until you run it."
					act = func(m *model) { m.openCommand(next) }
				}
			}
			add(a, act)
		}
		if g.Pending > 0 {
			a := attention{id: "pending", word: wordWaiting, tone: toneInfo, text: pendingText(g.Pending, g.PendingOldest),
				facts: []ui.KV{{Key: "Waiting", Value: fmt.Sprint(g.Pending)}}}
			if !g.PendingOldest.IsZero() {
				a.facts = append(a.facts, ui.KV{Key: "Oldest", Value: when(g.PendingOldest) + " UTC"})
			}
			act := func(m *model) { m.notice = "spo status lists them" }
			if g.Settle != nil {
				settle := *g.Settle
				a.does = "enter opens the form of " + CleanLine(commandLine(settle)) + ". It asks your chain provider which are confirmed, and only when you run it."
				act = func(m *model) { m.openCommand(settle) }
			}
			add(a, act)
		}
	}
	for _, s := range v.Signing {
		a := attention{id: "signing:" + s.Name, word: wordSigning, tone: toneInfo, text: signingText(s, v.At),
			facts: []ui.KV{{Key: "What", Value: CleanLine(s.Title)}, {Key: "Signatures", Value: fmt.Sprintf("%d of %d", s.Have, s.Need)}}}
		for _, row := range s.Rows {
			a.facts = append(a.facts, ui.KV{Key: "", Value: CleanLine(row)})
		}
		if !s.Until.IsZero() {
			a.facts = append(a.facts, ui.KV{Key: "Until", Value: when(s.Until) + " UTC"})
		}
		open := s.Open
		a.does = "enter opens the form of " + CleanLine(commandLine(open)) + ", which shows what it does and who has signed. This list changes by itself as signatures come in."
		add(a, func(m *model) { m.openCommand(open) })
	}
	_, unread, decide, _ := v.Counts()
	if decide > 0 {
		add(attention{id: "decide", word: wordDecide, tone: toneWarn, text: plural(decide, "decision waits", "decisions wait") + " for you in the inbox.",
			does: "enter shows the inbox, where what waits for your decision comes first."},
			func(m *model) { m.show(scInbox) })
	}
	if unread > 0 {
		add(attention{id: "unread", word: wordUnread, tone: toneInfo, text: plural(unread, "unread message is", "unread messages are") + " in the inbox.",
			does: "enter shows the inbox."},
			func(m *model) { m.show(scInbox) })
	}
	if len(out) == 0 {
		a := attention{id: "ok", word: wordOK, tone: toneOK, text: "Nothing needs attention.",
			does: "enter shows the whole overview (spo status)."}
		status := statusCommand
		if g != nil {
			status = g.Status
		}
		add(a, func(m *model) { m.runCommand(status) })
	}
	return out
}

// signingText is the row of a transaction that collects signatures.
func signingText(s uidesk.Signing, now time.Time) string {
	t := fmt.Sprintf("%s: %d of %d signatures", CleanLine(s.Name), s.Have, s.Need)
	switch {
	case !s.Until.IsZero() && !now.Before(s.Until):
		return t + ", and its time is over"
	case len(s.Waiting) == 0:
		return t + ", complete: it can be sent"
	}
	return t + ", waiting for " + CleanLine(strings.Join(s.Waiting, ", "))
}

func plural(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

// keyName is how a row names a KES key: by its number when one is known.
func keyName(p uidesk.PoolGlance) string {
	if p.Key < 0 {
		return "KES key"
	}
	return fmt.Sprintf("KES key %03d", p.Key)
}

// poolText is the row of a pool: its name, its key and when the key ends, or why
// that is not known.
func poolText(p uidesk.PoolGlance) string {
	name := CleanLine(p.Name)
	if p.Severity == uidesk.SeverityUnknown || p.ExpiresAt.IsZero() {
		why := CleanLine(p.Why)
		if why == "" {
			why = "the workspace cannot say"
		}
		return name + ": when its KES key ends is not known: " + why
	}
	date := p.ExpiresAt.UTC().Format("2006-01-02")
	if p.Stored {
		date += ", the stored date"
	}
	switch {
	case p.Severity == uidesk.SeverityExpired || p.DaysLeft < 0:
		return name + ": " + keyName(p) + " has expired (" + date + ")"
	case p.DaysLeft == 0:
		return name + ": " + keyName(p) + " expires within a day (" + date + ")"
	}
	return name + ": " + keyName(p) + " expires in " + plural(p.DaysLeft, "day", "days") + " (" + date + ")"
}

// poolFacts are what the detail pane says of a pool.
func poolFacts(p uidesk.PoolGlance) []ui.KV {
	word, _ := severityBadge(p.Severity)
	out := []ui.KV{{Key: "Pool", Value: CleanLine(p.Name)}, {Key: "Severity", Value: word}}
	if p.Key >= 0 {
		key := fmt.Sprintf("%03d", p.Key)
		if p.Elsewhere {
			key += " (held elsewhere)"
		}
		out = append(out, ui.KV{Key: "KES key", Value: key})
	}
	if !p.ExpiresAt.IsZero() {
		out = append(out, ui.KV{Key: "Expires", Value: when(p.ExpiresAt) + " UTC"}, ui.KV{Key: "Days left", Value: fmt.Sprint(p.DaysLeft)})
		if p.Stored {
			out = append(out, ui.KV{Key: "Date", Value: "the one pool opcert issue stored, not worked out from the genesis values: it can be up to one KES period late"})
		}
	}
	if p.Why != "" {
		out = append(out, ui.KV{Key: "Why", Value: CleanLine(p.Why)})
	}
	if p.First != "" {
		out = append(out, ui.KV{Key: "First", Value: CleanLine(p.First)})
	}
	if p.Next != nil {
		out = append(out, ui.KV{Key: "Next", Value: CleanLine(commandLine(*p.Next))})
	}
	return out
}

func pendingText(n int, oldest time.Time) string {
	s := plural(n, "transaction waits", "transactions wait") + " for confirmation"
	if !oldest.IsZero() {
		if n == 1 {
			return s + ", since " + when(oldest) + " UTC"
		}
		s += ", the oldest since " + when(oldest) + " UTC"
	}
	return s
}

// homeHeading is the heading of the block, with the time the glance was read
// when that is a while ago.
func (m *model) homeHeading() string {
	h := "Needs attention"
	v := &m.desk.view
	if g := v.Glance; m.desk.have && g != nil && !g.ReadAt.IsZero() && v.At.Sub(g.ReadAt) > staleAfter {
		h += m.th.Glyphs.Sep + "as of " + g.ReadAt.UTC().Format("15:04") + " UTC"
	}
	return h
}

// homeRow is the row of the block an entry is: its badge, then its text. Badges
// are as wide as the widest, so that the texts stand in one column.
func (m *model) homeRow(a *attention, badge int) string {
	p := ui.Pill(m.th, a.word, a.tone)
	return ui.Pad(p, badge) + " " + m.th.Text.Render(a.text)
}

// badgeWidth is the width of the widest badge of the entries.
func (m *model) badgeWidth(es []entry) int {
	w := 0
	for _, e := range es {
		if e.home != nil {
			w = max(w, ui.Width(ui.Pill(m.th, e.home.word, e.home.tone)))
		}
	}
	return w
}

// homeDetail is what the detail pane says of a row of the block.
func (m *model) homeDetail(a *attention, w int) (string, []string) {
	t := m.th
	out := []string{ui.Pill(t, a.word, a.tone)}
	for _, l := range ui.Wrap(a.text, w) {
		out = append(out, t.Text.Render(l))
	}
	if len(a.facts) > 0 {
		out = append(out, "")
		out = append(out, ui.KeyValue(t, a.facts, w)...)
	}
	if a.does != "" {
		out = append(out, "")
		for _, l := range ui.Wrap(a.does, w) {
			out = append(out, t.Muted.Render(l))
		}
	}
	return m.homeHeading(), out
}

// kesPill is the badge of the status bar for pools whose KES key has expired or
// is urgent, on every screen but the lock; "" when there is none.
func (m *model) kesPill() string {
	d := &m.desk
	if !d.have || d.view.Glance == nil {
		return ""
	}
	var expired, urgent []string
	for _, p := range d.view.Glance.Pools {
		switch p.Severity {
		case uidesk.SeverityExpired:
			expired = append(expired, p.Name)
		case uidesk.SeverityUrgent:
			urgent = append(urgent, p.Name)
		}
	}
	say := func(word string, names []string) string {
		if len(names) == 1 {
			return "KES " + word + ": " + fit(CleanLine(names[0]), 16)
		}
		return fmt.Sprintf("KES %s: %d POOLS", word, len(names))
	}
	switch {
	case len(expired) > 0 && len(urgent) > 0:
		return ui.Pill(m.th, say(wordExpired, expired)+fmt.Sprintf(", %d %s", len(urgent), wordUrgent), toneDanger)
	case len(expired) > 0:
		return ui.Pill(m.th, say(wordExpired, expired), toneDanger)
	case len(urgent) > 0:
		return ui.Pill(m.th, say(wordUrgent, urgent), toneWarn)
	}
	return ""
}

// ---- the cursor of the root ------------------------------------------------------

// rootEntries are the entries of the root, wherever the menu is.
func (m *model) rootEntries() []entry {
	g := m.group
	m.group = nil
	defer func() { m.group = g }()
	return m.menuEntries()
}

// entryID names an entry of the root across views: a row of the block by what
// it is about, a place by its key, a command by its path.
func entryID(e entry) string {
	switch {
	case e.home != nil:
		return "home:" + e.home.id
	case e.n != nil:
		return fmt.Sprintf("cmd:%s:%v", e.n.pathString(), e.run)
	}
	if i := strings.LastIndex(e.label, "("); i >= 0 && strings.HasSuffix(e.label, ")") {
		return "place:" + e.label[i:]
	}
	return "place:" + e.label
}

// keepRootCursor runs change, which may add rows to the block or take some out,
// and keeps the cursor of the root on the entry it was on: what arrives never
// puts another entry under the operator's enter.
func (m *model) keepRootCursor(change func()) {
	key := m.top.pathString()
	before := m.rootEntries()
	c := m.cursors[key] // none set: the first
	id := ""
	if c >= 0 && c < len(before) {
		id = entryID(before[c])
	}
	change()
	if id == "" {
		return
	}
	for i, e := range m.rootEntries() {
		if entryID(e) == id {
			m.cursors[key] = i
			return
		}
	}
}
