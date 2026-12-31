package tui

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	tea "charm.land/bubbletea/v2"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
)

// The command palette: `/` or ctrl+k searches every command (its path and its
// short text, from the tree) and every list, fuzzily, best match first, with the
// matched characters marked. Opening a result ends the search, so that nothing
// typed afterwards lands in it (finding T-04).
//
// spec: SPO-Xmail-IF-703

// The longest query and text the scorer reads, in runes: a search box is not a
// place for an essay, and the scorer is quadratic in nothing but these.
const (
	maxQuery  = 64
	maxTarget = 256
)

// Tiers of a match. A command named what was typed comes before one whose name
// begins with it, which comes before one whose name contains its letters, which
// comes before one that only mentions them in its description.
const (
	tierExact = iota
	tierPrefix
	tierName
	tierText
)

// Scores of the matcher.
const (
	scoreChar        = 16
	bonusFirst       = 32 // the first rune of the text
	bonusWordStart   = 24 // a rune after a space, a dash, a slash...
	bonusConsecutive = 20
	penaltyGap       = 1 // for each rune skipped between two matches
)

// fuzzy matches q in s as a subsequence, ignoring case, and returns the best
// score and the positions (runes of s) matched. ok is false when q is not a
// subsequence of s. Matches at word starts and runs of matches score more; gaps
// cost.
func fuzzy(q, s string) (score int, at []int, ok bool) {
	qr := []rune(strings.ToLower(q))
	sr := []rune(strings.ToLower(s))
	if len(qr) > maxQuery {
		qr = qr[:maxQuery]
	}
	if len(sr) > maxTarget {
		sr = sr[:maxTarget]
	}
	n, m := len(qr), len(sr)
	if n == 0 {
		return 0, nil, true
	}
	if n > m {
		return 0, nil, false
	}
	const none = -1 << 30
	bonus := func(j int) int {
		switch {
		case j == 0:
			return bonusFirst
		case wordBreak(sr[j-1]):
			return bonusWordStart
		}
		return 0
	}
	// best[i][j]: the best score of q[:i+1] with q[i] at s[j]; from[i][j] the
	// position of q[i-1] in that alignment.
	best := make([][]int, n)
	from := make([][]int, n)
	for i := range best {
		best[i], from[i] = make([]int, m), make([]int, m)
		for j := range best[i] {
			best[i][j], from[i][j] = none, -1
		}
	}
	for j := 0; j < m; j++ {
		if sr[j] == qr[0] {
			best[0][j] = scoreChar + bonus(j)
		}
	}
	for i := 1; i < n; i++ {
		// run is the best best[i-1][j'] + penaltyGap*j' for j' < j-1, and where
		run, runAt := none, -1
		for j := i; j < m; j++ {
			if j-2 >= 0 && best[i-1][j-2] != none {
				if v := best[i-1][j-2] + penaltyGap*(j-2); v > run {
					run, runAt = v, j-2
				}
			}
			if sr[j] != qr[i] {
				continue
			}
			v, at := none, -1
			if p := best[i-1][j-1]; p != none {
				v, at = p+bonusConsecutive, j-1
			}
			if run != none {
				// a gap of j-runAt-1 runes
				if g := run - penaltyGap*(j-1); g > v {
					v, at = g, runAt
				}
			}
			if v != none {
				best[i][j], from[i][j] = v+scoreChar+bonus(j), at
			}
		}
	}
	end, top := -1, none
	for j := 0; j < m; j++ {
		if best[n-1][j] > top {
			top, end = best[n-1][j], j
		}
	}
	if end < 0 {
		return 0, nil, false
	}
	at = make([]int, n)
	for i, j := n-1, end; i >= 0; i-- {
		at[i] = j
		j = from[i][j]
	}
	return top, at, true
}

func wordBreak(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune("-_/.:()[]", r)
}

// runs is how many runs of consecutive positions at holds.
func runs(at []int) int {
	n := 0
	for i, p := range at {
		if i == 0 || p != at[i-1]+1 {
			n++
		}
	}
	return n
}

// paletteMatch is how an entry matched the query.
type paletteMatch struct {
	tier, score int
	label, text []int // runes matched in the label and in the short text
}

// matchEntry matches the query against an entry: its label first, then its
// label and short text together. A match only in the text must be made of few
// runs, so that a query does not match every long description by its letters.
func matchEntry(q, label, short string) (paletteMatch, bool) {
	q = strings.TrimSpace(q)
	ll, lq := strings.ToLower(label), strings.ToLower(q)
	if sc, at, ok := fuzzy(q, label); ok {
		tier := tierName
		switch {
		case ll == lq:
			tier = tierExact
		case strings.HasPrefix(ll, lq):
			tier = tierPrefix
		}
		return paletteMatch{tier: tier, score: sc, label: at}, true
	}
	sc, at, ok := fuzzy(q, label+" "+short)
	if !ok || runs(at) > 1+len([]rune(q))/4 {
		return paletteMatch{}, false
	}
	pm := paletteMatch{tier: tierText, score: sc}
	cut := len([]rune(label)) + 1
	for _, p := range at {
		switch {
		case p < cut-1:
			pm.label = append(pm.label, p)
		case p >= cut:
			pm.text = append(pm.text, p-cut)
		}
	}
	return pm, true
}

// searchEntries are the commands and places that match the query, best first.
func (m *model) searchEntries() []entry {
	q := m.filter.String()
	var out []entry
	for _, l := range m.top.leaves() {
		if pm, ok := matchEntry(q, l.pathString(), CleanLine(l.cmd.Short)); ok {
			out = append(out, entry{label: l.pathString(), short: l.cmd.Short, n: l, run: true, match: &pm})
		}
	}
	for _, e := range append(m.flowEntries(), m.places()...) {
		if pm, ok := matchEntry(q, e.label, e.short); ok {
			e.match = &pm
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].match, out[j].match
		if a.tier != b.tier {
			return a.tier < b.tier
		}
		if a.score != b.score {
			return a.score > b.score
		}
		return len(out[i].label) < len(out[j].label)
	})
	return out
}

// paletteKey takes the keys while the search is open: what is not a key of the
// search is typed into it.
func (m *model) paletteKey(k keyInput) (tea.Model, tea.Cmd) {
	es := m.entries()
	cur := m.cursor()
	set := func(c int) {
		if c >= 0 && c < len(es) {
			m.cursors[m.cursorKey()] = c
		}
	}
	pa := km.Palette
	switch {
	case k.is(pa.Interrupt):
		return m.askQuit()
	case k.is(pa.Up):
		set(cur - 1)
	case k.is(pa.Down):
		set(cur + 1)
	case k.is(pa.PgUp):
		set(max(cur-10, 0))
	case k.is(pa.PgDown):
		set(min(cur+10, len(es)-1))
	case k.is(pa.Home):
		set(0)
	case k.is(pa.End):
		set(len(es) - 1)
	case k.is(pa.Close):
		m.filtering = false
		m.filter.reset()
	case k.is(pa.Open):
		if len(es) > 0 {
			return m, m.open(es[cur])
		}
	case k.is(pa.Erase):
		if m.filter.empty() {
			m.filtering = false
		} else {
			m.filter.handle(k)
		}
	default:
		m.filter.handle(k)
		m.cursors[m.cursorKey()] = 0
	}
	return m, nil
}

// paletteBox is the search, drawn as a dialog of w columns and at most h rows.
func (m *model) paletteBox(w, h int) []string {
	t := m.th
	es := m.entries()
	cur := m.cursor()
	inner := max(w-4, 10)
	var body []string
	q := m.filter.view()
	body = append(body, t.Key.Render("/")+" "+t.Text.Render(q)+t.Accent.Render("_"))
	count := fmt.Sprintf("%d found", len(es))
	if m.filter.empty() {
		count = "type to search every command and list"
	}
	body = append(body, t.Faint.Render(ui.Truncate(t, count, inner)))
	rows := max(h-2-len(body), 1)
	if len(es) == 0 {
		body = append(body, t.Muted.Render("  nothing matches"))
	}
	start := max(cur-rows+1, 0)
	lw := 0
	for _, e := range es {
		lw = max(lw, ui.Width(CleanLine(e.label)))
	}
	lw = min(lw, inner/2)
	for i := start; i < len(es) && i < start+rows; i++ {
		body = append(body, m.paletteRow(es[i], i == cur, lw, inner))
	}
	return ui.Panel(t, "Search", body, w)
}

// paletteRow is a result: its label with the matched runes marked, then its
// short text, both cleaned before they are styled.
func (m *model) paletteRow(e entry, sel bool, lw, w int) string {
	t := m.th
	label, short := CleanLine(e.label), CleanLine(e.short)
	var lat, sat []int
	if e.match != nil {
		lat, sat = e.match.label, e.match.text
	}
	// what a cut keeps of the marks: only those inside the text drawn
	label = ui.Truncate(t, label, lw)
	room := max(w-2-lw-2, 0)
	short = ui.Truncate(t, short, room)
	base, sbase, match := t.Text, t.Muted, t.Match
	mark := "  "
	if sel {
		base, sbase = t.Selected, t.Selected
		match = t.Selected.Underline(true)
		mark = t.Bar.Render(t.Glyphs.Cursor) + " "
		if t.Bracketed {
			mark = t.Selected.Render(t.Glyphs.Cursor + " ")
		}
	}
	s := mark + ui.Mark(label, lat, base, match) + base.Render(strings.Repeat(" ", max(lw-ui.Width(label), 0))+"  ") + ui.Mark(short, sat, sbase, match)
	if sel {
		s += base.Render(strings.Repeat(" ", max(w-ui.Width(s), 0)))
	}
	return ui.Truncate(t, s, w)
}
