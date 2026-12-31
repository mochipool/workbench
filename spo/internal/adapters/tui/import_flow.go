package tui

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
)

// The guided import (spec/extensions/Xmulti.md, SPO-Xmulti-IF-003) is a front
// end for one command, `spo workspace import`. It holds no import logic: it
// collects folders, asks the command for a plan (`--dry-run --format json`),
// lets the operator toggle and rename what the plan lists, builds the
// command's own flags from those choices, and runs the command. Names,
// statuses, refusals, collisions and descriptor rewrites are all the
// command's; the screens only show them.

type impStage int

const (
	stFolders impStage = iota
	stSelect
	stSummary
)

// importMaxDepth mirrors the command's own bound only to keep the +/- keys
// in range; the command refuses a depth it does not accept.
const importMaxDepth = 4

type planJSON struct {
	Owners   []planOwner `json:"owners"`
	Ignored  []string    `json:"ignored"`
	Warnings []string    `json:"warnings"`
}

type planOwner struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Dir       string `json:"dir"`
	Stored    string `json:"stored_as"`
	Selected  bool   `json:"selected"`
	Status    string `json:"status"`
	Reason    string `json:"reason"`
	Collision bool   `json:"collision"`
	Rewrites  []struct {
		Pool, Field, Old, New string
	} `json:"rewrites"`
	Artefacts []struct {
		Name, Status, Reason string
	} `json:"artefacts"`
}

// impOwner is an owner of the discovery with the operator's choices.
type impOwner struct {
	planOwner
	chosen  bool
	newName string
}

func (o *impOwner) selector() string {
	return o.Kind + ":" + o.Name + "@" + o.Dir
}

func (o *impOwner) importable() bool { return o.Status == "would-import" || o.Collision }

type importFlow struct {
	node    *node
	stage   impStage
	folders []string
	depth   int
	cursor  int

	typing  bool // typing a folder path
	input   lineInput
	owners  []*impOwner
	renamed bool // typing a new name for the owner under the cursor
	name    lineInput

	plan    *planJSON // the summary's dry run
	planOK  bool
	saving  bool // typing a manifest path
	save    lineInput
	scroll  int
	notice  string
	started bool
	// back is where the guide goes when it is left, for a workflow it is a step of;
	// done says that the import was made.
	back func(m *model, done bool)
}

func (m *model) openImport(n *node) {
	m.imp = &importFlow{node: n}
	m.screen = scImport
}

func (f *importFlow) paste(s string) {
	switch {
	case f.typing:
		f.input.insert(s)
	case f.renamed:
		f.name.insert(s)
	case f.saving:
		f.save.insert(s)
	}
}

// flags are the command's flags for the choices made so far.
func (f *importFlow) flags(selection bool) []string {
	out := []string{}
	if f.depth > 0 {
		out = append(out, "--depth="+strconv.Itoa(f.depth))
	}
	if !selection {
		return append(out, "--all")
	}
	for _, o := range f.owners {
		if o.chosen {
			out = append(out, "--only="+o.selector())
		}
	}
	for _, o := range f.owners {
		if o.chosen && o.newName != "" {
			out = append(out, "--rename="+o.selector()+"="+o.newName)
		}
	}
	return out
}

func (m *model) importArgs(flags []string, extra ...string) []string {
	f := m.imp
	args := append([]string(nil), m.opts.Globals...)
	args = append(args, f.node.path...)
	args = append(args, flags...)
	args = append(args, extra...)
	return append(append(args, "--"), f.folders...)
}

// importCommandLine is the command line the choices stand for.
func (m *model) importCommandLine(flags []string) string {
	parts := []string{"spo"}
	parts = append(parts, m.opts.Globals...)
	parts = append(parts, m.imp.node.path...)
	parts = append(parts, flags...)
	parts = append(parts, m.imp.folders...)
	for i, p := range parts {
		parts[i] = shellQuote(p)
	}
	return CleanLine(strings.Join(parts, " "))
}

func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./=:@,+", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (f *importFlow) addFolder(p string) {
	if p == "" {
		return
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	for _, x := range f.folders {
		if x == p {
			f.notice = "that folder is already in the list"
			return
		}
	}
	f.folders = append(f.folders, p)
	f.cursor = len(f.folders) - 1
	f.notice = ""
}

func (m *model) importKey(k keyInput) (tea.Model, tea.Cmd) {
	f := m.imp
	switch f.stage {
	case stFolders:
		m.importFoldersKey(k)
	case stSelect:
		m.importSelectKey(k)
	default:
		m.importSummaryKey(k)
	}
	return m, nil
}

func (m *model) importFoldersKey(k keyInput) {
	f := m.imp
	im := km.Import
	if f.typing {
		switch {
		case k.is(im.Cancel):
			f.typing = false
			f.input.reset()
		case k.is(im.Enter):
			f.addFolder(strings.TrimSpace(f.input.String()))
			f.typing = false
			f.input.reset()
		default:
			f.input.handle(k)
		}
		return
	}
	switch {
	case k.is(im.Cancel):
		back := f.back
		m.imp = nil
		m.screen = scForm
		if back != nil {
			back(m, false)
		}
	case k.isAny(im.Up, im.VimUp):
		f.cursor = max(f.cursor-1, 0)
	case k.isAny(im.Down, im.VimDown):
		f.cursor = min(f.cursor+1, max(len(f.folders)-1, 0))
	case k.isAny(im.Pick, im.PickO):
		m.importPick()
	case k.is(im.Read):
		m.importDiscover()
	case k.isAny(im.Erase, im.Remove):
		f.removeFolder()
	case k.is(im.Type):
		f.typing = true
		f.notice = ""
	case k.is(im.Deeper):
		f.depth = min(f.depth+1, importMaxDepth)
	case k.is(im.Shallower):
		f.depth = max(f.depth-1, 0)
	}
}

func (f *importFlow) removeFolder() {
	if f.cursor < len(f.folders) {
		f.folders = append(f.folders[:f.cursor], f.folders[f.cursor+1:]...)
		f.cursor = min(f.cursor, max(len(f.folders)-1, 0))
	}
}

func (m *model) importPick() {
	start := m.opts.StartDir
	if start == "" {
		start = "."
	}
	if n := len(m.imp.folders); n > 0 {
		start = filepath.Dir(m.imp.folders[n-1])
	}
	m.picker = newDirPicker(start, func(p string) { m.imp.addFolder(p) })
}

// importDiscover asks the command for the plan of everything in the folders.
func (m *model) importDiscover() {
	f := m.imp
	if len(f.folders) == 0 {
		f.notice = "add a folder first (a types a path, o opens the picker)"
		return
	}
	flags := f.flags(false)
	r := m.launch(f.node, m.importCommandLine(append(flags, "--dry-run", "--format=json")),
		m.importArgs(flags, "--dry-run", "--format=json"), nil)
	r.quiet = true
	r.onLeave = func(m *model) { m.screen = scImport }
	r.onDone = func(m *model, r *runState) {
		p, ok := parsePlan(r.outText())
		if !ok {
			r.quiet = false
			return
		}
		m.dropRun()
		f := m.imp
		old := map[string]*impOwner{}
		for _, o := range f.owners {
			old[o.selector()] = o
		}
		f.owners = f.owners[:0]
		for _, po := range p.Owners {
			o := &impOwner{planOwner: po}
			if prev := old[o.selector()]; prev != nil {
				o.chosen, o.newName = prev.chosen && o.importable(), prev.newName
			}
			f.owners = append(f.owners, o)
		}
		f.stage, f.cursor, f.notice, f.scroll = stSelect, 0, "", 0
		if len(f.owners) == 0 {
			f.notice = "nothing the import recognises was found in these folders"
		}
		m.screen = scImport
	}
}

func parsePlan(out string) (*planJSON, bool) {
	var p planJSON
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		return nil, false
	}
	return &p, true
}

func (m *model) importSelectKey(k keyInput) {
	f := m.imp
	im := km.Import
	if f.renamed {
		switch {
		case k.is(im.Cancel):
			f.renamed = false
			f.name.reset()
		case k.is(im.Enter):
			if f.cursor < len(f.owners) {
				f.owners[f.cursor].newName = strings.TrimSpace(f.name.String())
			}
			f.renamed = false
			f.name.reset()
		default:
			f.name.handle(k)
		}
		return
	}
	n := len(f.owners)
	switch {
	case k.is(im.Cancel):
		f.stage, f.cursor, f.notice = stFolders, 0, ""
	case k.isAny(im.Up, im.VimUp):
		f.cursor = max(f.cursor-1, 0)
	case k.isAny(im.Down, im.VimDown):
		f.cursor = min(f.cursor+1, max(n-1, 0))
	case k.isAny(im.Toggle, im.ToggleX):
		m.importToggle()
	case k.is(im.Plan):
		m.importSummarise()
	case k.is(im.Rename):
		if f.cursor < n {
			f.renamed = true
			f.name.set(f.owners[f.cursor].newName)
		}
	case k.is(im.All):
		for _, o := range f.owners {
			o.chosen = o.Status == "would-import"
		}
	case k.is(im.None):
		for _, o := range f.owners {
			o.chosen = false
		}
	}
}

func (m *model) importToggle() {
	f := m.imp
	if f.cursor >= len(f.owners) {
		return
	}
	o := f.owners[f.cursor]
	if !o.importable() {
		f.notice = o.Name + " cannot be imported: " + o.Reason
		return
	}
	o.chosen = !o.chosen
	f.notice = ""
}

// importSummarise asks the command for the plan of the selection.
func (m *model) importSummarise() {
	f := m.imp
	any := false
	for _, o := range f.owners {
		any = any || o.chosen
	}
	if !any {
		f.notice = "select at least one owner (space)"
		return
	}
	flags := f.flags(true)
	r := m.launch(f.node, m.importCommandLine(append(flags, "--dry-run", "--format=json")),
		m.importArgs(flags, "--dry-run", "--format=json"), nil)
	r.quiet = true
	r.onLeave = func(m *model) { m.screen = scImport }
	r.onDone = func(m *model, r *runState) {
		p, ok := parsePlan(r.outText())
		if !ok {
			r.quiet = false
			return
		}
		m.dropRun()
		f := m.imp
		f.plan, f.planOK, f.scroll = p, r.err == nil, 0
		f.screen(m, p)
	}
}

// screen shows the summary, or goes back to the selection with the colliding
// owners flagged when the command refused the selection for a name collision.
func (f *importFlow) screen(m *model, p *planJSON) {
	m.screen = scImport
	for i, o := range f.owners {
		for _, po := range p.Owners {
			if po.Collision && po.Kind == o.Kind && po.Name == o.Name && po.Dir == o.Dir && o.chosen {
				f.stage, f.cursor, f.renamed = stSelect, i, true
				f.name.set(o.newName)
				f.notice = "two selected owners would be stored as " + po.Stored + ": give " + o.Name + " in " + o.Dir + " a new name"
				return
			}
		}
	}
	f.stage = stSummary
}

func (m *model) importSummaryKey(k keyInput) {
	f := m.imp
	im := km.Import
	if f.saving {
		switch {
		case k.is(im.Cancel):
			f.saving = false
			f.save.reset()
		case k.is(im.Enter):
			path := strings.TrimSpace(f.save.String())
			f.saving = false
			f.save.reset()
			if path != "" {
				m.importSaveManifest(path)
			}
		default:
			f.save.handle(k)
		}
		return
	}
	switch {
	case k.is(im.Cancel):
		f.stage, f.notice = stSelect, ""
	case k.isAny(im.Up, im.VimUp):
		f.scroll = max(f.scroll-1, 0)
	case k.isAny(im.Down, im.VimDown):
		f.scroll++
	case k.is(im.PgUp):
		f.scroll = max(f.scroll-m.bodyHeight(), 0)
	case k.is(im.PgDown):
		f.scroll += m.bodyHeight()
	case k.is(im.Import):
		m.importRun()
	case k.is(im.Manifest):
		f.saving = true
	}
}

// importRun runs the import itself: the command, with the same flags as the
// plan, without --dry-run. Its own prompts (passphrase, upstream password)
// are asked in the run screen.
func (m *model) importRun() {
	f := m.imp
	if !f.planOK {
		f.notice = "the plan has owners that would not be imported: go back and deselect them"
		return
	}
	flags := f.flags(true)
	r := m.launch(f.node, m.importCommandLine(flags), m.importArgs(flags), nil)
	r.onLeave = func(m *model) {
		m.imp, m.screen = nil, scMenu
		if f.back != nil {
			f.back(m, r.err == nil)
		}
	}
}

// importSaveManifest has the command write the manifest of the choices.
func (m *model) importSaveManifest(path string) {
	f := m.imp
	flags := append(f.flags(true), "--manifest-out="+path)
	r := m.launch(f.node, m.importCommandLine(flags), m.importArgs(flags), nil)
	r.onLeave = func(m *model) { m.screen = scImport }
}

// ---- views ----

// The flow is drawn in the language of a form: a panel titled with the command,
// where the flow is as its first row (Step 2 of 4: choose what to import), the
// step's list, and under the panel the command line the choices stand for.
// Step 4 is the import itself, which runs in the run view.
//
// spec: SPO-Xmail-IF-725
const importSteps = 4

func (m *model) importView() ([]string, keys) {
	t := m.th
	f := m.imp
	w := min(ui.ContentWidth(m.w), formMaxWidth)
	inner := w - 4
	var (
		step  int
		what  string
		help  keys
		rows  []string
		focus int // the row that must be in view
		after []string
	)
	switch f.stage {
	case stFolders:
		step, what = 1, "choose the folders to read"
		rows, focus, after, help = m.importFoldersView(inner)
	case stSelect:
		step, what = 2, "choose what to import"
		rows, focus, after, help = m.importSelectView(inner)
	default:
		step, what = 3, "check the plan"
		rows, focus, after, help = m.importSummaryView(inner)
	}
	if f.notice != "" {
		after = append(after, ui.Banner(t, theme.Danger, CleanLine(f.notice), inner)...)
	}
	var foot []string
	if f.stage == stSummary {
		foot = m.commandSection("The same import on the command line", m.importCommandLine(f.flags(true)))
	}
	head := []string{ui.Steps(t, step, importSteps, what, inner), ""}
	room := max(m.bodyHeight()-len(foot)-2-len(head)-len(after), 1)
	if f.stage == stSummary {
		maxScroll := max(len(rows)-room, 0)
		f.scroll = min(f.scroll, maxScroll)
		rows = rows[f.scroll:min(f.scroll+room, len(rows))]
	} else if len(rows) > room {
		top := min(max(focus-room+1, 0), len(rows)-room)
		rows = rows[top : top+room]
	}
	panel := ui.Panel(t, "Guided import: spo "+CleanLine(f.node.pathString()), append(append(head, rows...), after...), w)
	return append(padRows(panel, m.bodyHeight()-len(foot)), foot...), help
}

func (m *model) importFoldersView(w int) (rows []string, focus int, after []string, help keys) {
	t := m.th
	f := m.imp
	for _, l := range ui.Wrap("Folders to read: nothing in them is changed; symbolic links are not followed.", w) {
		rows = append(rows, t.Muted.Render(l))
	}
	rows = append(rows, "")
	for i, d := range f.folders {
		if i == f.cursor {
			focus = len(rows)
		}
		rows = append(rows, ui.ListRow(t, "dir   "+CleanLine(d), i == f.cursor && !f.typing, w))
	}
	if len(f.folders) == 0 {
		rows = append(rows, t.Faint.Render("  none yet: a types a path, o opens the picker"))
	}
	if f.typing {
		after = append(after, "", "path: "+f.input.view()+ui.Cursor(t))
	}
	after = append(after, "", ui.Truncate(t, fmt.Sprintf("depth %d (sub-folders read below each folder; + and - change it)", f.depth), w))
	if f.typing {
		help = keys{hints: []ui.Hint{hintAs(km.Import.Enter, "add the path"), hintAs(km.Import.Cancel, "cancel")}}
	}
	return rows, focus, after, help
}

func (m *model) importSelectView(w int) (rows []string, focus int, after []string, help keys) {
	t := m.th
	f := m.imp
	for _, l := range ui.Wrap("Owners found. space toggles one for import, r gives it another name; [-] cannot be imported.", w) {
		rows = append(rows, t.Muted.Render(l))
	}
	rows = append(rows, "")
	for i, o := range f.owners {
		box := "[ ]"
		switch {
		case o.chosen:
			box = "[x]"
		case !o.importable():
			box = "[-]"
		}
		stored := ""
		if o.newName != "" {
			stored = " -> " + o.newName
		}
		if i == f.cursor {
			focus = len(rows)
		}
		rows = append(rows, ui.ListRow(t, CleanLine(fmt.Sprintf("%s %-6s %s%s  (%s)", box, o.Kind, o.Name, stored, o.Dir)), i == f.cursor && !f.renamed, w))
		if o.Status != "would-import" {
			why := o.Status
			if o.Reason != "" {
				why += ": " + o.Reason
			}
			for _, l := range ui.Wrap(CleanLine(why), w-6) {
				rows = append(rows, "      "+t.Muted.Render(l))
			}
		}
	}
	if len(f.owners) == 0 {
		rows = append(rows, t.Faint.Render("  nothing found"))
	}
	if f.renamed {
		after = append(after, "", "new name: "+f.name.view()+ui.Cursor(t))
		help = keys{hints: []ui.Hint{hintAs(km.Import.Enter, "set the name (empty: keep the original)"), hintAs(km.Import.Cancel, "cancel")}}
	}
	return rows, focus, after, help
}

func (m *model) importSummaryView(w int) (rows []string, focus int, after []string, help keys) {
	t := m.th
	f := m.imp
	rows = append(rows, t.Muted.Render(ui.Truncate(t, "What the import would do (nothing is written yet):", w)), "")
	if f.plan != nil {
		for _, o := range f.plan.Owners {
			if o.Status == "not-selected" {
				continue
			}
			mark := t.OK.Render("ok  ")
			if o.Status != "would-import" {
				mark = t.Danger.Render("NO  ")
			}
			s := fmt.Sprintf("%s %s -> %s  (%s)", o.Kind, o.Name, o.Stored, o.Dir)
			if o.Reason != "" {
				s += "  " + o.Reason
			}
			for i, l := range wrap(CleanLine(s), w-4) {
				if i == 0 {
					rows = append(rows, mark+l)
					continue
				}
				rows = append(rows, "    "+l)
			}
			for _, a := range o.Artefacts {
				if a.Reason != "" && o.Status != "would-import" {
					rows = append(rows, wrap("      "+CleanLine(a.Name+": "+a.Reason), w)...)
				}
			}
		}
		rewrites := 0
		for _, o := range f.plan.Owners {
			rewrites += len(o.Rewrites)
		}
		if rewrites > 0 {
			rows = append(rows, "", ui.Divider(t, "Changes to pool descriptors (pool, field, old -> new)", w))
			for _, o := range f.plan.Owners {
				for _, r := range o.Rewrites {
					rows = append(rows, wrap(CleanLine(fmt.Sprintf("  %s: %s: %q -> %q", r.Pool, r.Field, r.Old, r.New)), w)...)
				}
			}
		}
		for _, x := range f.plan.Warnings {
			rows = append(rows, ui.Banner(t, theme.Warn, "warning: "+CleanLine(x), w)...)
		}
	}
	if f.saving {
		after = append(after, "", "save the manifest to (a new file): "+f.save.view()+ui.Cursor(t))
	}
	if !f.planOK {
		help = keys{note: "this plan would fail: esc back to change it"}
	}
	if f.saving {
		help = keys{hints: []ui.Hint{hintAs(km.Import.Enter, "save the manifest (never replaces a file)"), hintAs(km.Import.Cancel, "cancel")}}
	}
	return rows, focus, after, help
}
