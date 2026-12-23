package tui

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
)

// picker is the keyboard file picker: it lists a directory, shows hidden
// entries only when asked, shows where a symbolic link points and follows one
// only on a second, explicit Enter. It lists names, sizes and kinds from the
// directory, and never opens, reads or hashes a file.
type picker struct {
	spec    uihint.Spec
	dir     string
	entries []pentry
	cursor  int
	hidden  bool
	name    lineInput // the file name to create (new-file mode)
	note    string
	confirm string // the link waiting for a second Enter
	field   *field
	onDone  func(string) // set by a picker that is not for a form field
}

type pentry struct {
	name   string
	dir    bool
	link   string // where a symbolic link points, "" when not a link
	parent bool   // the ".." entry
}

// newPicker starts a picker for the field in start (made absolute).
func newPicker(f *field, start string) *picker {
	if abs, err := filepath.Abs(start); err == nil {
		start = abs
	}
	p := &picker{spec: *f.hint, dir: start, field: f}
	p.load()
	return p
}

// typedDir is where the picker of a field starts: the directory already typed
// there, else start.
func typedDir(typed, start string) string {
	if !filepath.IsAbs(typed) {
		return start
	}
	if fi, err := os.Stat(typed); err == nil && fi.IsDir() {
		return typed
	}
	if fi, err := os.Stat(filepath.Dir(typed)); err == nil && fi.IsDir() {
		return filepath.Dir(typed)
	}
	return start
}

// newDirPicker starts a picker that chooses a directory and hands it to done.
func newDirPicker(start string, done func(string)) *picker {
	if abs, err := filepath.Abs(start); err == nil {
		start = abs
	}
	p := &picker{spec: uihint.Spec{Kind: uihint.KindDir}, dir: start, onDone: done}
	p.load()
	return p
}

// load lists p.dir.
func (p *picker) load() {
	p.entries, p.cursor, p.confirm = nil, 0, ""
	if filepath.Dir(p.dir) != p.dir {
		p.entries = append(p.entries, pentry{name: "..", dir: true, parent: true})
	}
	des, err := os.ReadDir(p.dir)
	if err != nil {
		p.note = "cannot read " + CleanLine(p.dir) + ": " + CleanLine(err.Error())
		return
	}
	p.note = ""
	var dirs, files []pentry
	for _, de := range des {
		name := de.Name()
		if !p.hidden && strings.HasPrefix(name, ".") {
			continue
		}
		e := pentry{name: name, dir: de.IsDir()}
		if de.Type()&fs.ModeSymlink != 0 {
			e.link, _ = os.Readlink(filepath.Join(p.dir, name))
			if e.link == "" {
				e.link = "?"
			}
			// Only the kind of what it points to, to know whether to list it
			// as a directory; nothing is opened.
			if st, err := os.Stat(filepath.Join(p.dir, name)); err == nil {
				e.dir = st.IsDir()
			}
		}
		switch {
		case e.dir:
			dirs = append(dirs, e)
		case p.spec.Kind == uihint.KindDir:
			// a directory is wanted: files are not listed
		case p.matches(name):
			files = append(files, e)
		}
	}
	sort.SliceStable(dirs, func(i, j int) bool { return dirs[i].name < dirs[j].name })
	sort.SliceStable(files, func(i, j int) bool { return files[i].name < files[j].name })
	p.entries = append(append(p.entries, dirs...), files...)
}

func (p *picker) matches(name string) bool {
	if len(p.spec.Exts) == 0 {
		return true
	}
	l := strings.ToLower(name)
	for _, e := range p.spec.Exts {
		if strings.HasSuffix(l, strings.ToLower(e)) {
			return true
		}
	}
	return false
}

func (p *picker) typing() bool { return p.spec.Kind == uihint.KindNewFile }

// pickerKey handles a key while the picker is open.
func (m *model) pickerKey(k keyInput) {
	p := m.picker
	n := len(p.entries)
	move := func(c int) {
		if n > 0 {
			p.cursor = min(max(c, 0), n-1)
		}
		p.confirm = ""
	}
	up := func() {
		p.dir = filepath.Dir(p.dir)
		p.load()
	}
	pk := km.Picker
	switch {
	case k.is(pk.Cancel):
		m.picker = nil
		return
	case k.is(pk.Up):
		move(p.cursor - 1)
		return
	case k.is(pk.Down):
		move(p.cursor + 1)
		return
	case k.is(pk.PgUp):
		move(p.cursor - 10)
		return
	case k.is(pk.PgDown):
		move(p.cursor + 10)
		return
	case k.is(pk.Home):
		move(0)
		return
	case k.is(pk.End):
		move(n - 1)
		return
	case k.is(pk.Hidden):
		p.hidden = !p.hidden
		p.load()
		return
	case k.is(pk.Parent):
		up()
		return
	case k.is(pk.Erase):
		if p.typing() && !p.name.empty() {
			p.name.handle(k)
		} else {
			up()
		}
		return
	case k.is(pk.Open):
		if k.is(pk.Take) && p.typing() && !p.name.empty() {
			if n := p.name.String(); n == "." || n == ".." {
				p.note = "that is not a file name"
				return
			}
			m.pickDone(filepath.Join(p.dir, p.name.String()))
			return
		}
		if n > 0 {
			m.pickActivate(p.entries[p.cursor])
		}
		return
	}
	if p.typing() {
		if k.text != "" {
			p.name.insert(strings.NewReplacer("/", "", string(filepath.Separator), "").Replace(k.text))
		}
		return
	}
	switch {
	case k.is(pk.VimDown):
		move(p.cursor + 1)
	case k.is(pk.VimUp):
		move(p.cursor - 1)
	case k.is(pk.VimParent):
		up()
	case k.is(pk.VimOpen):
		if n > 0 {
			m.pickActivate(p.entries[p.cursor])
		}
	case k.is(pk.VimTop):
		move(0)
	case k.is(pk.VimEnd):
		move(n - 1)
	case k.is(pk.Dot):
		p.hidden = !p.hidden
		p.load()
	case k.is(pk.Choose):
		if p.wantsDir() {
			m.pickDone(p.dir)
		}
	}
}

// wantsDir reports that the picker chooses a directory.
func (p *picker) wantsDir() bool { return p.spec.Kind == uihint.KindDir }

// pickActivate descends into a directory, goes up for "..", or chooses a file.
// A symbolic link is followed or chosen only on the second Enter, after its
// target was shown.
func (m *model) pickActivate(e pentry) {
	p := m.picker
	if e.parent {
		p.dir = filepath.Dir(p.dir)
		p.load()
		return
	}
	full := filepath.Join(p.dir, e.name)
	if e.link != "" && p.confirm != full {
		p.confirm = full
		p.note = CleanLine(e.name) + " is a symbolic link to " + CleanLine(e.link) + ": press Enter again to use it"
		return
	}
	if e.dir {
		next := full
		if e.link != "" {
			if r, err := filepath.EvalSymlinks(full); err == nil {
				next = r
			}
		}
		p.dir = next
		p.load()
		return
	}
	m.pickDone(full)
}

// pickDone puts the chosen path in the field and closes the picker.
func (m *model) pickDone(path string) {
	p := m.picker
	m.picker = nil
	if p.onDone != nil {
		p.onDone(path)
		return
	}
	p.field.text.set(path)
	p.field.cyc = nil
}

// pickerView draws the picker in the body: a panel titled with what it chooses,
// the directory as a breadcrumb (its first parts go when it is long: the end
// says where it is), and the entries, each with its kind as a word (dir, file,
// link) and a directory with its "/", the one under the cursor with the cursor
// mark. A link shows its target; a note (a link waiting for its second enter,
// a directory that cannot be read) is a banner under the list.
//
// spec: SPO-Xmail-IF-724
func (m *model) pickerView() ([]string, keys) {
	t := m.th
	p := m.picker
	what := map[uihint.Kind]string{uihint.KindFile: "choose a file", uihint.KindNewFile: "choose or name a file", uihint.KindDir: "choose a directory"}[p.spec.Kind]
	if len(p.spec.Exts) > 0 {
		what += " (" + CleanLine(strings.Join(p.spec.Exts, " ")) + ")"
	}
	w := ui.ContentWidth(m.w)
	inner := w - 4
	var foot []string
	if p.typing() {
		foot = append(foot, "", "file name: "+p.name.view()+ui.Cursor(t))
	}
	if p.note != "" {
		tone := theme.Danger
		if p.confirm != "" {
			tone = theme.Warn
		}
		foot = append(foot, ui.Banner(t, tone, CleanLine(p.note), inner)...)
	}
	head := []string{ui.Breadcrumb(t, pathParts(CleanLine(p.dir)), inner), ""}
	rows := max(m.bodyHeight()-2-len(head)-len(foot), 1)
	view := rows
	if len(p.entries) > rows {
		view = max(rows-1, 1) // a row for where the view is
	}
	start := 0
	if p.cursor >= view {
		start = p.cursor - view + 1
	}
	var list []string
	for i := start; i < len(p.entries) && i < start+view; i++ {
		list = append(list, ui.ListRow(t, pickerLabel(p.entries[i]), i == p.cursor, inner))
	}
	if len(p.entries) == 0 {
		list = append(list, t.Faint.Render("  nothing here"))
	}
	if len(p.entries) > rows {
		list = append(list, t.Faint.Render("  "+ui.Position(start, len(list), len(p.entries))))
	}
	body := append(append(head, padRows(list, rows)...), foot...)
	hidden := "hidden shown"
	if !p.hidden {
		hidden = "hidden not shown"
	}
	return ui.Panel(t, what, body, w), keys{note: hidden}
}

// pickerLabel is an entry of the picker: its kind as a word, its name (a
// directory with "/") and, for a link, where it points.
func pickerLabel(e pentry) string {
	kind := "file"
	switch {
	case e.parent:
		kind = "up"
	case e.link != "":
		kind = "link"
	case e.dir:
		kind = "dir"
	}
	label := CleanLine(e.name)
	if e.dir {
		label += "/"
	}
	if e.link != "" {
		label += " -> " + CleanLine(e.link)
	}
	return fmt.Sprintf("%-4s  %s", kind, label)
}

// pathParts are the levels of a path for a breadcrumb: "/" and then each
// directory.
func pathParts(p string) []string {
	var out []string
	if filepath.IsAbs(p) {
		out = append(out, string(filepath.Separator))
	}
	for _, s := range strings.Split(p, string(filepath.Separator)) {
		if s != "" {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		out = []string{p}
	}
	return out
}
