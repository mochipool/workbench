package tui

import (
	"fmt"
	"regexp"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
)

// What a command or a session prints often says what to type next. n lists
// those commands and opens the form of the one chosen, filled in. Nothing is
// run by it. A line with a bar is a peer's text and is not read, and only the
// commands of nextCommands are ever offered, so that words somebody else chose
// cannot put a form in front of the operator that moves or gives away anything.
//
// spec: SPO-Xmail-IF-049, SPO-Xmail-SEC-016

var nextCommands = map[string]bool{
	"address": true, "inbox": true, "inbox read": true, "outbox": true, "outbox export": true, "session": true, "message": true,
	"wallet new": true, "pool keys generate": true, "pool register": true, "pool metadata show": true, "stake register": true,
	"stake export-key": true, "stake import-key": true, "store backup": true,
	"party init": true, "party export": true, "party enroll": true, "party show": true, "party list": true, "party requests": true,
	"party review": true, "party request queue": true, "party card export": true, "party card import": true, "party card list": true,
	"party prove": true, "party proof accept": true, "party rotation accept": true, "party hold list": true, "party bind": true,
}

type nextList struct {
	items  []uidesk.Command
	cursor int
}

var (
	nextWord  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	nextUpper = regexp.MustCompile(`^[A-Z][A-Z0-9_|.]*$`)
)

// nextSteps are the commands the text names, each once, in the order they came.
func (m *model) nextSteps(text string) []uidesk.Command {
	var out []uidesk.Command
	seen := map[string]bool{}
	for _, line := range strings.Split(Clean(text), "\n") {
		if strings.Contains(line, "|") || strings.Contains(line, `"`) {
			continue
		}
		parts := strings.Split(" "+line, " spo ")
		for _, rest := range parts[1:] {
			if c, ok := m.nextStep(strings.Fields(rest)); ok {
				key := commandLine(c)
				if !seen[key] {
					seen[key] = true
					out = append(out, c)
				}
			}
		}
	}
	return out
}

func (m *model) nextStep(words []string) (uidesk.Command, bool) {
	var c uidesk.Command
	n, ended := m.top, false
	// the flags the TUI was started with are spelled out in a hint
	for len(words) > 1 && strings.HasPrefix(words[0], "-") {
		if words[0] == "-C" {
			words = words[1:]
		}
		words = words[1:]
	}
	// word takes the punctuation that ends a sentence off.
	word := func() (string, bool) {
		if len(words) == 0 || ended {
			return "", false
		}
		w := strings.TrimRight(words[0], ".,;:)`'")
		ended = w != words[0]
		words = words[1:]
		return w, w != ""
	}
	for len(words) > 0 && !ended {
		name := strings.TrimRight(words[0], ".,;:)`'")
		child := n.find([]string{name})
		if child == nil {
			break
		}
		word()
		n, c.Path = child, append(c.Path, name)
	}
	if !nextCommands[strings.Join(c.Path, " ")] || !n.runnable() {
		return c, false
	}
	want := len(parseUse(n.cmd.Use))
	for !ended && len(words) > 0 {
		if flag, ok := strings.CutPrefix(words[0], "--"); ok {
			words = words[1:]
			f := n.cmd.Flags().Lookup(flag)
			if f == nil || f.Value.Type() == "bool" {
				continue
			}
			if v, ok := word(); ok && nextWord.MatchString(v) && !nextUpper.MatchString(v) {
				c.Flags = append(c.Flags, "--"+flag+"="+v)
			}
			continue
		}
		if len(c.Args) >= want {
			break
		}
		v, ok := word()
		if !ok || !nextWord.MatchString(v) || nextUpper.MatchString(v) {
			break
		}
		c.Args = append(c.Args, v)
	}
	return c, true
}

func commandLine(c uidesk.Command) string {
	return "spo " + strings.Join(append(append(append([]string(nil), c.Path...), c.Args...), c.Flags...), " ")
}

// offerNext opens the list of what the text says to do next.
func (m *model) offerNext(text string) {
	if s := m.nextSteps(text); len(s) > 0 {
		m.next, m.notice = &nextList{items: s}, ""
		return
	}
	m.notice = "the text names no command to go on with"
}

func (m *model) nextKey(k keyInput) (tea.Model, tea.Cmd) {
	l := m.next
	switch {
	case k.is(km.Next.Close):
		m.next = nil
	case k.is(km.Next.Up):
		l.cursor = max(l.cursor-1, 0)
	case k.is(km.Next.Down):
		l.cursor = min(l.cursor+1, len(l.items)-1)
	case k.is(km.Next.Open):
		m.next = nil
		if r := m.run; r != nil && r.done && m.screen == scRun {
			m.leaveRun(false)
		}
		from := m.screen
		if m.openCommand(l.items[l.cursor]) && from == scForm {
			m.from = scMenu
		}
	}
	return m, nil
}

// nextView is the list of next steps in a panel: each command line as the text
// gave it, what the command does (its own short text) beside it or under it, the
// first one under the cursor when the list opens.
//
// spec: SPO-Xmail-IF-726
func (m *model) nextView() ([]string, keys) {
	t := m.th
	l := m.next
	w := min(ui.ContentWidth(m.w), formMaxWidth)
	inner := w - 4
	cmdW := 0
	for _, c := range l.items {
		cmdW = max(cmdW, ui.Width(CleanLine(commandLine(c))))
	}
	beside := cmdW+4+24 <= inner // room for what it does on the same row
	per := 1
	if !beside {
		per = 2
	}
	h := max((m.bodyHeight()-2-3)/per, 1)
	start := max(l.cursor-h+1, 0)
	var body []string
	for i := start; i < len(l.items) && i < start+h; i++ {
		c := l.items[i]
		cmd, does := CleanLine(commandLine(c)), ""
		if n := m.top.find(c.Path); n != nil {
			does = CleanLine(n.cmd.Short)
		}
		if beside {
			body = append(body, ui.ListRow(t, ui.Pad(cmd, cmdW)+"  "+t.Muted.Render(does), i == l.cursor, inner))
			continue
		}
		body = append(body, ui.ListRow(t, cmd, i == l.cursor, inner))
		if does != "" {
			body = append(body, "    "+t.Muted.Render(ui.Truncate(t, does, inner-4)))
		}
	}
	body = append(body, "", t.Faint.Render(ui.Truncate(t, "enter opens the form, filled in; nothing runs before you run it.", inner)))
	title := fmt.Sprintf("Next steps named by the text (%d)", len(l.items))
	return ui.Panel(t, title, body, w), keys{}
}
