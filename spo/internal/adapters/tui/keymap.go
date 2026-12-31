package tui

import (
	"charm.land/bubbles/v2/key"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
)

// The keys of every screen, in one place. A handler asks k.is(km.X.Y); the line
// of keys at the bottom and the help (?) are drawn from the same bindings, by
// context (keyHelps). keymap_test.go fails when a handler matches a binding that
// the help of its context does not list, and when a handler compares a key with
// a literal instead of a binding.
//
// spec: SPO-Xmail-IF-702

func kb(keys []string, help, desc string) key.Binding {
	return key.NewBinding(key.WithKeys(keys...), key.WithHelp(help, desc))
}

func one(k, desc string) key.Binding { return kb([]string{k}, k, desc) }

// is reports whether the key is one of the binding's: a special or modified key
// by its name ("enter", "ctrl+c", "space"), an ordinary one by its text.
func (k keyInput) is(b key.Binding) bool {
	if !b.Enabled() {
		return false
	}
	for _, s := range b.Keys() {
		if k.name != "" {
			if s == k.name {
				return true
			}
			continue
		}
		if s == k.text {
			return true
		}
	}
	return false
}

// isAny reports whether the key is one of any of the bindings.
func (k keyInput) isAny(bs ...key.Binding) bool {
	for _, b := range bs {
		if k.is(b) {
			return true
		}
	}
	return false
}

var km = struct {
	// Everywhere outside a form, a conversation and a question.
	Global struct {
		Lock, Commands, Inbox, Outbox, Peers, Activity, Run, Session, Lists key.Binding
	}
	Menu struct {
		Quit, Interrupt, Up, Down, PgUp, PgDown, Home, End, Back, Left, Open, Backspace,
		Help, Search, Palette, VimDown, VimUp, VimBack, VimOpen, VimTop, VimEnd key.Binding
	}
	Palette struct {
		Interrupt, Up, Down, PgUp, PgDown, Home, End, Close, Open, Erase key.Binding
	}
	HelpView struct {
		Interrupt, Up, Down, PgUp, PgDown key.Binding
	}
	Form struct {
		Back, Tab, Down, Prev, Names, Pick, Run, Guided, Enter, Toggle, Erase key.Binding
	}
	Running struct {
		Cancel key.Binding
	}
	Scroll struct {
		Up, Down, PgUp, PgDown, Home, End, VimUp, VimDown, VimTop, VimEnd key.Binding
	}
	Prompt struct {
		Scroll, Cancel, Answer key.Binding
	}
	Done struct {
		Interrupt, Leave, Quit, Help, Next, Edit, VimLeave, Approve, Refuse key.Binding
	}
	List struct {
		Interrupt, Back, Up, Down, PgUp, PgDown, Home, End, Open, Quit, Help, Search,
		VimDown, VimUp, VimTop, VimEnd key.Binding
		Reply, Delete, Retry, Talk, Info, Challenge, Revoke, Handle, Card, Add, Picture key.Binding
	}
	Flow struct {
		Go, Answers, Accept, Skip, Yes, No, Leave, Interrupt, Quit, Help key.Binding
	}
	Card struct {
		Close, Interrupt key.Binding
	}
	Activity struct {
		Later, Stop, Answer, Interrupt, Back, Up, Down, PgUp, PgDown, End, Home, Quit, Next, Help key.Binding
	}
	Thread struct {
		Interrupt, Back, Up, Down, PgUp, PgDown, End, Home, Send key.Binding
	}
	Ask struct {
		Yes, No key.Binding
	}
	Unlock struct {
		Cancel, Answer key.Binding
	}
	Next struct {
		Close, Up, Down, Open key.Binding
	}
	Picker struct {
		Cancel, Up, Down, PgUp, PgDown, Home, End, Hidden, Parent, Erase, Open, Take,
		VimDown, VimUp, VimParent, VimOpen, VimTop, VimEnd, Dot, Choose key.Binding
	}
	Lock struct {
		Cancel, Answer, Quit, Unlock key.Binding
	}
	// Edit are the keys of typing, which input.go handles in every field.
	Edit struct {
		Erase, Clear, Space key.Binding
	}
	Import struct {
		Cancel, Enter, Up, Down, Pick, Read, Erase, Type, PickO, Remove, Deeper, Shallower,
		VimDown, VimUp, Toggle, ToggleX, Rename, All, None, Plan, PgUp, PgDown, Import, Manifest key.Binding
	}
}{}

func init() {
	g := &km.Global
	g.Lock = one("ctrl+l", "lock the screen")
	g.Commands = one("1", "home")
	g.Inbox = one("2", "inbox")
	g.Outbox = one("3", "outbox")
	g.Peers = one("4", "peers")
	g.Activity = one("5", "activity")
	g.Run = one("6", "the running or finished command")
	g.Session = one("s", "start or stop the session")
	g.Lists = one("o", "the lists without a connection")

	mn := &km.Menu
	mn.Quit = one("q", "quit")
	mn.Interrupt = one("ctrl+c", "quit")
	mn.Up = one("up", "move up")
	mn.Down = one("down", "move down")
	mn.PgUp = one("pgup", "page up")
	mn.PgDown = one("pgdown", "page down")
	mn.Home = one("home", "first")
	mn.End = one("end", "last")
	mn.Back = one("esc", "up one level")
	mn.Left = one("left", "up one level")
	mn.Open = kb([]string{"enter", "right"}, "enter", "open")
	mn.Backspace = one("backspace", "up one level")
	mn.Help = one("?", "help")
	mn.Search = one("/", "search")
	mn.Palette = one("ctrl+k", "search")
	mn.VimDown = one("j", "move down")
	mn.VimUp = one("k", "move up")
	mn.VimBack = one("h", "up one level")
	mn.VimOpen = one("l", "open")
	mn.VimTop = one("g", "first")
	mn.VimEnd = one("G", "last")

	pa := &km.Palette
	pa.Interrupt = one("ctrl+c", "quit")
	pa.Up = one("up", "move up")
	pa.Down = one("down", "move down")
	pa.PgUp = one("pgup", "page up")
	pa.PgDown = one("pgdown", "page down")
	pa.Home = one("home", "best match")
	pa.End = one("end", "last match")
	pa.Close = one("esc", "end the search")
	pa.Open = one("enter", "open")
	pa.Erase = one("backspace", "erase; on nothing ends the search")

	hv := &km.HelpView
	hv.Interrupt = one("ctrl+c", "quit")
	hv.Up = one("up", "scroll")
	hv.Down = one("down", "scroll")
	hv.PgUp = one("pgup", "page up")
	hv.PgDown = one("pgdown", "page down")

	f := &km.Form
	f.Back = kb([]string{"esc", "ctrl+c"}, "esc", "back; secret fields are wiped")
	f.Tab = one("tab", "next field, or complete a name")
	f.Down = one("down", "next field")
	f.Prev = kb([]string{"shift+tab", "up"}, "shift+tab", "previous field")
	f.Names = one("ctrl+n", "list the names (asks the passphrase once)")
	f.Pick = one("ctrl+o", "pick a file")
	f.Run = one("ctrl+r", "run")
	f.Guided = one("ctrl+g", "guided import")
	f.Enter = one("enter", "next field; adds to a list; on Run runs")
	f.Toggle = one("space", "switch a yes/no field")
	f.Erase = one("backspace", "erase; on an empty list field removes the last")

	km.Running.Cancel = kb([]string{"ctrl+c", "esc"}, "esc", "cancel the command (twice: quit)")

	s := &km.Scroll
	s.Up = one("up", "scroll")
	s.Down = one("down", "scroll")
	s.PgUp = one("pgup", "page up")
	s.PgDown = kb([]string{"pgdown", "space"}, "pgdown", "page down")
	s.Home = one("home", "top")
	s.End = one("end", "end")
	s.VimUp = one("k", "scroll")
	s.VimDown = one("j", "scroll")
	s.VimTop = one("g", "top")
	s.VimEnd = one("G", "end")

	p := &km.Prompt
	p.Scroll = kb([]string{"pgup", "pgdown"}, "pgup/pgdown", "scroll the output")
	p.Cancel = kb([]string{"ctrl+c", "esc"}, "esc", "cancel the command")
	p.Answer = one("enter", "answer")

	d := &km.Done
	d.Interrupt = one("ctrl+c", "quit")
	d.Leave = kb([]string{"esc", "enter", "backspace", "left"}, "esc", "back")
	d.VimLeave = one("h", "back")
	d.Quit = one("q", "quit")
	d.Help = one("?", "help")
	d.Next = one("n", "next step")
	d.Edit = one("e", "run again")
	d.Approve = one("a", "approve (asks first)")
	d.Refuse = one("r", "refuse")

	l := &km.List
	l.Interrupt = one("ctrl+c", "quit")
	l.Back = kb([]string{"esc", "left", "backspace"}, "esc", "back to the home")
	l.Up = one("up", "move up")
	l.Down = one("down", "move down")
	l.PgUp = one("pgup", "page up")
	l.PgDown = one("pgdown", "page down")
	l.Home = one("home", "first")
	l.End = one("end", "last")
	l.Open = kb([]string{"enter", "right"}, "enter", "open")
	l.Quit = one("q", "quit")
	l.Help = one("?", "help")
	l.Search = kb([]string{"/", "ctrl+k"}, "/", "search")
	l.VimDown = one("j", "move down")
	l.VimUp = one("k", "move up")
	l.VimTop = one("g", "first")
	l.VimEnd = one("G", "last")
	l.Reply = one("r", "reply")
	l.Delete = one("d", "delete")
	l.Retry = one("t", "send again")
	l.Talk = one("m", "conversation")
	l.Info = one("i", "details")
	l.Challenge = one("c", "ask for a wallet proof")
	l.Revoke = one("x", "revoke")
	l.Handle = one("h", "look up the ADA Handle (asks first)")
	l.Card = one("e", "write my link card")
	l.Add = one("a", "add a peer from their card")
	l.Picture = one("v", "view their card")
	km.Card.Close = kb([]string{"esc", "enter", "q", "v"}, "esc", "back to the peers")
	km.Card.Interrupt = one("ctrl+c", "quit")

	fl := &km.Flow
	fl.Go = one("enter", "go on")
	fl.Answers = one("e", "change the answers")
	fl.Accept = one("a", "accept it and go on")
	fl.Skip = one("x", "pass over this step")
	fl.Yes = one("y", "yes, go on")
	fl.No = one("n", "not yet")
	fl.Leave = one("esc", "leave; what is done stays done")
	fl.Interrupt = one("ctrl+c", "quit")
	fl.Quit = one("q", "quit")
	fl.Help = one("?", "help")

	a := &km.Activity
	a.Later = one("esc", "answer it later")
	a.Stop = one("ctrl+c", "do not start")
	a.Answer = one("enter", "answer")
	a.Interrupt = one("ctrl+c", "quit")
	a.Back = kb([]string{"esc", "left", "backspace"}, "esc", "back to the home")
	a.Up = one("up", "scroll")
	a.Down = one("down", "scroll")
	a.PgUp = one("pgup", "page up")
	a.PgDown = one("pgdown", "page down")
	a.End = one("end", "newest")
	a.Home = one("home", "oldest")
	a.Quit = one("q", "quit")
	a.Next = one("n", "next step")
	a.Help = one("?", "help")

	th := &km.Thread
	th.Interrupt = one("ctrl+c", "quit")
	th.Back = one("esc", "back (your line is kept)")
	th.Up = one("up", "read")
	th.Down = one("down", "read")
	th.PgUp = one("pgup", "page up")
	th.PgDown = one("pgdown", "page down")
	th.End = one("end", "newest")
	th.Home = one("home", "oldest")
	th.Send = one("enter", "send")

	km.Ask.Yes = kb([]string{"y", "Y"}, "y", "yes")
	km.Ask.No = kb([]string{"n", "N", "esc", "ctrl+c"}, "n", "no")

	km.Unlock.Cancel = kb([]string{"esc", "ctrl+c"}, "esc", "cancel")
	km.Unlock.Answer = one("enter", "list the names")

	nx := &km.Next
	nx.Close = kb([]string{"ctrl+c", "esc", "n", "q"}, "esc", "back")
	nx.Up = kb([]string{"up", "k"}, "up", "move up")
	nx.Down = kb([]string{"down", "j"}, "down", "move down")
	nx.Open = one("enter", "open the form")

	pk := &km.Picker
	pk.Cancel = kb([]string{"esc", "ctrl+c"}, "esc", "cancel")
	pk.Up = one("up", "move up")
	pk.Down = one("down", "move down")
	pk.PgUp = one("pgup", "page up")
	pk.PgDown = one("pgdown", "page down")
	pk.Home = one("home", "first")
	pk.End = one("end", "last")
	pk.Hidden = one("ctrl+a", "hidden entries")
	pk.Parent = one("left", "up a directory")
	pk.Erase = one("backspace", "erase; up a directory")
	pk.Open = kb([]string{"enter", "right"}, "enter", "open or choose")
	pk.VimDown = one("j", "move down")
	pk.VimUp = one("k", "move up")
	pk.VimParent = one("h", "up a directory")
	pk.VimOpen = one("l", "open or choose")
	pk.VimTop = one("g", "first")
	pk.VimEnd = one("G", "last")
	pk.Dot = one(".", "hidden entries")
	pk.Choose = one("s", "choose this directory")
	pk.Take = one("enter", "take the typed name")

	lk := &km.Lock
	lk.Cancel = kb([]string{"ctrl+c", "esc"}, "esc", "cancel")
	lk.Answer = one("enter", "answer")
	lk.Quit = kb([]string{"ctrl+c", "q"}, "q", "quit")
	lk.Unlock = one("enter", "unlock")

	km.Edit.Erase = one("backspace", "erase")
	km.Edit.Clear = one("ctrl+u", "clear")
	km.Edit.Space = one("space", "a space")

	im := &km.Import
	im.Cancel = kb([]string{"esc", "ctrl+c"}, "esc", "back")
	im.Enter = one("enter", "take it")
	im.Up = one("up", "move up")
	im.Down = one("down", "move down")
	im.Pick = one("ctrl+o", "pick a folder")
	im.Read = kb([]string{"enter", "ctrl+r"}, "enter", "read the folders")
	im.Erase = one("backspace", "remove")
	im.Type = kb([]string{"a", "t"}, "a", "type a path")
	im.PickO = one("o", "pick a folder")
	im.Remove = kb([]string{"d", "x"}, "d", "remove")
	im.Deeper = kb([]string{"+", "="}, "+", "deeper")
	im.Shallower = one("-", "shallower")
	im.VimDown = one("j", "move down")
	im.VimUp = one("k", "move up")
	im.Toggle = one("space", "toggle")
	im.ToggleX = one("x", "toggle")
	im.Rename = one("r", "rename")
	im.All = one("a", "select all that can be imported")
	im.None = one("n", "none")
	im.Plan = kb([]string{"enter", "c"}, "enter", "plan the import")
	im.PgUp = one("pgup", "page up")
	im.PgDown = one("pgdown", "page down")
	im.Import = kb([]string{"enter", "y"}, "enter", "import")
	im.Manifest = one("m", "save as a manifest")
}

// keyCtx is what the keys mean now: a screen, or what is open over it.
type keyCtx int

const (
	ctxGlobal keyCtx = iota
	ctxMenu
	ctxPalette
	ctxHelp
	ctxForm
	ctxRunning
	ctxPrompt
	ctxDone
	ctxInbox
	ctxOutbox
	ctxPeers
	ctxActivity
	ctxActivityPrompt
	ctxThread
	ctxFlow
	ctxAsk
	ctxUnlock
	ctxNext
	ctxCard
	ctxPicker
	ctxLock
	ctxImportFolders
	ctxImportSelect
	ctxImportSummary
	ctxEditing
)

// helpItem is one line of the help: the bindings it stands for, and how it is
// drawn ("" takes the first binding's help). short puts it on the line of keys;
// when, if set, says whether it applies now.
type helpItem struct {
	keys      []key.Binding
	key, desc string
	short     bool
	when      func(*model) bool
}

func (h helpItem) hint() ui.Hint {
	k, d := h.key, h.desc
	if len(h.keys) > 0 {
		if k == "" {
			k = h.keys[0].Help().Key
		}
		if d == "" {
			d = h.keys[0].Help().Desc
		}
	}
	return ui.Hint{Key: k, Desc: d}
}

// keyHelp is the keys of a context, as the help (?) lists them.
type keyHelp struct {
	ctx   keyCtx
	title string
	note  string
	items []helpItem
}

func item(desc string, short bool, bs ...key.Binding) helpItem {
	return helpItem{keys: bs, desc: desc, short: short}
}

func itemK(k, desc string, short bool, bs ...key.Binding) helpItem {
	return helpItem{keys: bs, key: k, desc: desc, short: short}
}

func (h helpItem) only(when func(*model) bool) helpItem { h.when = when; return h }

func hasDesk(m *model) bool { return m.opts.Desk != nil }
func hasRun(m *model) bool  { return m.opts.Desk != nil && m.run != nil }
func canLockNow(m *model) bool {
	return m.opts.Lock != nil
}

// keyHelps is every context's keys. The order is the order of the help.
var keyHelps []keyHelp

func init() {
	g, mn, pa := km.Global, km.Menu, km.Palette
	keyHelps = []keyHelp{
		{ctx: ctxGlobal, title: "Everywhere outside a form, a conversation and a question", items: []helpItem{
			itemK("1-5", "home, inbox, outbox, peers, activity", false, g.Commands, g.Inbox, g.Outbox, g.Peers, g.Activity).only(hasDesk),
			item("", false, g.Run).only(hasDesk),
			item("", false, g.Session).only(hasDesk),
			item("", false, g.Lists).only(hasDesk),
			item("", false, g.Lock).only(canLockNow),
		}},
		{ctx: ctxMenu, title: "Home", note: "Each entry leads to workflows, which take you through a goal step by step. / finds every single command. On a row under Needs attention, enter opens what it needs, and runs nothing but the overview (spo status).", items: []helpItem{
			itemK("up/down", "move", true, mn.Up, mn.Down, mn.VimUp, mn.VimDown),
			itemK("pgup/pgdn", "page", false, mn.PgUp, mn.PgDown),
			itemK("home/end", "first, last", false, mn.Home, mn.End, mn.VimTop, mn.VimEnd),
			item("", true, mn.Open, mn.VimOpen),
			itemK("esc", "back", true, mn.Back, mn.Left, mn.Backspace, mn.VimBack),
			itemK("/", "search", true, mn.Search, mn.Palette),
			itemK("s", "session", true, g.Session).only(hasDesk),
			itemK("2-5", "lists", true, g.Inbox).only(hasDesk),
			itemK("?", "help", true, mn.Help),
			itemK("q", "quit", true, mn.Quit, mn.Interrupt),
		}},
		{ctx: ctxPalette, title: "Search", note: "Type to search every command and list by name and description; the best match is first.", items: []helpItem{
			itemK("up/down", "move", true, pa.Up, pa.Down),
			itemK("pgup/pgdn", "page", false, pa.PgUp, pa.PgDown),
			itemK("home/end", "best, last match", false, pa.Home, pa.End),
			item("", true, pa.Open),
			item("", true, pa.Close),
			item("", false, pa.Erase),
			itemK("ctrl+u", "clear", false),
			item("", false, pa.Interrupt),
		}},
		{ctx: ctxHelp, title: "This help", items: []helpItem{
			itemK("up/down", "scroll", true, km.HelpView.Up, km.HelpView.Down),
			itemK("pgup/pgdn", "page", true, km.HelpView.PgUp, km.HelpView.PgDown),
			itemK("any other key", "back", true),
			item("", false, km.HelpView.Interrupt),
		}},
		{ctx: ctxForm, title: "Form", items: []helpItem{
			itemK("tab/down", "next", true, km.Form.Tab, km.Form.Down),
			itemK("up", "previous", true, km.Form.Prev),
			itemK("space", "toggles", true, km.Form.Toggle),
			itemK("enter", "next or adds", true, km.Form.Enter),
			itemK("ctrl+r", "run", true, km.Form.Run),
			itemK("esc", "back", true, km.Form.Back),
			item("", false, km.Form.Names),
			item("", false, km.Form.Pick),
			item("", true, km.Form.Guided).only(func(m *model) bool { return m.guidedForm() }),
			item("", false, km.Form.Erase),
			itemK("ctrl+u", "clear the field", false),
		}},
		{ctx: ctxRunning, title: "A command that runs", items: []helpItem{
			item("", true, km.Running.Cancel),
			itemK("up/down", "scroll", true, km.Scroll.Up, km.Scroll.Down, km.Scroll.VimUp, km.Scroll.VimDown),
			itemK("pgup/pgdn", "page", false, km.Scroll.PgUp, km.Scroll.PgDown),
			itemK("home/end", "top, end", false, km.Scroll.Home, km.Scroll.End, km.Scroll.VimTop, km.Scroll.VimEnd),
			itemK("2-5", "lists, 6 back", true, g.Inbox).only(hasDesk),
		}},
		{ctx: ctxPrompt, title: "A question of the command", note: "A signing approval takes y only after you had all of it on the screen.", items: []helpItem{
			item("", true, km.Prompt.Answer),
			item("", true, km.Prompt.Scroll),
			itemK("esc or ctrl+c", "cancel the command", true, km.Prompt.Cancel),
		}},
		{ctx: ctxDone, title: "The output of a finished command", items: []helpItem{
			itemK("enter", "go on", true, km.Flow.Go).only((*model).inFlow),
			item("", true, km.Done.Leave, km.Done.VimLeave),
			item("", true, km.Done.Approve).only(func(m *model) bool { return m.run != nil && m.run.item != nil && m.run.err == nil }),
			item("", true, km.Done.Refuse).only(func(m *model) bool { return m.run != nil && m.run.item != nil }),
			item("", true, km.Done.Next).only(func(m *model) bool { return !m.inFlow() }),
			item("", true, km.Done.Edit).only(func(m *model) bool { return !m.inFlow() }),
			itemK("up/down", "scroll", false, km.Scroll.Up, km.Scroll.Down, km.Scroll.VimUp, km.Scroll.VimDown),
			itemK("pgup/pgdn", "page", false, km.Scroll.PgUp, km.Scroll.PgDown),
			itemK("home/end", "top, end", false, km.Scroll.Home, km.Scroll.End, km.Scroll.VimTop, km.Scroll.VimEnd),
			itemK("1-5", "leave the output for the list", false, g.Commands).only(hasDesk),
			itemK("o", "the lists without a connection", false, g.Lists).only(hasDesk),
			item("", true, km.Done.Help),
			itemK("q", "quit", true, km.Done.Quit, km.Done.Interrupt),
		}},
		{ctx: ctxInbox, title: "Inbox", note: "! TO DECIDE waits for your decision, * UNREAD is new; the tab counts them with the same marks. Enter on a request shows what would be signed; from 100 columns the pane beside the list shows the line, and opens nothing.", items: listItems(
			itemK("enter", "open", true, km.List.Open),
			item("", true, km.List.Reply),
			item("", true, km.List.Delete),
		)},
		{ctx: ctxOutbox, title: "Outbox", items: listItems(
			item("", true, km.List.Retry),
			itemK("d", "take out", true, km.List.Delete),
		)},
		{ctx: ctxPeers, title: "Peers", items: listItems(
			itemK("enter", "talk", true, km.List.Open),
			item("", false, km.List.Talk),
			item("", true, km.List.Info),
			itemK("v", "their card", true, km.List.Picture).only(func(m *model) bool { return m.opts.Cards }),
			itemK("c", "proof", true, km.List.Challenge),
			itemK("e", "my card", true, km.List.Card),
			itemK("a", "add", true, km.List.Add),
			item("", true, km.List.Revoke),
			item("", false, km.List.Handle),
		)},
		{ctx: ctxActivity, title: "Activity", note: "Times are UTC. A question of the session is answered here.", items: []helpItem{
			itemK("up/down", "scroll", true, km.Activity.Up, km.Activity.Down),
			itemK("pgup/pgdn", "page", false, km.Activity.PgUp, km.Activity.PgDown),
			itemK("home/end", "oldest, newest", false, km.Activity.Home, km.Activity.End),
			item("", true, km.Activity.Next),
			item("", false, km.Activity.Back),
			itemK("s", "session", true, g.Session).only(hasDesk),
			item("", true, km.Activity.Help),
			itemK("q", "quit", true, km.Activity.Quit, km.Activity.Interrupt),
		}},
		{ctx: ctxActivityPrompt, title: "A question of the session", items: []helpItem{
			item("", true, km.Activity.Answer),
			item("", true, km.Activity.Later),
			item("", true, km.Activity.Stop),
		}},
		{ctx: ctxThread, title: "Conversation", note: "Type, enter sends. What the peer wrote stands at the left under their name, what you sent is set in under \"you\"; every row of a text stands behind a | bar.", items: []helpItem{
			item("", true, km.Thread.Send),
			itemK("up/down", "read", true, km.Thread.Up, km.Thread.Down),
			itemK("pgup/pgdn", "page", false, km.Thread.PgUp, km.Thread.PgDown),
			itemK("home/end", "oldest, newest", false, km.Thread.Home, km.Thread.End),
			item("", true, km.Thread.Back),
			item("", false, km.Thread.Interrupt),
		}},
		{ctx: ctxFlow, title: "A workflow", note: "It runs its steps in order and checks before each what it needs. Every transaction is shown and asks before it is signed. Leave it at any time: started again it goes on where it stopped.", items: []helpItem{
			item("", true, km.Flow.Go).only(func(m *model) bool {
				return m.flow == nil || m.flow.stage != flThen && m.flow.stage != flOpening && m.flow.stage != flReading
			}),
			item("", true, km.Flow.Yes).only(func(m *model) bool { return m.flow != nil && m.flow.stage == flThen }),
			item("", true, km.Flow.No).only(func(m *model) bool { return m.flow != nil && m.flow.stage == flThen }),
			itemK("a", "accept", true, km.Flow.Accept).only(func(m *model) bool { return m.flow != nil && len(m.flow.offers) > 0 }),
			itemK("e", "answers", true, km.Flow.Answers).only((*model).canReask),
			itemK("x", "skip", true, km.Flow.Skip).only((*model).canSkip),
			itemK("esc", "leave", true, km.Flow.Leave),
			item("", true, km.Flow.Help),
			itemK("q", "quit", false, km.Flow.Quit, km.Flow.Interrupt),
		}},
		{ctx: ctxAsk, title: "A question of the TUI", items: []helpItem{
			item("", true, km.Ask.Yes),
			itemK("n or esc", "no", true, km.Ask.No),
		}},
		{ctx: ctxUnlock, title: "The passphrase for the names", items: []helpItem{
			item("", true, km.Unlock.Answer),
			item("", true, km.Unlock.Cancel),
		}},
		{ctx: ctxNext, title: "Next steps", note: "Nothing runs before you run it.", items: []helpItem{
			itemK("up/down", "move", true, km.Next.Up, km.Next.Down),
			item("", true, km.Next.Open),
			item("", true, km.Next.Close),
		}},
		{ctx: ctxCard, title: "The card of a peer", items: []helpItem{
			item("", true, km.Card.Close),
			item("", false, km.Card.Interrupt),
		}},
		{ctx: ctxPicker, title: "File picker", note: "A symbolic link is followed or chosen only on a second enter, after its target was shown.", items: []helpItem{
			itemK("up/down", "move", true, km.Picker.Up, km.Picker.Down, km.Picker.VimUp, km.Picker.VimDown),
			itemK("pgup/pgdn", "page", false, km.Picker.PgUp, km.Picker.PgDown),
			itemK("home/end", "first, last", false, km.Picker.Home, km.Picker.End, km.Picker.VimTop, km.Picker.VimEnd),
			item("", true, km.Picker.Open, km.Picker.VimOpen),
			itemK("left", "up", true, km.Picker.Parent, km.Picker.VimParent, km.Picker.Erase),
			item("", true, km.Picker.Choose).only(func(m *model) bool { return m.picker != nil && m.picker.wantsDir() }),
			itemK(".", "hidden", true, km.Picker.Dot).only(func(m *model) bool { return m.picker != nil && !m.picker.typing() }),
			itemK("ctrl+a", "hidden", true, km.Picker.Hidden).only(func(m *model) bool { return m.picker != nil && m.picker.typing() }),
			itemK("enter", "take the typed name, when naming a file", false, km.Picker.Take),
			item("", true, km.Picker.Cancel),
		}},
		{ctx: ctxLock, title: "Locked screen", items: []helpItem{
			item("", true, km.Lock.Unlock),
			item("", true, km.Lock.Quit),
			item("", false, km.Lock.Answer),
			item("", false, km.Lock.Cancel),
		}},
		{ctx: ctxImportFolders, title: "Guided import: folders", items: []helpItem{
			item("", true, km.Import.Type),
			itemK("o or ctrl+o", "pick a folder", true, km.Import.PickO, km.Import.Pick),
			item("", true, km.Import.Remove, km.Import.Erase),
			itemK("+ -", "depth", true, km.Import.Deeper, km.Import.Shallower),
			item("", true, km.Import.Read),
			itemK("up/down", "move", false, km.Import.Up, km.Import.Down, km.Import.VimUp, km.Import.VimDown),
			item("", true, km.Import.Cancel),
			itemK("enter", "add the path, when typing", false, km.Import.Enter),
		}},
		{ctx: ctxImportSelect, title: "Guided import: owners", items: []helpItem{
			itemK("space", "toggle", true, km.Import.Toggle, km.Import.ToggleX),
			item("", true, km.Import.Rename),
			item("", true, km.Import.All),
			item("", true, km.Import.None),
			item("", true, km.Import.Plan),
			itemK("up/down", "move", false, km.Import.Up, km.Import.Down, km.Import.VimUp, km.Import.VimDown),
			item("", true, km.Import.Cancel),
			itemK("enter", "set the name, when renaming", false, km.Import.Enter),
		}},
		{ctx: ctxImportSummary, title: "Guided import: summary", items: []helpItem{
			itemK("enter or y", "import", true, km.Import.Import),
			item("", true, km.Import.Manifest),
			itemK("up/down", "scroll", true, km.Import.Up, km.Import.Down, km.Import.VimUp, km.Import.VimDown),
			itemK("pgup/pgdn", "page", false, km.Import.PgUp, km.Import.PgDown),
			item("", true, km.Import.Cancel),
			itemK("enter", "save the manifest, when saving", false, km.Import.Enter),
		}},
		{ctx: ctxEditing, title: "Typing in a field or a question", items: []helpItem{
			item("", false, km.Edit.Erase),
			item("", false, km.Edit.Clear),
			item("", false, km.Edit.Space),
		}},
	}
}

// listItems are the keys every list has, around those of the list.
func listItems(own ...helpItem) []helpItem {
	l, g := km.List, km.Global
	out := []helpItem{
		itemK("up/down", "move", false, l.Up, l.Down, l.VimUp, l.VimDown),
		itemK("pgup/pgdn", "page", false, l.PgUp, l.PgDown),
		itemK("home/end", "first, last", false, l.Home, l.End, l.VimTop, l.VimEnd),
	}
	out = append(out, own...)
	return append(out,
		item("", false, l.Back),
		item("", false, l.Search),
		item("", true, l.Help),
		itemK("1-5", "screens", true, g.Commands).only(hasDesk),
		itemK("s", "session", false, g.Session).only(hasDesk),
		itemK("q", "quit", false, l.Quit, l.Interrupt),
	)
}

// helpOf is the help of a context.
func helpOf(c keyCtx) keyHelp {
	for _, h := range keyHelps {
		if h.ctx == c {
			return h
		}
	}
	return keyHelp{ctx: c}
}

// shortHelp is the line of keys of a context: its short items that apply now.
func (m *model) shortHelp(c keyCtx) []ui.Hint {
	var out []ui.Hint
	for _, it := range helpOf(c).items {
		if it.short && (it.when == nil || it.when(m)) {
			out = append(out, it.hint())
		}
	}
	return out
}

// bindingHint is the hint of a binding, in its own words.
func bindingHint(b key.Binding) ui.Hint {
	h := b.Help()
	return ui.Hint{Key: h.Key, Desc: h.Desc}
}

// hintAs is the hint of a binding, with what it does in a state of a screen.
func hintAs(b key.Binding, desc string) ui.Hint { return ui.Hint{Key: b.Help().Key, Desc: desc} }
