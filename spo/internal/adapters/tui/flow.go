package tui

import (
	"context"
	"errors"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
	"github.com/mochipool/workbench/spo/internal/platform/workflow"
)

// The screen of a workflow. The engine (platform/workflow) says what comes next; this
// file opens the workspace once, asks the questions, runs each step as the command of
// the tree it is, and shows how far it is. A command asks what it always asks: a
// transaction is shown and approved in its own run.
//
// spec: SPO-Xmail-IF-740, SPO-Xmail-IF-741, SPO-Xmail-SEC-740

type flowStage int

const (
	flReady   flowStage = iota // enter goes on
	flOpening                  // the workspace is being opened (or closed, for a workflow that needs it alone)
	flReading                  // what a step changed is being read
	flBlocked                  // a constraint does not hold
	flFailed                   // the step's command refused
	flThen                     // the operator is asked whether they did their part
	flEnd
)

// flow is the workflow under way.
type flow struct {
	run   *workflow.Run
	stage flowStage
	why   error
	// answers: other answers may lift a block; offers: flags that lift a refusal.
	answers bool
	offers  []workflow.Accept
	// going: the operator started it, so the next step runs without another enter.
	going bool
	// hold: the operator went elsewhere from the output of a step.
	hold  bool
	stale bool // the facts are older than the last step
}

// formAsk makes a form ask the questions of a workflow and not the fields of a command.
type formAsk struct {
	title, intro string
	in           []workflow.Input
}

// inFlow reports that the run on the screen is a step of the workflow.
func (m *model) inFlow() bool { return m.flow != nil && m.run != nil && m.run.onLeave != nil }

// guided reports that the root offers workflows: it needs the workspace held open.
func (m *model) guided() bool { return m.opts.Desk != nil }

// ---- the root ----------------------------------------------------------------

// contextEntries are the contexts, or the workflows of the one the menu is in.
//
// spec: SPO-Xmail-IF-740
func (m *model) contextEntries() []entry {
	var out []entry
	if m.flow != nil && m.ctx == "" {
		out = append(out, entry{label: "Go on: " + m.flow.run.W.Title, short: "The workflow under way", act: func(m *model) { m.screen = scFlow }})
	}
	if m.ctx == "" && m.run != nil && m.flow == nil {
		out = append(out, m.places()[0])
	}
	for _, c := range workflow.Contexts {
		if m.ctx == "" {
			e := entry{label: c.Title + " >", short: c.Short, act: func(m *model) { m.ctx = c.ID }}
			for _, w := range c.Workflows {
				e.more = append(e.more, w.Title)
			}
			out = append(out, e)
			continue
		}
		if m.ctx != c.ID {
			continue
		}
		for _, w := range c.Workflows {
			e := entry{label: w.Title, short: w.Short, act: func(m *model) { m.startFlow(w, nil) }}
			for _, s := range w.Steps {
				e.more = append(e.more, s.Task.Title)
			}
			out = append(out, e)
		}
		if c.ID == workflow.People {
			for _, e := range m.places() {
				if strings.HasSuffix(e.label, "(s)") {
					out = append(out, e)
				}
			}
		}
	}
	return out
}

// contextTitle is the title of the context the menu is in, "" at the root.
func (m *model) contextTitle() string {
	for _, c := range workflow.Contexts {
		if c.ID == m.ctx {
			return c.Title
		}
	}
	return ""
}

// ---- going on ----------------------------------------------------------------

func (m *model) startFlow(w *workflow.Workflow, known workflow.Values) {
	if r := m.run; r != nil && !r.done {
		m.notice = "a command is still running: 6 goes back to it"
		return
	}
	m.dropRun()
	m.forget()
	m.notice = ""
	m.flow = &flow{run: workflow.Start(w, known)}
	m.screen = scFlow
	m.advance()
}

// leaveFlow ends the workflow. What was done stays done: started again, it goes on
// from there.
func (m *model) leaveFlow() {
	m.flow, m.form, m.notice = nil, nil, ""
	m.forget()
	m.screen = scMenu
}

func (m *model) forget() {
	if k, ok := m.opts.Desk.(uidesk.Keeper); ok {
		k.Forget()
	}
}

func (m *model) flowStep(on bool) {
	if k, ok := m.opts.Desk.(uidesk.Keeper); ok {
		k.Step(on)
	}
}

func (m *model) flowFacts() workflow.Facts {
	f := workflow.Facts{Network: m.status.Network, Mode: m.status.Mode}
	if g := m.desk.view.Glance; m.desk.have && g != nil {
		f.Held = g.Held
	}
	return f
}

// flowOpen makes the workspace as the workflow needs it, and reports that it is so.
func (m *model) flowOpen() bool {
	f, d := m.flow, &m.desk
	stop := func(why string) bool {
		f.stage, f.why, f.answers = flBlocked, errors.New(why), false
		return false
	}
	if f.run.W.Alone {
		switch {
		case !d.on():
			return true
		case d.linked():
			return stop("this needs the workspace for itself: stop the session first (s)")
		}
		f.stage = flOpening
		m.stopDesk()
		return false
	}
	switch {
	case !d.on():
		m.flowStep(true) // the credential given to open it is the workflow's
		m.startDesk(uihint.DeskLists, nil, nil)
		m.screen = scFlow
		if !d.on() {
			m.flowStep(false)
			why := m.notice
			m.notice = ""
			return stop(why)
		}
		f.stage = flOpening
		return false
	case !d.have:
		f.stage = flOpening
		return false
	case f.stale:
		f.stage = flReading
		m.reload()
		return false
	case d.view.Glance == nil:
		return stop("the workspace is open, and its records could not be read: spo status says why")
	}
	return true
}

// advance goes on: it opens the workspace, asks what is to be asked, and stops where
// the operator must do something. A step runs only once the operator started it.
func (m *model) advance() {
	f := m.flow
	f.why, f.offers, f.answers = nil, nil, false
	if !m.flowOpen() {
		return
	}
	err := f.run.Next(m.flowFacts())
	var r *workflow.Reason
	switch {
	case errors.As(err, &r):
		f.stage, f.why, f.answers = flBlocked, r.Err, r.Answers
	case f.run.Finished():
		f.stage = flEnd
		m.forget()
	case f.run.Missing() != nil:
		f.stage = flReady
		if !f.hold {
			m.askFlow(f.run.Missing())
		}
	default:
		f.stage = flReady
		if f.going && !f.hold {
			m.runStep()
		}
	}
	f.hold = false
}

// runStep runs the command of the next step, as the engine allows it.
func (m *model) runStep() {
	f := m.flow
	c, err := f.run.Command(m.flowFacts())
	if err != nil {
		f.stage, f.why = flBlocked, err
		return
	}
	n := m.top.find(c.Path)
	if n == nil || !n.runnable() {
		f.stage, f.why = flBlocked, errors.New("this build has no command "+strings.Join(c.Path, " "))
		return
	}
	f.going, f.stale = true, true
	if f.run.Task().Guided {
		m.openImport(n)
		m.imp.back = func(m *model, done bool) {
			if m.flow != f {
				m.screen = scMenu
				return
			}
			m.screen = scFlow
			f.stage = flReady
			if f.going = done; done {
				f.run.Succeeded()
				m.advance()
			}
		}
		return
	}
	args := append(append(append([]string(nil), m.opts.Globals...), c.Path...), c.Flags...)
	if len(c.Args) > 0 {
		args = append(append(args, "--"), c.Args...)
	}
	m.names.reset() // the command may change the names
	m.flowStep(true)
	r := m.launch(n, CleanLine(commandLine(c)), args, nil)
	r.onDone = func(m *model, _ *runState) { m.flowStep(false) }
	r.onLeave = func(m *model) { m.stepLeft(f, r.err) }
}

// stepLeft is what follows when the operator has read the output of a step.
func (m *model) stepLeft(f *flow, err error) {
	if m.flow != f {
		m.screen = scMenu
		return
	}
	m.screen = scFlow
	t := f.run.Task()
	switch {
	case errors.Is(err, context.Canceled):
		f.stage, f.going = flReady, false
	case err != nil:
		f.stage, f.why, f.going = flFailed, err, false
		f.offers, f.answers = f.run.Offers(err), len(f.run.Answered()) > 0
	case t.Then != "":
		f.stage = flThen
	default:
		f.run.Succeeded()
		m.advance()
	}
}

// flowViewed is told that the lists of the open workspace were read, flowClosed that
// the workspace was closed.
func (m *model) flowViewed() {
	f, d := m.flow, &m.desk
	if f == nil || d.loading || !d.have || m.run != nil && !m.run.done {
		return
	}
	f.stale = false
	if f.stage == flOpening || f.stage == flReading {
		m.flowStep(false)
		m.advance()
	}
}

func (m *model) flowClosed(err error) {
	f := m.flow
	if f == nil || f.stage != flOpening && f.stage != flReading {
		return
	}
	m.flowStep(false)
	if f.run.W.Alone {
		m.advance()
		return
	}
	if err == nil {
		err = errors.New("the workspace was not opened")
	}
	f.stage, f.why, f.answers, f.offers, f.going = flFailed, err, false, nil, false
}

// ---- the questions -------------------------------------------------------------

// askFlow opens the form of the questions, with the answers known so far.
func (m *model) askFlow(in []workflow.Input) {
	f := m.flow
	t := f.run.Task()
	ask := &formAsk{title: f.run.W.Title, intro: f.run.W.Short, in: in}
	if t != nil && len(t.Asks) > 0 && t.Asks[0].ID == in[0].ID {
		ask.title, ask.intro = t.Title, t.Does
	}
	fm := &form{node: &node{cmd: &cobra.Command{Use: "workflow"}, path: []string{f.run.W.ID}}, ask: ask}
	facts := m.flowFacts()
	for _, i := range in {
		x := &field{kind: kindPositional, label: i.Label, usage: i.Help, required: !i.Optional}
		switch {
		case i.Class != "":
			x.hint = &uihint.Spec{Kind: uihint.KindName, Class: i.Class}
		case i.Path != "":
			x.hint = &uihint.Spec{Kind: uihint.Kind(i.Path)}
		}
		if v, known := f.run.Values[i.ID]; known {
			x.text.set(v)
		} else if i.Default != nil {
			x.text.set(i.Default(f.run.Values, facts))
		}
		fm.fields = append(fm.fields, x)
	}
	m.form, m.screen, m.from, m.notice = fm, scForm, scFlow, ""
	m.loadNames()
}

// flowAnswered takes the form.
func (m *model) flowAnswered() {
	fm, f := m.form, m.flow
	if p := fm.problem(); p != "" {
		m.notice = p
		return
	}
	given := workflow.Values{}
	for i, in := range fm.ask.in {
		given[in.ID] = fm.fields[i].text.String()
	}
	if err := f.run.Answer(fm.ask.in, given); err != nil {
		m.notice = err.Error()
		return
	}
	m.form, m.notice, m.screen = nil, "", scFlow
	m.advance()
}

// ---- keys ----------------------------------------------------------------------

func (m *model) flowKey(k keyInput) (tea.Model, tea.Cmd) {
	f := m.flow
	if m.desk.prompt() != nil {
		m.flowPromptKey(k)
		return m, nil
	}
	fl := km.Flow
	waits := f.stage == flOpening || f.stage == flReading
	switch {
	case k.is(fl.Interrupt):
		return m.askQuit()
	case k.is(fl.Leave):
		if f.stage == flOpening {
			m.stopDesk()
		}
		m.leaveFlow()
	case waits: // what is typed ahead of a question acts as no key
	case k.is(fl.Yes) && f.stage == flThen:
		f.run.Succeeded()
		m.advance()
	case k.is(fl.No) && f.stage == flThen:
		f.stage, f.going = flReady, false
	case k.is(fl.Go):
		switch f.stage {
		case flThen: // it is a question: only y and n answer it
		case flEnd:
			m.leaveFlow()
		default:
			f.going = true
			m.advance()
		}
	case k.is(fl.Answers) && m.canReask():
		f.stage = flReady
		m.askFlow(f.run.Answered())
	case k.is(fl.Accept) && len(f.offers) > 0:
		f.run.Take(f.offers)
		f.going = true
		m.advance()
	case k.is(fl.Skip) && m.canSkip():
		if f.run.Skip() == nil {
			m.advance()
		}
	case k.is(fl.Help):
		m.openHelp()
	case k.is(fl.Quit):
		return m.askQuit()
	case f.stage != flThen:
		m.deskKey(k)
	}
	return m, nil
}

// flowPromptKey answers the question that opens the workspace.
func (m *model) flowPromptKey(k keyInput) {
	p := m.desk.prompt()
	switch {
	case k.is(km.Prompt.Cancel):
		m.stopDesk()
		m.leaveFlow()
	case k.is(km.Prompt.Answer):
		m.desk.run.prompt = nil
		r, _ := p.answer()
		p.reply <- r
	case p.secret:
		p.mask.handle(k)
	default:
		p.line.handle(k)
	}
}

func (m *model) canReask() bool {
	f := m.flow
	return f != nil && (f.stage == flReady || f.stage == flBlocked && f.answers || f.stage == flFailed && f.answers) && len(f.run.Answered()) > 0
}

func (m *model) canSkip() bool {
	f := m.flow
	if f == nil || f.run.Missing() != nil && f.stage != flReady {
		return false
	}
	t := f.run.Task()
	return t != nil && t.MaySkip != "" && (f.stage == flReady || f.stage == flFailed || f.stage == flBlocked)
}

// ---- the view --------------------------------------------------------------------

func (m *model) flowView() ([]string, keys) {
	t, f := m.th, m.flow
	w := min(ui.ContentWidth(m.w), formMaxWidth)
	inner := w - 4
	var rows []string
	from := 0
	for i, s := range f.run.W.Steps {
		mark, how, style := "  ", "", t.Muted
		switch h := f.run.How(i); {
		case h == workflow.WasPassed:
			mark, how = "- ", h
		case h != "":
			mark, how = t.OK.Render(t.Glyphs.OK)+" ", h
		case i == f.run.At():
			mark, style, from = "> ", t.Title, i
		}
		line := mark + style.Render(ui.Truncate(t, s.Task.Title, inner-2))
		if how != "" {
			line += "  " + t.Faint.Render(how)
		}
		rows = append(rows, line)
	}
	var say []string
	muted := func(s string) {
		for _, l := range ui.Wrap(s, inner) {
			say = append(say, t.Muted.Render(l))
		}
	}
	task := f.run.Task()
	if task != nil {
		muted(task.Does)
	}
	switch f.stage {
	case flOpening:
		if m.desk.prompt() == nil {
			say = append(say, m.busyMark()+" "+t.Text.Render("opening the workspace"))
		}
	case flReading:
		say = append(say, m.busyMark()+" "+t.Text.Render("reading what changed"))
	case flBlocked:
		say = append(say, ui.Banner(t, theme.Warn, CleanLine(f.why.Error()), inner)...)
	case flFailed:
		text := wrapError("this step did not finish: "+f.why.Error(), inner-ui.BannerIndent(t, theme.Danger))
		if most := max(m.bodyHeight()/3, 3); len(text) > most {
			text = text[:most]
		}
		say = append(say, ui.BannerRows(t, theme.Danger, text, inner)...)
	case flThen:
		say = append(say, ui.Banner(t, theme.Info, task.Then+" (y/n)", inner)...)
	case flEnd:
		say = append(say, ui.Banner(t, theme.OK, "Done.", inner)...)
	}
	for _, o := range f.offers {
		muted("a: go on, " + o.Says)
	}
	if m.canSkip() && (f.stage == flReady || f.stage == flFailed || f.stage == flBlocked) {
		muted("x: pass over it, because " + task.MaySkip)
	}
	if m.notice != "" {
		say = append(say, ui.Banner(t, theme.Warn, CleanLine(m.notice), inner)...)
	}
	var sheet []string
	if p := m.desk.prompt(); p != nil {
		sheet = m.promptSheet(m.desk.run, p, ui.ContentWidth(m.w))
	}
	if h := max(m.bodyHeight()-2-1-len(say)-len(sheet), 3); len(rows) > h {
		rows = scrollTo(t, rows, from, from+1, h)
	}
	body := append(append(rows, ""), say...)
	return append(ui.Panel(t, f.run.W.Title, body, w), sheet...), keys{}
}

// flowEntries are all workflows, for the search.
func (m *model) flowEntries() []entry {
	if !m.guided() || m.status.Empty {
		return nil
	}
	var out []entry
	for _, c := range workflow.Contexts {
		for _, w := range c.Workflows {
			out = append(out, entry{label: w.Title, short: w.Short, act: func(m *model) {
				m.filtering = false
				m.filter.reset()
				m.startFlow(w, nil)
			}})
		}
	}
	return out
}
