// Package workflow is the engine that leads an operator through a goal: a workflow is
// an ordered list of steps, a step is a task, and a task is a reusable component that
// knows what it asks, what must hold before it, which command it is and how one sees
// that it was done.
//
// The engine runs nothing. It says which step comes next, what is still to be asked
// for it, or why it may not go on; a driver asks, runs the command and tells how it
// ended. The constraints are checked twice, before every step: those of the workflow,
// then those of the task. The command checks once more what it needs.
//
// Nothing is kept on disk. What was done is read from the workspace (Facts), so a
// workflow that was left goes on where it stopped.
//
// spec: SPO-Xmail-IF-740, SPO-Xmail-IF-741, SPO-Xmail-IF-742
package workflow

import (
	"fmt"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
)

// What the workspace can hold under a name, as Facts say it.
const (
	Wallet      = "wallet"      // a payment address
	StakeKey    = "stake key"   // a stake account
	Pool        = "pool"        // the public cold key
	ColdKey     = "cold key"    // the key that signs for the pool, or its hardware file
	VRFKey      = "vrf key"     //
	KESWaiting  = "kes waiting" // a KES key that waits for its certificate
	Certificate = "certificate" // an operational certificate
	Settings    = "settings"    // the pool descriptor
	PoolCert    = "pool certificate"
	Registered  = "registered" // the descriptor records a registration that was confirmed
	RetireCert  = "retirement certificate"
	PoolVote    = "pool vote" // a vote file of a pool
	DRep        = "drep"
	Identity    = "identity" // this device can meet others; under the name ""
)

// Facts are what is known when a step is judged.
type Facts struct {
	Network, Mode string
	// Held are the words above by name.
	Held map[string][]string
}

// Has reports that the workspace holds what under name.
func (f Facts) Has(name, what string) bool { return slices.Contains(f.Held[name], what) }

// Values are the answers, by the id of the input. An answer is what was typed; a task
// turns it into what its command takes.
type Values map[string]string

// Input is a question of a task. Two tasks that ask the same id share the answer.
type Input struct {
	ID    string
	Label string
	Help  string
	// Class is the class of name (uihint.Class...) it completes to, Path that it is a
	// file or a directory (uihint.Kind).
	Class, Path string
	Optional    bool
	Default     func(Values, Facts) string
	// Check says in plain words what is wrong with an answer, nil for nothing. It is
	// not asked about an empty answer.
	Check func(string) error
}

// Rule is a constraint. It returns why it does not hold, nil when it does.
type Rule func(Values, Facts) error

// Task is a reusable component.
type Task struct {
	ID    string
	Title string
	Does  string // one sentence: what it does and why
	Asks  []Input
	Needs []Rule
	// Done reports from the facts that it was done before; nil when they cannot tell.
	Done    func(Values, Facts) bool
	Command func(Values) uidesk.Command
	// Then is a question to answer with yes before the next step, for what a person
	// does outside this program; "" for none.
	Then string
	// Accepts are the flags with which the command goes on although it refused, each
	// with what the operator takes on by it. One is offered only after a refusal that
	// names it, and holds for this step of this run.
	Accepts []Accept
	// MaySkip says when an operator may pass over it; "" when they may not.
	MaySkip string
	// Guided: the driver has a guide of its own for the command.
	Guided bool
}

// Accept is a flag that lifts a refusal.
type Accept struct{ Flag, Says string }

// Step is a task in a workflow.
type Step struct {
	Task *Task
	// Afresh: what the facts say of earlier runs does not count here.
	Afresh bool
	// Done takes the place of the task's.
	Done func(Values, Facts) bool
}

// Workflow is a goal of the operator.
type Workflow struct {
	ID    string
	Title string
	Short string
	Asks  []Input // what is asked before the first step
	Needs []Rule
	Steps []Step
	// Alone: its commands need the workspace for themselves, so it is not held open
	// and there are no facts.
	Alone bool
}

// Context is a group of workflows with one purpose.
type Context struct {
	ID, Title, Short string
	Workflows        []*Workflow
}

// Reason is why a run may not go on.
type Reason struct {
	Err error
	// Answers: other answers may lift it.
	Answers bool
}

func (r *Reason) Error() string { return r.Err.Error() }

// Run is a workflow under way.
type Run struct {
	W      *Workflow
	Values Values
	at     int
	taken  []string // the flags accepted for the step at
	how    []string // of each step passed: "done", "done before", "skipped"
}

// How a step was passed.
const (
	WasDone   = "done"
	WasBefore = "done before"
	WasPassed = "skipped"
)

// Start starts a workflow with the answers already known.
func Start(w *Workflow, known Values) *Run {
	v := Values{}
	for k, x := range known {
		v[k] = x
	}
	return &Run{W: w, Values: v, how: make([]string, len(w.Steps))}
}

// At is the index of the step that is next, len(Steps) at the end.
func (r *Run) At() int { return r.at }

// How says how step i was passed, "" when it was not.
func (r *Run) How(i int) string { return r.how[i] }

// Finished reports that no step is left.
func (r *Run) Finished() bool { return r.at >= len(r.W.Steps) }

// Task is the task that is next, nil at the end.
func (r *Run) Task() *Task {
	if r.Finished() {
		return nil
	}
	return r.W.Steps[r.at].Task
}

func unanswered(in []Input, v Values) bool {
	return slices.ContainsFunc(in, func(i Input) bool { _, ok := v[i.ID]; return !ok })
}

// Missing are the questions to ask now, nil when there are none. When one of a task's
// is open all of them are given, so that they are asked together.
func (r *Run) Missing() []Input {
	if unanswered(r.W.Asks, r.Values) {
		return r.W.Asks
	}
	if t := r.Task(); t != nil && unanswered(t.Asks, r.Values) {
		return t.Asks
	}
	return nil
}

// Answered are the questions whose answers the next step rests on, for a driver that
// offers to change them.
func (r *Run) Answered() []Input {
	if t := r.Task(); t != nil && len(t.Asks) > 0 {
		return t.Asks
	}
	if r.at == 0 {
		return r.W.Asks
	}
	return nil
}

// Answer takes answers to the questions in, or refuses them all with the first that
// is wrong.
func (r *Run) Answer(in []Input, given Values) error {
	for _, i := range in {
		a := strings.TrimSpace(given[i.ID])
		switch {
		case a == "" && !i.Optional:
			return fmt.Errorf("%s is needed", i.Label)
		case a == "" || i.Check == nil:
			continue
		}
		if err := i.Check(a); err != nil {
			return fmt.Errorf("%s: %w", i.Label, err)
		}
	}
	for _, i := range in {
		r.Values[i.ID] = strings.TrimSpace(given[i.ID])
	}
	return nil
}

// Next passes over the steps the facts show as done and judges the one that follows.
// It never goes back: a step that was passed stays passed. While Missing gives
// questions nothing further is judged. The error is a *Reason.
func (r *Run) Next(f Facts) error {
	for {
		if unanswered(r.W.Asks, r.Values) {
			return nil
		}
		if err := check(r.W.Needs, r.Values, f); err != nil {
			return &Reason{Err: err, Answers: r.at == 0 && len(r.W.Asks) > 0}
		}
		if r.Finished() {
			return nil
		}
		s := r.W.Steps[r.at]
		done := s.Done
		if done == nil && !s.Afresh {
			done = s.Task.Done
		}
		if done != nil && done(r.Values, f) {
			r.pass(WasBefore)
			continue
		}
		if unanswered(s.Task.Asks, r.Values) {
			return nil
		}
		if err := check(s.Task.Needs, r.Values, f); err != nil {
			return &Reason{Err: err, Answers: len(s.Task.Asks) > 0}
		}
		return nil
	}
}

func check(rules []Rule, v Values, f Facts) error {
	for _, rule := range rules {
		if err := rule(v, f); err != nil {
			return err
		}
	}
	return nil
}

func (r *Run) pass(how string) { r.how[r.at], r.taken = how, nil; r.at++ }

// Offers are the flags that would lift the refusal err of the step's command.
func (r *Run) Offers(err error) []Accept {
	t := r.Task()
	if t == nil || err == nil {
		return nil
	}
	var out []Accept
	for _, a := range t.Accepts {
		if strings.Contains(err.Error(), a.Flag) && !slices.Contains(r.taken, a.Flag) {
			out = append(out, a)
		}
	}
	return out
}

// Take accepts offers for the step that is next.
func (r *Run) Take(offers []Accept) {
	for _, a := range offers {
		if t := r.Task(); t != nil && slices.Contains(t.Accepts, a) {
			r.taken = append(r.taken, a.Flag)
		}
	}
}

// Command is the command of the next step. It is refused while something is still to
// be asked or a constraint does not hold: no driver can run a step around them.
func (r *Run) Command(f Facts) (uidesk.Command, error) {
	if err := r.Next(f); err != nil {
		return uidesk.Command{}, err
	}
	if r.Finished() || r.Missing() != nil {
		return uidesk.Command{}, fmt.Errorf("there is no step to run now")
	}
	c := r.Task().Command(r.Values)
	c.Flags = append(slices.Clone(c.Flags), r.taken...)
	return c, nil
}

// Succeeded passes the step whose command ended well.
func (r *Run) Succeeded() {
	if !r.Finished() {
		r.pass(WasDone)
	}
}

// Skip passes over a step that may be skipped.
func (r *Run) Skip() error {
	t := r.Task()
	if t == nil || t.MaySkip == "" {
		return fmt.Errorf("this step cannot be skipped")
	}
	r.pass(WasPassed)
	return nil
}
