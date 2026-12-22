package tui

import "testing"

// The steps of spo lost are read from their first line; other output, and a
// failed run, stay at their end.
//
// spec: SPO-Xmail-OUT-882
func TestFinishedOutputStartsAtTheTop(t *testing.T) {
	lost, other := &node{path: []string{"lost"}}, &node{path: []string{"workspace", "import"}}
	for name, c := range map[string]struct {
		r    runState
		want bool
	}{
		"instructions":  {runState{node: lost}, true},
		"other output":  {runState{node: other}, false},
		"failed":        {runState{node: lost, err: errNoPrompt}, false},
		"not a command": {runState{}, false},
	} {
		if got := c.r.readsFromTop(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
