package tui

import "testing"

// A finished command that only printed is read from its first line; one that
// asked something after it began to print, or failed, stays at its end.
//
// spec: SPO-Xmail-OUT-882
func TestFinishedOutputStartsAtTheTop(t *testing.T) {
	out := seg{segOut, []byte("step 1\n")}
	ask := seg{segPrompt, []byte("Passphrase: ")}
	for name, c := range map[string]struct {
		r    runState
		want bool
	}{
		"only printed":            {runState{segs: []seg{out, out}}, true},
		"asked first":             {runState{segs: []seg{ask, out}}, true},
		"asked after it printed":  {runState{segs: []seg{out, ask, out}}, false},
		"failed":                  {runState{segs: []seg{out}, err: errNoPrompt}, false},
		"a review keeps its rule": {runState{segs: []seg{out}, review: true}, false},
	} {
		if got := c.r.readsFromTop(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
