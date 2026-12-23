package tui

import (
	"strings"
	"testing"
	"time"
)

// A secret typed for the session's question or on the locked screen is drawn as
// the one mask of every other screen: a passer-by who sees the screen learns
// that something was typed and never how much. The locked screen is the one
// most likely to be seen by somebody else.
//
// spec: SPO-Xmail-SEC-721
func TestTheSessionAndTheLockShowNoLengthOfASecret(t *testing.T) {
	r, now := lockRig(t, LockOptions{After: 15 * time.Minute})
	masked := func(where string) {
		t.Helper()
		s := r.m.render()
		if n := strings.Count(s, "•"); n != strings.Count(hiddenMask, "•") {
			t.Errorf("%s: %d bullets are drawn, the mask has %d:\n%s", where, n, strings.Count(hiddenMask, "•"), s)
		}
	}

	r.press("s")
	r.shows("Passphrase: ")
	if strings.Contains(r.m.render(), "•") {
		t.Fatalf("a mask is drawn before anything was typed:\n%s", r.m.render())
	}
	r.typ("p")
	masked("the session's question, one character")
	r.typ("w-and-a-good-deal-more")
	masked("the session's question, many characters")
	r.press("enter")
	r.shows("session ON")

	*now = now.Add(15 * time.Minute)
	r.m.Update(lockTickMsg{})
	r.press("enter")
	r.shows(lockedText, "Passphrase:")
	if strings.Contains(r.m.render(), "•") {
		t.Fatalf("a mask is drawn on the locked screen before anything was typed:\n%s", r.m.render())
	}
	r.typ("o")
	masked("the locked screen, one character")
	r.typ("pen-and-a-good-deal-more")
	masked("the locked screen, many characters")
}
