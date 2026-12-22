package cli

import (
	"strings"
	"testing"
	"time"
)

// spec: SPO-Xparty-OUT-201
func TestValidForReadsDaysAndHours(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 0, "36h": 36 * time.Hour, "3d": 72 * time.Hour, "1d12h": 36 * time.Hour, "90m": 90 * time.Minute} {
		if got, err := parseValidFor(in); err != nil || got != want {
			t.Errorf("%q = %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"3", "0d", "-1h", "d", "1d-2h", "tomorrow", "1.5d", "0h"} {
		if got, err := parseValidFor(in); err == nil {
			t.Errorf("%q was taken as %v", in, got)
		}
	}
}

// spec: SPO-Xparty-OUT-201
func TestQueueWarnsWhenTheTimeIsShort(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	say := func(left time.Duration) string {
		var b strings.Builder
		warnValidity(&b, registerAgain("quartz"), 77, now.Add(left), now)
		return b.String()
	}
	if s := say(5 * 24 * time.Hour); !strings.Contains(s, "slot 77, 2026-12-27 10:00 UTC (5 days left)") || strings.Contains(s, "short") {
		t.Errorf("%s", s)
	}
	if s := say(27 * time.Hour); !strings.Contains(s, "note: that is short") || !strings.Contains(s, "--valid-for 7d") {
		t.Errorf("%s", s)
	}
	if s := say(3 * time.Hour); !strings.Contains(s, "!! that is short") {
		t.Errorf("%s", s)
	}
	// A vote collected under a name is not made again by registering a pool.
	var c strings.Builder
	warnValidity(&c, collectAgain("ballot"), 77, now.Add(27*time.Hour), now)
	if !strings.Contains(c.String(), "spo tx witness clear ballot") || strings.Contains(c.String(), "register") {
		t.Errorf("%s", c.String())
	}
	var b strings.Builder
	warnValidity(&b, registerAgain("quartz"), 77, time.Time{}, now)
	if !strings.Contains(b.String(), "its time is not known here") {
		t.Errorf("%s", b.String())
	}
}
