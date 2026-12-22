package mail_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

var t0 = time.Date(2026, 12, 22, 9, 30, 0, 0, time.UTC)

// Every status says what this device knows and no more: "delivered" appears only
// for an item in the state Delivered.
//
// spec: SPO-Xmail-OUT-001
func TestStatusWords(t *testing.T) {
	seen := mail.Route{LastOnline: t0.Add(-26 * time.Hour)}
	exp := t0.Add(48 * time.Hour)
	for _, c := range []struct {
		name string
		i    mail.Item
		r    mail.Route
		want string
	}{
		{"acknowledged", mail.Item{State: mail.Delivered, At: t0}, seen, "delivered to alice's device at 2026-12-22 09:30 UTC"},
		{"offline", mail.Item{State: mail.Waiting, Expires: exp}, seen, "waiting: alice has not been online since 2026-12-21 07:30 UTC"},
		{"never", mail.Item{State: mail.Waiting, Expires: exp}, mail.Route{}, "waiting: alice has not been online yet"},
		{"online", mail.Item{State: mail.Waiting, Expires: exp}, mail.Route{LastOnline: t0, Online: true}, "waiting: alice is online and it is sent next"},
		{"a stale online record is not believed", mail.Item{State: mail.Waiting, Expires: exp}, mail.Route{LastOnline: t0.Add(-time.Hour), Online: true},
			"waiting: alice has not been online since 2026-12-22 08:30 UTC"},
		{"not acknowledged", mail.Item{State: mail.Waiting, Expires: exp, LastTry: t0}, mail.Route{LastOnline: t0, Online: true},
			"waiting: alice's device did not acknowledge it at 2026-12-22 09:30 UTC; it is sent again"},
		{"a file", mail.Item{State: mail.Written, At: t0}, seen, "written to a file at 2026-12-22 09:30 UTC: this device cannot tell whether alice has it"},
		{"the older transport", mail.Item{State: mail.Sent, At: t0}, seen, "sent to alice at 2026-12-22 09:30 UTC, not acknowledged"},
		{"declined", mail.Item{State: mail.Declined, At: t0, Reason: "no"}, seen, "declined by alice at 2026-12-22 09:30 UTC: no"},
		{"expired", mail.Item{State: mail.Expired, Expires: t0}, seen, "expired at 2026-12-22 09:30 UTC: it was not delivered to alice, and it is not sent any more"},
		{"expired after a try", mail.Item{State: mail.Expired, Expires: t0, LastTry: t0}, seen,
			"expired at 2026-12-22 09:30 UTC: alice's device never acknowledged it, and it is not sent any more"},
		{"cold key", mail.Item{State: mail.Waiting, FileOnly: true}, seen, "waiting for a file: anything for a pool cold key never goes over a network (spo outbox export DIR)"},
	} {
		got := mail.Status(c.i, "alice", c.r, t0)
		if got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
		if strings.HasPrefix(got, "delivered") != (c.i.State == mail.Delivered) {
			t.Errorf("%s: says delivered without an acknowledgement: %q", c.name, got)
		}
	}
}

// spec: SPO-Xmail-INV-001
func TestTimeToLiveLimits(t *testing.T) {
	day := 24 * time.Hour
	for _, c := range []struct {
		t   party.Type
		ttl time.Duration
		ok  bool
	}{
		{party.TypeSigningRequest, 7 * day, true}, {party.TypeSigningRequest, 7*day + time.Second, false},
		{party.TypeNote, 30 * day, true}, {party.TypeNote, 30*day + time.Second, false},
		{party.TypeNote, time.Minute, true}, {party.TypeNote, time.Second, false}, {party.TypeNote, -day, false},
	} {
		if err := mail.CheckTTL(c.t, c.ttl); (err == nil) != c.ok || (err != nil && !errors.Is(err, mail.ErrTTL)) {
			t.Errorf("%s for %s: %v", c.t, c.ttl, err)
		}
	}
}

// spec: SPO-Xmail-INV-004
func TestRetryBacksOffToFiveMinutes(t *testing.T) {
	prev := time.Duration(0)
	for n := 1; n < 40; n++ {
		d := mail.RetryAfter(n)
		if d < prev || d > mail.RetryMax || d < mail.RetryBase {
			t.Fatalf("after %d failures: %s, before it %s", n, d, prev)
		}
		prev = d
	}
	if mail.RetryAfter(1) != 5*time.Second || mail.RetryAfter(2) != 10*time.Second || prev != 5*time.Minute {
		t.Errorf("%s %s ... %s", mail.RetryAfter(1), mail.RetryAfter(2), prev)
	}
}

func TestLeft(t *testing.T) {
	for d, want := range map[time.Duration]string{-1: "expired", 30 * time.Second: "less than a minute left", 90 * time.Minute: "1 h left",
		5 * time.Minute: "5 min left", 6 * 24 * time.Hour: "6 days left"} {
		if got := mail.Left(t0.Add(d), t0); got != want {
			t.Errorf("%s: %q, want %q", d, got, want)
		}
	}
}
