package cli

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/mail"
)

// validText is the end of a transaction's validity as every summary, review and
// list writes it: the slot that is signed, the time it means and what is left.
//
// spec: SPO-Xparty-OUT-201
func validText(slot uint64, at, now time.Time) string {
	if at.IsZero() {
		return fmt.Sprintf("slot %d (its time is not known here)", slot)
	}
	return fmt.Sprintf("slot %d, %s (%s)", slot, mail.Clock(at), mail.Left(at, now))
}

// parseValidFor reads a duration as an operator writes one: 36h, 3d, 1d12h.
func parseValidFor(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	bad := fmt.Errorf("--valid-for %q is not a time: write for example 36h, 3d or 7d", s)
	var d time.Duration
	rest := s
	if days, after, ok := strings.Cut(s, "d"); ok {
		n, err := strconv.ParseUint(days, 10, 16)
		if err != nil {
			return 0, bad
		}
		d, rest = time.Duration(n)*24*time.Hour, after
	}
	if rest != "" {
		h, err := time.ParseDuration(rest)
		if err != nil || h < 0 {
			return 0, bad
		}
		d += h
	}
	if d <= 0 {
		return 0, bad
	}
	return d, nil
}

// slotTime is when a slot starts, zero when this mode cannot tell.
func (e *Env) slotTime(ctx context.Context, slot uint64) time.Time {
	if e == nil || e.Genesis == nil {
		return time.Time{}
	}
	g, err := e.Genesis.Genesis(ctx)
	if err != nil {
		return time.Time{}
	}
	t, err := g.SlotTime(slot)
	if err != nil {
		return time.Time{}
	}
	return t
}

// shortValidity is the time under which asking somebody else is worth a warning: a
// night, or a peer in another time zone, does not fit in it with a margin.
const shortValidity = 48 * time.Hour

// warnValidity tells a coordinator who queues requests how long the peers have,
// and warns when that is short. again is how to start over.
//
// spec: SPO-Xparty-OUT-201
func warnValidity(w io.Writer, again string, slot uint64, at, now time.Time) {
	fmt.Fprintf(w, "The transaction is valid until %s. The answers must be back, and you must have sent it, before then.\n", validText(slot, at, now))
	if at.IsZero() || at.Sub(now) >= shortValidity {
		return
	}
	mark := "note:"
	if at.Sub(now) < 6*time.Hour {
		mark = "!!"
	}
	fmt.Fprintf(w, "%s that is short for a person who may be asleep or away. Agree on a time, or %s (every signature is made anew).\n", mark, again)
}

// registerAgain is how a pool registration gets more time.
func registerAgain(pool string) string {
	return fmt.Sprintf("start again with more of it: spo pool witness clear %s, then spo pool register %s PAYER --allow-pending --valid-for 7d", pool, pool)
}

// collectAgain is the same for a transaction collected under a name, whose time
// cannot be chosen.
func collectAgain(name string) string {
	return fmt.Sprintf("begin when everybody is there: spo tx witness clear %s, then the command that made the transaction", name)
}
