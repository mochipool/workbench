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
// and warns when that is short.
//
// spec: SPO-Xparty-OUT-201
func warnValidity(w io.Writer, pool string, slot uint64, at, now time.Time) {
	warnTime(w, slot, at, now, fmt.Sprintf("Agree on a time, or start again with more of it: spo pool witness clear %s, then spo pool register %s PAYER --allow-pending --valid-for 7d (every signature is made anew).", pool, pool))
}

// warnWaiting is warnValidity for a transaction that waits under a name (spo tx
// witness). Its end cannot be chosen, so what helps is to start it again when the
// others are ready.
//
// spec: SPO-Xparty-OUT-886
func warnWaiting(w io.Writer, name string, slot uint64, at, now time.Time) {
	warnTime(w, slot, at, now, fmt.Sprintf("Agree on a time first. To start the time again: spo tx witness clear %s, then run the command that made it (every signature is made anew). Only a pool registration takes --valid-for.", name))
}

func warnTime(w io.Writer, slot uint64, at, now time.Time, more string) {
	fmt.Fprintf(w, "The transaction is valid until %s. The answers must be back, and you must have sent it, before then.\n", validText(slot, at, now))
	if at.IsZero() || at.Sub(now) >= shortValidity {
		return
	}
	mark := "note:"
	if at.Sub(now) < 6*time.Hour {
		mark = "!!"
	}
	fmt.Fprintf(w, "%s that is short for a person who may be asleep or away. %s\n", mark, more)
}
