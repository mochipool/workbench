package overview

import (
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/pool"
)

// Hostile kes-expire records and genesis values, through ParseKesExpiry and
// Compose: no panic; a pool with no expiry is unknown; a key past its expiry is
// expired, never ok; and with genesis values, a record whose periods do not fit
// the life of a key is unknown.
//
// spec: SPO-Xcustody-INV-024, SPO-Xcustody-INV-026
func FuzzAKesExpiryRecordIsJudgedSafely(f *testing.F) {
	f.Add([]byte(`{"latestKESfileindex": "001", "currentKESperiod": "10", "expireKESperiod": "72", "expireKESdate": "Thu Jan  1 00:00:00 UTC 2099"}`), int64(0), uint64(86400), uint64(62))
	f.Add([]byte(`{"latestKESfileindex": "001", "currentKESperiod": "150", "expireKESperiod": "450", "expireKESdate": "Thu Jan  1 00:00:00 UTC 2099"}`), int64(0), uint64(86400), uint64(62))
	f.Add([]byte(`{"latestKESfileindex": 2147483647, "currentKESperiod": 9223372036854775807, "expireKESperiod": "9223372036854775807", "expireKESdate": "Mon Jan  2 15:04:05 CET 2006"}`), int64(1<<40), uint64(1), uint64(1<<63))
	f.Add([]byte(`{"latestKESfileindex": " 1 ", "currentKESperiod": "0", "expireKESperiod": "0", "expireKESdate": 5}`), int64(-1<<40), uint64(0), uint64(0))
	f.Fuzz(func(t *testing.T, b []byte, nowOff int64, perKES, evol uint64) {
		e, known, err := pool.ParseKesExpiry(b, time.Local)
		if err != nil {
			return
		}
		g := testGenesis
		g.SlotsPerKESPeriod, g.MaxKESEvolutions = perKES, evol
		now := t0.Add(time.Duration(nowOff) * time.Second)
		for _, withGenesis := range []bool{true, false} {
			in := Input{Facts: Facts{Pools: []PoolFacts{{Name: "p\x1b[2J", Expiry: &e, DateKnown: known}}}, Now: now, Thresholds: pool.DefaultKesThresholds()}
			if withGenesis {
				in.Genesis = &g
			}
			ov, err := Compose(in)
			if err != nil {
				t.Fatal(err)
			}
			if len(ov.Pools) != 1 {
				t.Fatalf("%d pools", len(ov.Pools))
			}
			p := ov.Pools[0]
			if p.ExpiresAt.IsZero() && p.Severity != pool.KesUnknown {
				t.Fatalf("no expiry and severity %s", p.Severity)
			}
			if !p.ExpiresAt.IsZero() && !p.ExpiresAt.After(now) && p.Severity != pool.KesExpired {
				t.Fatalf("expired at %s (now %s) and severity %s", p.ExpiresAt, now, p.Severity)
			}
			start, exp := e.CurrentKESPeriod, e.ExpireKESPeriod
			if withGenesis && evol > 0 && (start > exp || exp-start > evol) && p.Severity != pool.KesUnknown {
				t.Fatalf("periods %d to %d with %d evolutions believed: %s", start, exp, evol, p.Severity)
			}
		}
	})
}
