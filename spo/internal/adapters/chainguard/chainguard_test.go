package chainguard

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
)

// node answers whether it is synced and counts how often it is asked; every other
// read of it panics, so a test sees a read that passed the gate.
type node struct {
	Node
	synced bool
	err    error
	asked  int
}

func (n *node) Source() chain.Source { return "node" }
func (n *node) Synced(context.Context) (bool, error) {
	n.asked++
	return n.synced, n.err
}
func (n *node) PoolState(context.Context, chain.PoolID) (chain.Reading[chain.PoolState], error) {
	return chain.None[chain.PoolState](), nil
}

// No state read of the gated node reaches an unsynced node, by whatever method. The
// epoch and whose counter it is are no state a decision rests on.
//
// spec: SPO-Ptx-MODE-002
func TestAnUnsyncedNodeGivesNoState(t *testing.T) {
	g := reflect.ValueOf(Gate(&node{}))
	open := map[string]bool{"Source": true, "Epoch": true, "OpCertCounterEnforced": true}
	n := 0
	for i := range g.NumMethod() {
		name, m := g.Type().Method(i).Name, g.Method(i)
		if open[name] {
			continue
		}
		in := []reflect.Value{reflect.ValueOf(context.Background())}
		for k := 1; k < m.Type().NumIn(); k++ {
			in = append(in, reflect.Zero(m.Type().In(k)))
		}
		out := m.Call(in)
		if err, _ := out[len(out)-1].Interface().(error); !errors.Is(err, chainport.ErrNotSynced) {
			t.Errorf("%s: %v", name, err)
		}
		n++
	}
	if n < 15 {
		t.Errorf("only %d reads were tried", n)
	}
}

func TestTheGateAsksUntilTheNodeIsSynced(t *testing.T) {
	ctx, n := context.Background(), &node{err: errors.New("no answer")}
	g := Gate(n)
	read := func() error { _, err := g.PoolState(ctx, chain.PoolID{}); return err }
	if err := read(); !errors.Is(err, n.err) || errors.Is(err, chainport.ErrNotSynced) {
		t.Errorf("no answer: %v", err)
	}
	n.err = nil
	if err := read(); !errors.Is(err, chainport.ErrNotSynced) {
		t.Errorf("not synced: %v", err)
	}
	n.synced = true
	if read() != nil || read() != nil || n.asked != 3 {
		t.Errorf("asked %d times", n.asked)
	}
}

type tip struct {
	at    time.Time
	err   error
	asked int
}

func (p *tip) Source() chain.Source { return "web" }
func (p *tip) TipTime(ctx context.Context) (time.Time, error) {
	p.asked++
	return p.at, errors.Join(p.err, ctx.Err())
}

type counters struct{ enforced bool }

func (counters) Source() chain.Source { return "web" }
func (counters) OpCertCounter(context.Context, chain.PoolID) (chain.Reading[uint64], error) {
	return chain.Value(uint64(7)), nil
}
func (c counters) OpCertCounterEnforced() bool { return c.enforced }

// A provider whose tip is old, unreadable or in the future reads as Unknown, with
// why; what its counter means passes through.
func TestAStaleProviderReadsAsUnknown(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := ports.ClockFunc(func() time.Time { return now })
	for name, c := range map[string]struct {
		tip tip
		why string
	}{
		"fresh":         {tip{at: now.Add(-MaxWebTipAge)}, ""},
		"old":           {tip{at: now.Add(-MaxWebTipAge - time.Second)}, "may be stale"},
		"in the future": {tip{at: now.Add(MaxWebTipAge + time.Second)}, "in the future"},
		"no answer":     {tip{err: errors.New("down")}, "cannot be read (down)"},
	} {
		r := NewFreshness(&c.tip, clock).Counters(counters{enforced: true})
		for range 2 {
			got, err := r.OpCertCounter(context.Background(), chain.PoolID{})
			if err != nil || got.IsUnknown() != (c.why != "") || !strings.Contains(got.Why(), c.why) {
				t.Errorf("%s: %v %v", name, got, err)
			}
		}
		if c.tip.asked != 1 {
			t.Errorf("%s: the tip was asked %d times", name, c.tip.asked)
		}
		if e, ok := r.(chainport.OpCertCounterEnforcer); !ok || !e.OpCertCounterEnforced() {
			t.Errorf("%s: whose counter it is was lost", name)
		}
	}
	// a read that was cancelled says nothing of the provider
	p := &tip{at: now}
	f := NewFreshness(p, clock)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if f.Stale(ctx) != "cancelled" || f.Stale(context.Background()) != "" {
		t.Error("a cancelled read was remembered")
	}
}
