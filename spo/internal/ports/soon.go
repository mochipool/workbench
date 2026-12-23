package ports

import "context"

type soonKey struct{}

// Soon marks the writes of ctx as ones whose loss is harmless: they record what
// can be found out again. On a workspace that is shared in turns such a write
// returns once it is made here, and becomes part of the workspace with the next
// batch; every other write returns only when it is. Elsewhere it changes nothing.
//
// spec: SPO-Xstate-INV-011
func Soon(ctx context.Context) context.Context { return context.WithValue(ctx, soonKey{}, true) }

// IsSoon reports whether Soon made ctx.
func IsSoon(ctx context.Context) bool { v, _ := ctx.Value(soonKey{}).(bool); return v }
