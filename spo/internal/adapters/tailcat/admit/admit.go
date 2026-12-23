// Package admit is the allow-list of a listening tunnel engine, the only value
// an engine of this program takes as tailcat's admission hook.
//
// tailcat v0.8.0 asks Server.AllowClient about each client that is not yet
// connected, and a server with a nil hook admits everyone. A List is never nil
// where it is used and never empty: it always holds one key that nobody holds,
// so neither a hook left out nor a list emptied by revocation opens a tunnel.
// internal/archtest requires every tailcat.Server of this module to set the
// hook to a List's Contains.
package admit

import (
	"tailscale.com/types/key"

	tc "github.com/tailscale/tailcat"
)

// List is an allow-list. Make it with New: the zero value admits no one, but
// holds nothing.
type List struct {
	set    tc.KeySet
	nobody key.NodePublic
}

// New is a list of the keys given, and of one key whose private half is
// discarded here.
//
// spec: SPO-Xpeerlink-SEC-203
func New(keys ...key.NodePublic) *List {
	l := &List{nobody: key.NewNode().Public()}
	l.set.Add(l.nobody)
	for _, k := range keys {
		l.Add(k)
	}
	return l
}

// Add admits k from now on.
func (l *List) Add(k key.NodePublic) {
	if !k.IsZero() {
		l.set.Add(k)
	}
}

// Remove refuses k from now on. A client that is connected stays connected
// until the server drops it (tailcat.Server.DisconnectClient). The key nobody
// holds cannot be removed.
func (l *List) Remove(k key.NodePublic) {
	if k != l.nobody {
		l.set.Remove(k)
	}
}

// Contains is the admission hook.
func (l *List) Contains(k key.NodePublic) bool { return l.set.Contains(k) }

// Empty says whether the list holds no key at all, not even the one nobody
// holds. It is false for every List made with New.
func (l *List) Empty() bool { return !l.set.Contains(l.nobody) }
