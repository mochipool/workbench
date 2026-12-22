package peerlink

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// RelayKeys are the tunnel keys that a private relay must admit so that this device
// can be reached there.
type RelayKeys struct {
	Label   string        // of this device
	Own     party.NodeKey // the key it listens under
	Callers []RelayCaller
}

// RelayCaller is an active party and the key it dials this device under.
type RelayCaller struct {
	Name        string
	Listen, Key party.NodeKey
}

// RelayKeys works them out from the registry.
//
// spec: SPO-Xrelay-IF-002, SPO-Xrelay-IF-003
func (s Service) RelayKeys(ctx context.Context) (RelayKeys, error) {
	var out RelayKeys
	if err := s.Store.View(ctx, func(r ports.NamedReader) error {
		_, id, err := s.own(r)
		out.Label = id.Label
		return err
	}); err != nil {
		return RelayKeys{}, err
	}
	ro, err := s.Roster(ctx)
	if err != nil {
		return RelayKeys{}, err
	}
	out.Own = ro.Listen
	for _, p := range ro.Peers {
		k, err := s.PeerDial(p.Listen)
		if err != nil {
			return RelayKeys{}, err
		}
		out.Callers = append(out.Callers, RelayCaller{Name: p.Name, Listen: p.Listen, Key: k})
	}
	return out, nil
}

// Pass is what is given to whoever runs the relay.
func (k RelayKeys) Pass() (relay.Pass, error) {
	keys := []party.NodeKey{k.Own}
	for _, c := range k.Callers {
		keys = append(keys, c.Key)
	}
	return relay.NewPass(k.Label, keys)
}
