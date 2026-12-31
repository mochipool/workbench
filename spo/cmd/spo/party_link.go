//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/partystore"
	"github.com/mochipool/workbench/spo/internal/adapters/peerlink"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat/peertunnel"
	"github.com/mochipool/workbench/spo/internal/adapters/tailcat/relay"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	domainlink "github.com/mochipool/workbench/spo/internal/domain/peerlink"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// lockTunnel keeps the tunnels of a workspace to one process: they all use the
// workspace's node key.
func lockTunnel(workspace string) (release func(), err error) {
	return peertunnel.LockFile(filepath.Join(workspace, cli.WorkspaceFile+".link.lock"))
}

// exclusiveTunnel is what `party serve` and `party connect` take before their one
// engine starts, so that neither runs beside the other or beside the peer link:
// two engines under this device's node key make it unreachable.
func exclusiveTunnel(workspace string, node *secret.Buffer) (release func(), err error) {
	k, err := tailcat.PublicKey(node)
	if err != nil {
		return nil, err
	}
	unlock, err := lockTunnel(workspace)
	if err != nil {
		return nil, err
	}
	unclaim, err := peertunnel.Claim(k)
	if err != nil {
		unlock()
		return nil, err
	}
	return func() { unclaim(); unlock() }, nil
}

type exclusiveServer struct {
	*tailcat.Server
	release func()
}

func (s *exclusiveServer) Close() error { defer s.release(); return s.Server.Close() }

type exclusiveClient struct {
	*tailcat.Client
	release func()
}

func (c *exclusiveClient) Close() error { defer c.release(); return c.Client.Close() }

// lockedLink holds the workspace's tunnel lock while the link runs. A link that
// did not stop keeps it until the process ends.
type lockedLink struct {
	peerport.Link
	release func()
}

// Tell and Told pass on: the lock changes nothing of the link.
func (l lockedLink) Tell(to party.Fingerprint, a domainlink.Activity) {
	if x, ok := l.Link.(peerport.ActivityLink); ok {
		x.Tell(to, a)
	}
}

func (l lockedLink) Told() map[party.Fingerprint]domainlink.Said {
	if x, ok := l.Link.(peerport.ActivityLink); ok {
		return x.Told()
	}
	return nil
}

func (l lockedLink) Close() error {
	err := l.Link.Close()
	if err == nil {
		l.release()
	}
	return err
}

// elsewhere is peertunnel.ErrInUse in the words a driver of the command tree knows.
type elsewhere struct{ error }

func (e elsewhere) Unwrap() error        { return e.error }
func (e elsewhere) Is(target error) bool { return target == uidesk.ErrElsewhere }

func wireLink(reg partystore.Registry, vault ports.NamedVault, workspace string, relays relayMap) cli.LinkOps {
	tunnel := func(derp string, onFault func(error)) peertunnel.Tunnel {
		return peertunnel.New(peertunnel.Config{Vault: vault, DERPMapURL: derp, AskRelay: relay.Check, Region: derpRegion, OnStuck: onFault})
	}
	return cli.LinkOps{
		Registry:   reg,
		OutboxPoll: outboxPoll,
		CheckAddress: func(derp string, address []byte, node party.NodeKey) error {
			return tunnel(derp, nil).CheckAddress(address, node)
		},
		DialKey:     tunnel("", nil).DialKey,
		PeerDialKey: tunnel("", nil).PeerDialKey,
		NewAddress: func(ctx context.Context, derp string, node, psk *secret.Buffer) (*secret.Buffer, error) {
			if err := relays.open(derp); err != nil {
				return nil, err
			}
			t := tunnel(derp, nil)
			if node != nil {
				t = t.WithNode(node)
			}
			a, err := t.NewAddress(ctx, psk)
			return a, relays.explain(derp, err)
		},
		CheckRelay: func(ctx context.Context, address string, peer *party.NodeKey) error {
			if err := relays.open(address); err != nil {
				return err
			}
			return tunnel(address, nil).CheckRelay(ctx, peer)
		},
		PeerDialKeyWith: func(node *secret.Buffer, peer party.NodeKey) (party.NodeKey, error) {
			return tunnel("", nil).WithNode(node).PeerDialKey(peer)
		},
		Hold: func() (func(), error) {
			release, err := lockTunnel(workspace)
			if errors.Is(err, peertunnel.ErrInUse) {
				return nil, elsewhere{err}
			}
			return release, err
		},
		Start: func(ctx context.Context, c cli.LinkConfig) (peerport.Link, error) {
			if relays.offline { // the relay is that of the stored address: no map is read
				return nil, errOfflineLink
			}
			release, err := lockTunnel(workspace)
			if errors.Is(err, peertunnel.ErrInUse) {
				return nil, elsewhere{err}
			}
			if err != nil {
				return nil, err
			}
			l, err := peerlink.Start(ctx, peerlink.Config{Directory: c.Directory, Tunnel: tunnel(c.DERPMapURL, c.OnFault), OnFault: c.OnFault, Activity: c.Activity})
			if err != nil {
				release()
				return nil, err
			}
			return lockedLink{l, release}, nil
		},
	}
}
