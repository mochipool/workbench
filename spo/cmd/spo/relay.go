//go:build linux || darwin

package main

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/relayfile"
	relayserver "github.com/mochipool/workbench/spo/internal/adapters/tailcat/relay"
	"github.com/mochipool/workbench/spo/internal/domain/relay"
)

func relayOps() cli.RelayOps {
	return cli.RelayOps{NewCertificate: relayserver.NewCertificate, Create: relayfile.Create, Load: relayfile.Load, Update: relayfile.Update,
		Serve: func(ctx context.Context, c cli.RelayServe) error {
			return relayserver.Serve(ctx, relayserver.Config{State: c.State, Listen: c.Listen, STUNListen: c.STUNListen, Ready: c.Ready, Log: c.Log,
				Reload: func() (relay.State, error) { return relayfile.Load(c.Dir) }})
		}}
}
