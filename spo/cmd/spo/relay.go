//go:build linux || darwin

package main

import (
	"context"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/relayfile"
	relayserver "github.com/mochipool/workbench/spo/internal/adapters/tailcat/relay"
	"github.com/mochipool/workbench/spo/internal/ports/relayport"
)

func relayOps() cli.RelayOps {
	return cli.RelayOps{Certificate: relayserver.NewCertificate, File: func(dir string) relayport.File { return relayfile.Dir(dir) },
		Serve: func(ctx context.Context, c cli.RelayServe) error {
			return relayserver.Serve(ctx, relayserver.Config{State: c.State, Listen: c.Listen, STUNListen: c.STUNListen, Ready: c.Ready, Log: c.Log,
				Reload: relayfile.Dir(c.Dir).Load})
		}}
}
