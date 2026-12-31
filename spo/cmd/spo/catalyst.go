//go:build linux || darwin

package main

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"sync"

	"github.com/mochipool/workbench/spo/internal/adapters/catalystapi"
	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
	"github.com/mochipool/workbench/spo/internal/ports/catalystport"
)

// wireCatalyst sets the reader of the Catalyst service in light and online
// mode, or records why there is none. Offline mode has none.
//
// spec: SPO-Xcatalyst-IF-561, SPO-Xcatalyst-INV-562, SPO-09a-PRE-011, SPO-09a-PRE-012
func wireCatalyst(env *cli.Env, o cli.WireOptions, w io.Writer) {
	none := func(why string) { env.Absent(cli.CapCatalystStatus, why) }
	switch {
	case o.Mode == cli.ModeOffline:
		none("offline mode makes no network request: ask the Catalyst service in light or online mode")
		return
	case o.Mode != cli.ModeLight && o.Mode != cli.ModeOnline:
		return
	case o.Config.Catalyst != nil && o.Config.Catalyst.URL == cli.HostOff:
		none("the Catalyst service is switched off ([catalyst] url in config.toml is \"off\")")
		return
	}
	url := toConfig(o.Config).CatalystURL()
	if url == "" {
		none(fmt.Sprintf("there is no Catalyst service for the %s network: set url in the [catalyst] section of config.toml", o.Config.Network))
		return
	}
	c, err := catalystapi.New(catalystapi.Config{BaseURL: url})
	if err != nil {
		none("the [catalyst] url in config.toml is unusable: " + err.Error())
		return
	}
	chosen := o.Config.Catalyst != nil && o.Config.Catalyst.URL != ""
	env.Catalyst = &announcedCatalyst{CatalystReader: c, w: w, chosen: chosen}
	env.Hosts = append(env.Hosts, cli.HostUse{URL: url, For: "Catalyst voting power (catalyst status)", Setting: "[catalyst] url", Chosen: chosen})
}

// announcedCatalyst names the host, once, before the first request.
//
// spec: SPO-Xcatalyst-OUT-563
type announcedCatalyst struct {
	catalystport.CatalystReader
	w      io.Writer
	chosen bool
	once   sync.Once
}

func (a *announcedCatalyst) say() {
	a.once.Do(func() {
		if a.w == nil {
			return
		}
		h := a.Service()
		if u, err := url.Parse(h); err == nil {
			h = u.Host
		}
		which := "which [catalyst] url names"
		if !a.chosen {
			which = "the default (not a host you configured; [catalyst] url names another or \"off\")"
		}
		fmt.Fprintf(a.w, "Asking the Catalyst service at %s, %s. It learns the keys asked about.\n", textsafe.Quote(h), which)
	})
}

func (a *announcedCatalyst) CatalystVoter(ctx context.Context, k [32]byte) (catalystport.CatalystVoter, error) {
	a.say()
	return a.CatalystReader.CatalystVoter(ctx, k)
}

func (a *announcedCatalyst) CatalystStake(ctx context.Context, k [32]byte) (catalystport.CatalystStake, error) {
	a.say()
	return a.CatalystReader.CatalystStake(ctx, k)
}
