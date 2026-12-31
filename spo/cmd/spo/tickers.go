//go:build linux || darwin

package main

import (
	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/adapters/tickerlist"
)

// wireTickers sets the ticker-protection list of light and online mode: only the
// service the operator named, since there is none by default. Offline mode asks
// nobody. Each reason for its absence ends the same way, because upstream sends
// its service the protection key too (hazard H6).
//
// spec: SPO-Xhosts-IF-540, SPO-Xhosts-INV-001
func wireTickers(env *cli.Env, o cli.WireOptions) {
	const never = "; spo will never send the protection key"
	url := ""
	if t := o.Config.Tickers; t != nil && t.URL != cli.HostOff {
		url = t.URL
	}
	switch {
	case o.Mode == cli.ModeOffline:
		env.Absent(cli.CapTickers, "offline mode contacts nothing; it is asked when an online machine executes the transaction, if [tickers] url is set there"+never)
	case o.Mode != cli.ModeLight && o.Mode != cli.ModeOnline:
		env.Absent(cli.CapTickers, "no mode is configured"+never)
	case url == "":
		env.Absent(cli.CapTickers, "none is configured; to check, set url in the [tickers] section of config.toml to a service you trust"+never)
	default:
		c, err := tickerlist.New(tickerlist.Config{URL: url})
		if err != nil {
			env.Absent(cli.CapTickers, "the [tickers] url in config.toml is unusable: "+err.Error()+never)
			return
		}
		env.Tickers = c
		env.Hosts = append(env.Hosts, cli.HostUse{URL: url, For: "ticker protection list, asked before a pool registration", Setting: "[tickers] url", Chosen: true})
	}
}
