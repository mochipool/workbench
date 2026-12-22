package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/endpoint"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
)

func (a *app) providerCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "provider", Short: "Chain provider settings"}

	var (
		ep      string
		yes     bool
		timeout int
	)
	set := &cobra.Command{
		Use:   "set koios [--url URL]\n  spo provider set demeter --url URL\n  spo provider set ogmios --url URL\n  spo provider set node <socket path | tcp://host:port> [--timeout-seconds N]",
		Short: "Name a chain provider of this workspace",
		Long: `Name the node's socket ("node": a cardano-node's UNIX socket, or that socket
forwarded over TCP), Koios, or an Ogmios endpoint as a chain provider.

The node is your own: nothing is sent to a third party and there is no
confirmation to give. Node-to-client has no authentication and no encryption,
so a tcp:// address that is not loopback is accepted with a warning: tunnel
the socket (SSH, a VPN) and give the loopback end. Online mode (spo mode set
online) reads everything from the node; with a node and a web provider
configured, a web provider is asked in online mode only when you name it in
"spo provider order". This mode has never been run against a real node; see
docs/development/node-socket-checklist.md.

The default endpoint of Koios is the network's public API; --url overrides it.

"demeter" and "ogmios" both configure the one Ogmios provider ([ogmios] in
spo.toml): an Ogmios v6 hosted by Demeter (https://demeter.run), or your own.
Neither has a default endpoint: --url is required, https, or http on this
machine only. For Demeter, copy the endpoint of your Ogmios port from its
console, in the form without the API key in the host name, and store the key
with "spo provider token set demeter"; it is sent as the dmtr-api-key header.
The Ogmios provider has not been run against a live service; see
docs/development/ogmios-unconfirmed.md.

For a web provider the privacy statement is printed and you must confirm before
anything is written.

With two configured, the first in the order of preference
("spo provider order") answers reads and the other is the second source that
the reads of the harmful class (reward balance, pool registration, DRep
deposit, operational certificate counter) are checked against: without
--single-source, those commands need it to agree. The two must be different
providers.`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			kind := providerKind(args[0])
			switch kind {
			case "node":
				return a.setNodeProvider(cmd, args[1:], timeout)
			case "koios", "ogmios":
			default:
				return unknownProvider(args[0])
			}
			if len(args) != 1 {
				return fmt.Errorf("%s takes no address; give its endpoint with --url", args[0])
			}
			if err := checkProviderURL(args[0], kind, ep); err != nil {
				return err
			}
			cfg, err := a.loadConfigToSetProvider()
			if err != nil {
				return err
			}
			preset, err := a.requirePreset(cfg.Network)
			if err != nil {
				return err
			}
			target := preset.KoiosURL
			if ep != "" {
				target = strings.TrimSuffix(ep, "/")
			}
			ok, err := a.confirmProvider(cmd, args[0], target, yes)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("not confirmed; nothing was changed")
			}
			if kind == "ogmios" {
				og := &OgmiosConfig{URL: target}
				if cfg.Ogmios != nil {
					og.TokenRecord = cfg.Ogmios.TokenRecord
				}
				cfg.Ogmios = og
			} else {
				k := &KoiosConfig{URL: target}
				if cfg.Koios != nil {
					k.ParametersURL = cfg.Koios.ParametersURL
				}
				cfg.Koios = k
			}
			if err := a.saveConfig(cfg); err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "%s (%s) is a chain provider of this workspace.\n", args[0], target)
			if kind == "ogmios" {
				fmt.Fprintf(a.d.Out, "A stored API key is sent only to the endpoint it was stored for. Store one for this endpoint with: spo provider token set %s\n", args[0])
			}
			a.noteRemovedProvider(cfg)
			return nil
		},
	}
	set.Flags().StringVar(&ep, "url", "", "endpoint (koios: default the network's public API; demeter, ogmios: required)")
	set.Flags().BoolVar(&yes, "yes", false, "answer yes to the confirmation (the statement is still printed)")
	set.Flags().IntVar(&timeout, "timeout-seconds", 0, "node only: bound each operation against the node (default 30)")
	cmd.AddCommand(set)

	order := &cobra.Command{
		Use:   "order <node|koios|ogmios>...",
		Short: "Set the order of preference among the configured providers",
		Long: `Name the providers in the order they are asked. The first answers reads; the
next one is the second source of the reads that need corroboration. Every name
must be a provider that is configured, and none may be named twice: a second
source must be a different provider. "demeter" is another word for ogmios.

In online mode the node answers every read it can, and a web provider (koios,
ogmios) is asked only if it is named here: it then supplies what the node
cannot (asset holders, metadata) and is the second source of the reads that
need corroboration. Without the name, no address leaves the machine.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			cfg.Order = make([]string, len(args))
			for i, k := range args {
				cfg.Order[i] = providerKind(k)
			}
			if err := a.saveConfig(cfg); err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "Order of preference: %s.\n", strings.Join(cfg.Order, ", "))
			return nil
		},
	}
	cmd.AddCommand(order)

	token := &cobra.Command{Use: "token", Short: "API tokens of chain providers"}
	var tokenFD int
	tset := &cobra.Command{
		Use:   "set <koios|demeter|ogmios> [--token-fd N]",
		Short: "Store a provider's API token in the sealed workspace",
		Long: `Read the provider's API token without echo, or from --token-fd, and store it as a
secret record in the sealed workspace. It is not written to spo.toml and is
never printed. "demeter" and "ogmios" name the same key: it is sent as the
dmtr-api-key header.

The key is stored together with the endpoint spo.toml names now (scheme, host
and port; for Koios without a url, the network's public API), and is sent to
that endpoint and no other. After the endpoint changes, or for a key stored by
an earlier version, commands run without the key and say so: run this command
again. A spo.toml that others can change stores and releases no key.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.checkTokenCommand(args[0], false); err != nil {
				return err
			}
			rec, err := a.tokenRecord(args[0])
			if err != nil {
				return err
			}
			origin, err := a.tokenEndpoint(args[0])
			if err != nil {
				return err
			}
			s, err := a.openSealed(cmd.Context())
			if err != nil {
				return err
			}
			defer s.Close()
			var tok *secret.Buffer
			if cmd.Flags().Changed("token-fd") {
				tok, err = readFDSecret(tokenFD, "the token")
			} else {
				tok, err = a.term.ReadSecret(cmd.Context(), providerTitle(args[0])+" API token: ")
				if errors.Is(err, ErrNoTerminal) {
					err = errors.New("no terminal to ask for the token on; give it on a file descriptor with --token-fd N")
				}
			}
			if err != nil {
				return err
			}
			defer tok.Destroy()
			if tok.Len() == 0 {
				return errors.New("the token is empty")
			}
			bound, err := bindToken(origin, tok)
			if err != nil {
				return err
			}
			defer bound.Destroy()
			if err := s.Store.Update(cmd.Context(), func(w ports.NamedWriter) error { return w.PutSecret(tokenRef(rec), bound) }); err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "The %s API token is stored in the workspace for %s. It is sent there and nowhere else.\n", providerTitle(args[0]), shown(origin))
			return nil
		},
	}
	tset.Flags().IntVar(&tokenFD, "token-fd", -1, "read the token from this inherited file descriptor")
	tclear := &cobra.Command{
		Use:   "clear <koios|demeter|ogmios>",
		Short: "Remove a stored provider API token",
		Long: `Remove a stored provider API token. "blockfrost" is accepted here only, to remove
the token of that provider, which spo no longer supports.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.checkTokenCommand(args[0], true); err != nil {
				return err
			}
			rec, err := a.tokenRecord(args[0])
			if err != nil {
				return err
			}
			s, err := a.openSealed(cmd.Context())
			if err != nil {
				return err
			}
			defer s.Close()
			err = s.Store.Update(cmd.Context(), func(w ports.NamedWriter) error { return w.Delete(tokenRef(rec)) })
			if errors.Is(err, ports.ErrNotFound) {
				fmt.Fprintln(a.d.Out, "No token was stored.")
				return nil
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "The %s API token was removed.\n", providerTitle(args[0]))
			return nil
		},
	}
	token.AddCommand(tset, tclear)
	cmd.AddCommand(token)
	return cmd
}

// setNodeProvider names the node socket: spo provider set node ADDRESS.
func (a *app) setNodeProvider(cmd *cobra.Command, args []string, timeout int) error {
	if len(args) != 1 {
		return errors.New("name the node's socket: spo provider set node <socket path | unix:PATH | tcp://host:port>")
	}
	addr := strings.TrimSpace(args[0])
	if err := checkNodeAddress(addr); err != nil {
		return err
	}
	if timeout < 0 || timeout > 600 {
		return errors.New("--timeout-seconds is 1 to 600")
	}
	cfg, err := a.loadConfigToSetProvider()
	if err != nil {
		return err
	}
	cfg.Node = &NodeConfig{Address: addr, TimeoutSeconds: timeout}
	if err := a.saveConfig(cfg); err != nil {
		return err
	}
	fmt.Fprintf(a.d.Out, "The node at %s is a chain provider of this workspace. It is not contacted until a command reads the chain.\n", addr)
	a.noteRemovedProvider(cfg)
	if a.d.NodeAddressWarning != nil {
		if w := a.d.NodeAddressWarning(addr); w != "" {
			fmt.Fprintln(a.d.Err, w)
		}
	}
	if cfg.Mode != ModeOnline {
		fmt.Fprintf(a.d.Out, "The workspace mode is %s; spo mode set online makes the node the only source of chain reads.\n", cfg.Mode)
	}
	return nil
}

// checkNodeAddress accepts a socket path, unix:PATH or tcp://host:port. The
// adapter parses it again when it connects.
func checkNodeAddress(addr string) error {
	switch {
	case addr == "":
		return errors.New("the node address is empty")
	case strings.ContainsAny(addr, "\r\n\x00"):
		return errors.New("the node address has a control character")
	case strings.HasPrefix(addr, "tcp://"):
		if _, _, err := net.SplitHostPort(strings.TrimPrefix(addr, "tcp://")); err != nil {
			return fmt.Errorf("tcp address %q: want tcp://host:port", addr)
		}
	case strings.HasPrefix(addr, "unix:"):
		if strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(addr, "unix:"), "//"), "/") == "" {
			return fmt.Errorf("unix address %q names no path", addr)
		}
	case strings.Contains(addr, "://"):
		return fmt.Errorf("address scheme in %q is not supported; use a socket path or tcp://host:port", addr)
	}
	return nil
}

// removedProvider is a provider kind this program no longer has. Its name is
// accepted by "provider token clear" alone, so that a stored key can be removed.
const removedProvider = "blockfrost"

// providerKind is the kind a provider word names: "demeter" is a hosted Ogmios.
func providerKind(word string) string {
	if word == "demeter" {
		return "ogmios"
	}
	return word
}

func unknownProvider(word string) error {
	if word == removedProvider {
		return errors.New("Blockfrost support was removed from spo: the service has shut down; use: spo provider set demeter --url URL")
	}
	return fmt.Errorf("unknown provider %q; the chain providers are node, koios and ogmios (demeter: an Ogmios hosted by Demeter)", word)
}

func providerTitle(provider string) string {
	switch provider {
	case "demeter":
		return "Demeter"
	case "ogmios":
		return "Ogmios"
	case removedProvider:
		return "Blockfrost"
	}
	return "Koios"
}

// checkProviderURL checks --url before it is printed or stored.
func checkProviderURL(word, kind, raw string) error {
	if raw == "" {
		if kind == "ogmios" {
			return fmt.Errorf("%s has no default endpoint: give yours with: spo provider set %s --url URL", word, word)
		}
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("--url must be an absolute http(s) URL")
	}
	if kind != "ogmios" {
		return nil
	}
	if endpoint.HasDemeterKey(raw) {
		return errors.New("this endpoint has the API key in its host name, which would put the key in spo.toml and in name lookups: give the endpoint without the key, and store the key with: spo provider token set demeter")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("--url must not carry credentials, a query or a fragment; store an API key with: spo provider token set " + word)
	}
	if _, loopback := endpoint.Host(raw); u.Scheme != "https" && !loopback {
		return errors.New("--url must be https: the API key and your queries would cross the network in the clear (http is accepted for this machine only)")
	}
	return nil
}

// loadConfigToSetProvider is loadConfig for the command that names a provider:
// a file that still names the removed provider is accepted, and loses it when
// the command writes.
func (a *app) loadConfigToSetProvider() (WorkspaceConfig, error) {
	load := a.d.Config.LoadMigrating
	if load == nil {
		load = a.d.Config.Load
	}
	return a.loadConfigWith(load)
}

func (a *app) noteRemovedProvider(cfg WorkspaceConfig) {
	if cfg.RemovedProvider {
		fmt.Fprintf(a.d.Out, "The settings of Blockfrost, which spo no longer supports, were removed from %s. If its token is stored in the workspace, remove it with: spo provider token clear %s\n", configFile, removedProvider)
	}
}

// tokenRecord is the name of the Secret record that holds a provider's token:
// the provider's own name, or for Ogmios the one spo.toml gives.
func (a *app) tokenRecord(provider string) (string, error) {
	kind := providerKind(provider)
	if kind != "ogmios" {
		return kind, nil
	}
	cfg, err := a.loadConfig()
	if err != nil {
		return "", err
	}
	if cfg.Ogmios != nil && cfg.Ogmios.TokenRecord != "" {
		return cfg.Ogmios.TokenRecord, nil
	}
	return kind, nil
}

// tokenEndpoint is the origin a key of the provider is stored for: that of the
// endpoint spo.toml names now, when the file can be trusted to name it.
func (a *app) tokenEndpoint(provider string) (string, error) {
	cfg, err := a.loadConfig()
	if err != nil {
		return "", err
	}
	if cfg.RewriteRefusal != nil {
		return "", fmt.Errorf("the key would be bound to the endpoint this file names, and the file cannot be trusted: %w", cfg.RewriteRefusal)
	}
	var presetKoios string
	if providerKind(provider) == "koios" && (cfg.Koios == nil || cfg.Koios.URL == "") {
		preset, err := a.requirePreset(cfg.Network)
		if err != nil {
			return "", err
		}
		presetKoios = preset.KoiosURL
	}
	origin, err := endpointOrigin(providerEndpoint(cfg, presetKoios, providerKind(provider)))
	if err != nil {
		return "", fmt.Errorf("a key is stored for one endpoint and %s has none here; name it first with: spo provider set %s --url URL", providerTitle(provider), provider)
	}
	return origin, nil
}

func (a *app) checkTokenCommand(provider string, clear bool) error {
	switch kind := providerKind(provider); {
	case kind == "node":
		return errors.New("the node socket has no API token")
	case kind == "koios", kind == "ogmios", clear && kind == removedProvider:
	default:
		return unknownProvider(provider)
	}
	if !providerTokenKind.Known() {
		return errors.New("storing provider tokens needs an artefact kind (provider.token, secret) that ports does not define yet; nothing was read")
	}
	return nil
}

func (a *app) modeCommand() *cobra.Command {
	cmd := &cobra.Command{Use: "mode", Short: "The workspace's mode of operation"}
	cmd.AddCommand(&cobra.Command{
		Use:   "set <online|light|offline>",
		Short: "Change the mode in spo.toml",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			switch args[0] {
			case ModeOnline, ModeLight, ModeOffline:
			default:
				return fmt.Errorf("mode %q is not one of online, light, offline", args[0])
			}
			cfg.Mode = args[0]
			if err := a.saveConfig(cfg); err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "Mode is now %s.\n", cfg.Mode)
			return nil
		},
	})
	return cmd
}

// printHosts lists the hosts a configuration can contact and what names each.
//
// spec: SPO-Xhosts-OUT-001
func printHosts(w io.Writer, env *Env, mode string) {
	fmt.Fprintln(w, "\nHosts that commands can contact here:")
	for _, h := range env.Hosts {
		by := "a default you did not choose: " + h.Setting + " names another"
		if h.Chosen {
			by = h.Setting
		}
		fmt.Fprintf(w, "  %s\n      %s (%s)\n", shown(h.URL), h.For, by)
	}
	switch {
	case mode == ModeOffline && len(env.Hosts) == 0:
		fmt.Fprintln(w, "  none: offline mode makes no network request")
	case mode == ModeOffline:
		fmt.Fprintln(w, "  no other: offline mode asks nothing of the chain, of a web service or of a peer")
	case len(env.Hosts) == 0:
		fmt.Fprintln(w, "  none")
	}
}

func (a *app) capabilitiesCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "capabilities",
		Short: "List what this workspace's configuration can do, and what it cannot and why",
		Long: `Print the capabilities of the environment commands run in: which chain
capabilities exist and which provider supplies each, which are absent and
why, every host that commands can contact with the setting that names it, and
the signers. It is computed from the same environment the commands
use, without the network and without opening the workspace.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			if a.d.Wire == nil {
				return errors.New("capabilities are not available in this build")
			}
			o, genesisWhy, err := a.wireOptions(cmd, &chainFlags{}, true)
			if err != nil {
				return err
			}
			env, err := a.d.Wire(nil, o)
			if err != nil {
				return err
			}
			defer env.Close()
			env.Absent(CapGenesis, genesisWhy)
			w := a.d.Out
			fmt.Fprintf(w, "Workspace %s: network %s, mode %s\n\nChain capabilities:\n", a.workspace, cfg.Network, cfg.Mode)
			chainCaps := []Cap{CapTip, CapSync, CapOpCertCount, CapParams, CapUtxos, CapRewards, CapPools, CapDReps, CapCrossCheck, CapPoolCross, CapOpCertCross, CapSubmit, CapQueue, CapTxStatus, CapCalidusRead, CapAdaHandle, CapPollQuestion, CapTokenRegistry, CapPoolInfo, CapPoolUpdates}
			chainCaps = append(chainCaps, GovernanceChainCaps...)
			var absent []Cap
			for _, c := range chainCaps {
				if !env.Has(c) {
					absent = append(absent, c)
					continue
				}
				src := env.Source(c)
				if src == "" {
					src = "local"
				}
				line := fmt.Sprintf("  %-20s %s", c, src)
				if ep := env.Endpoints[src]; ep != "" {
					line += " (" + ep + ")"
				}
				fmt.Fprintln(w, line)
			}
			if len(absent) > 0 {
				fmt.Fprintln(w, "\nNot available:")
				for _, c := range absent {
					fmt.Fprintf(w, "  %-20s %s\n", c, env.Reason(c))
				}
			}
			printHosts(w, env, cfg.Mode)
			fmt.Fprintln(w, "\nLocal:")
			local := append([]Cap{CapClock, CapGenesis, CapKesKeys, CapVrfKeys, CapColdKeys, CapPaymentKeys, CapStakeKeys, CapMnemonics, CapDeriver, CapAddressMake, CapAddress, CapMinOut, CapFees, CapBodies, CapAssemble, CapCerts, CapCertDecode, CapPoolCerts, CapPoolCertDecode, CapMetaHash, CapTxID, CapTxView, CapMetaFiles, CapMsgEncrypt, CapPolicyID, CapKeyCrypto, CapVKeyDerive, CapCalidusKeys, CapVotingKeys, CapVotingQR, CapSignatures, CapBundle, CapEras, CapFileSink, CapAttach, CapMetaFetch, CapTickers, CapHardware, CapBLSKeys, CapRegistrySigning, CapLogoFiles, CapVKeyEnvelope, CapVrfVKey}, GovernanceLocalCaps...)
			for _, c := range local {
				if env.Has(c) {
					fmt.Fprintf(w, "  %-20s yes\n", c)
				} else {
					fmt.Fprintf(w, "  %-20s no: %s\n", c, env.Reason(c))
				}
			}
			if env.AnchorFetcher != nil || env.Metadata != nil {
				fmt.Fprintln(w, "\nNetwork reads to hosts the chain names:")
				fmt.Fprintln(w, "  anchor documents and pool metadata are fetched from the URL a chain record gives, in every mode that")
				fmt.Fprintln(w, "  fetches them, including online mode (the node does not hold them). That host learns your address and the")
				fmt.Fprintln(w, "  time of the request. The command prints the host before its first such fetch.")
			}
			if env.SameHostOK {
				fmt.Fprintln(w, "\nProvider independence:")
				fmt.Fprintln(w, "  same_host_ok = true: two sources of a cross-check may share a host. The check no longer shows that they")
				fmt.Fprintln(w, "  are different operators with different chain followers.")
				if n := env.SharedHostNote(); n != "" {
					fmt.Fprintln(w, "  In use now: "+shown(n)+".")
				}
			}
			fmt.Fprintln(w, "\nSigners:")
			if len(env.SignerKinds) == 0 {
				fmt.Fprintln(w, "  none")
			}
			for _, s := range env.SignerKinds {
				name, lines := signerProfile(s)
				fmt.Fprintf(w, "  %s\n", name)
				for _, l := range lines {
					fmt.Fprintf(w, "    %s\n", l)
				}
			}
			return nil
		},
	}
}
