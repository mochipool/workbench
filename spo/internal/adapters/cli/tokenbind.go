package cli

// A stored provider API key belongs to one endpoint (app/providerkey). What is
// here is the endpoint that config.toml names and what the operator is told.

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/providerkey"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// endpointOrigin is the part of an endpoint a key is bound to: the scheme, the
// host in lower case and the port, without the scheme's default port.
func endpointOrigin(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", errors.New("the endpoint is not an absolute http(s) URL")
	}
	host := strings.ToLower(u.Host)
	if u.Scheme == "https" {
		host = strings.TrimSuffix(host, ":443")
	} else {
		host = strings.TrimSuffix(host, ":80")
	}
	return u.Scheme + "://" + host, nil
}

// providerEndpoint is the endpoint a command of this configuration would send
// the provider's key to; "" when the provider has none.
func providerEndpoint(cfg WorkspaceConfig, presetKoios, kind string) string {
	switch kind {
	case "koios":
		if cfg.Koios != nil && cfg.Koios.URL != "" {
			return cfg.Koios.URL
		}
		return presetKoios
	case "ogmios":
		if cfg.Ogmios != nil {
			return cfg.Ogmios.URL
		}
	}
	return ""
}

// keyFor returns the stored key of a provider when it may be sent to the
// configured endpoint, and nil otherwise, after saying why on stderr. The
// command goes on without the key. The caller destroys what is returned.
func (a *app) keyFor(cmd *cobra.Command, s *session, o WireOptions, kind, record string) (*secret.Buffer, error) {
	vault, ok := s.Store.(ports.NamedVault)
	if !ok {
		return nil, nil
	}
	// A file others can change does not say where a key goes (as for Vault and
	// KMS). A platform that cannot check the file at all is left to the binding.
	want, noEndpoint := endpointOrigin(providerEndpoint(o.Config, o.Preset.KoiosURL, kind))
	if o.Config.RewriteRefusal != nil || noEndpoint != nil {
		want = "" // no key is released
	}
	f, err := providerkey.Find{Store: s.Store, Vault: vault}.Run(cmd.Context(), record, want)
	if err != nil || !f.Stored {
		return nil, err
	}
	withheld := func(format string, args ...any) {
		fmt.Fprintf(a.d.Err, "The stored %s API key is NOT sent: "+format+"\n", append([]any{providerTitle(kind)}, args...)...)
	}
	switch {
	case f.Key != nil:
		return f.Key, nil
	case o.Config.RewriteRefusal != nil:
		why := o.Config.BackendRefusal
		if why == nil {
			why = o.Config.RewriteRefusal
		}
		withheld("config.toml cannot be trusted to name its endpoint. %s", shown(why.Error()))
	case noEndpoint != nil: // nothing to send it to; the wiring says what is wrong
	case f.Origin == "":
		withheld("it was stored by an earlier version, without the endpoint it belongs to. config.toml names %s; if that is the endpoint you mean, store the key again with: spo provider token set %s", shown(want), kind)
	default:
		withheld("it was stored for %s, and config.toml names %s. If you changed the endpoint yourself, store the key again with: spo provider token set %s", shown(f.Origin), shown(want), kind)
	}
	return nil, nil
}
