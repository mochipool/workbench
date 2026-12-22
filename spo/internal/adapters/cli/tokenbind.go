package cli

// A stored provider API key belongs to one endpoint: the record holds the
// endpoint's origin beside the key, inside the sealed store, so that whoever
// can write spo.toml cannot move the key to a host of his own.

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
)

// boundTokenPrefix starts a record that names its endpoint:
// prefix, origin, NUL, key. A record without it was written by an earlier
// version: a key from --token-fd or the terminal has no NUL.
const boundTokenPrefix = "spo-bound-token/1\x00"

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

// bindToken is the record of a key stored for an endpoint.
func bindToken(origin string, key *secret.Buffer) (*secret.Buffer, error) {
	var out []byte
	err := key.Use(func(b []byte) error {
		if bytes.IndexByte(b, 0) >= 0 {
			return errors.New("the token has a NUL byte")
		}
		out = make([]byte, 0, len(boundTokenPrefix)+len(origin)+1+len(b))
		out = append(append(append(out, boundTokenPrefix...), origin...), 0)
		out = append(out, b...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return secret.Take(out), nil
}

// unbindToken splits a stored record. The key is nil for a record that names no
// endpoint. The caller destroys the key.
func unbindToken(rec *secret.Buffer) (origin string, key *secret.Buffer, err error) {
	err = rec.Use(func(b []byte) error {
		rest, ok := bytes.CutPrefix(b, []byte(boundTokenPrefix))
		if !ok {
			return nil
		}
		host, k, ok := bytes.Cut(rest, []byte{0})
		if !ok || len(k) == 0 {
			return nil
		}
		origin = string(host)
		key = secret.Take(append([]byte(nil), k...))
		return nil
	})
	return origin, key, err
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
	rec, err := a.loadToken(cmd, s, record)
	if err != nil || rec == nil {
		return nil, err
	}
	defer rec.Destroy()
	title := providerTitle(kind)
	withheld := func(format string, args ...any) {
		fmt.Fprintf(a.d.Err, "The stored %s API key is NOT sent: "+format+"\n", append([]any{title}, args...)...)
	}
	// A file others can change does not say where a key goes (as for Vault and
	// KMS). A platform that cannot check the file at all is left to the binding.
	if o.Config.RewriteRefusal != nil {
		why := o.Config.BackendRefusal
		if why == nil {
			why = o.Config.RewriteRefusal
		}
		withheld("spo.toml cannot be trusted to name its endpoint. %s", shown(why.Error()))
		return nil, nil
	}
	raw := providerEndpoint(o.Config, o.Preset.KoiosURL, kind)
	want, err := endpointOrigin(raw)
	if err != nil {
		return nil, nil // nothing to send it to; the wiring says what is wrong
	}
	origin, key, err := unbindToken(rec)
	if err != nil {
		return nil, err
	}
	switch {
	case key == nil:
		withheld("it was stored by an earlier version, without the endpoint it belongs to. spo.toml names %s; if that is the endpoint you mean, store the key again with: spo provider token set %s", shown(want), kind)
		return nil, nil
	case origin != want:
		key.Destroy()
		withheld("it was stored for %s, and spo.toml names %s. If you changed the endpoint yourself, store the key again with: spo provider token set %s", shown(origin), shown(want), kind)
		return nil, nil
	}
	return key, nil
}
