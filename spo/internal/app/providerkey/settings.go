package providerkey

import (
	"context"
	"errors"
	"strings"

	"github.com/mochipool/workbench/spo/internal/ports/providerport"
)

// Name names a web provider of the workspace in its settings.
type Name struct {
	Settings providerport.Settings
	// Koios is the public Koios of a network, for an operator who gives no endpoint.
	Koios func(network string) (url string, err error)
	// Confirm tells the operator what the provider learns, and asks.
	Confirm func(ctx context.Context, url string) (bool, error)
}

// Run returns the endpoint and the settings as they were written. word is what the
// operator calls the provider, and e is what url says of itself. The record that an
// Ogmios key is kept under and the place of Koios' parameters stay as they are named.
func (uc Name) Run(ctx context.Context, word, url string, e Endpoint) (string, providerport.Providers, error) {
	if err := CheckEndpoint(word, e); err != nil {
		return "", providerport.Providers{}, err
	}
	var target string
	after, err := edit(uc.Settings, true, func(p *providerport.Providers) error {
		def, err := uc.Koios(p.Network)
		if err != nil {
			return err
		}
		if target = def; url != "" {
			target = strings.TrimSuffix(url, "/")
		}
		ok, err := uc.Confirm(ctx, target)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("not confirmed; nothing was changed")
		}
		if Kind(word) == "ogmios" {
			og := providerport.Ogmios{URL: target}
			if p.Ogmios != nil {
				og.TokenRecord = p.Ogmios.TokenRecord
			}
			p.Ogmios = &og
			return nil
		}
		k := providerport.Koios{URL: target}
		if p.Koios != nil {
			k.ParametersURL = p.Koios.ParametersURL
		}
		p.Koios = &k
		return nil
	})
	return target, after, err
}

// NameNode names the operator's own node in the settings. Nobody is asked: nothing goes
// to a third party.
func NameNode(s providerport.Settings, n providerport.Node) (providerport.Providers, error) {
	return edit(s, true, func(p *providerport.Providers) error { p.Node = &n; return nil })
}

// SetOrder sets the order of preference among the providers the words name.
func SetOrder(s providerport.Settings, words []string) (providerport.Providers, error) {
	return edit(s, false, func(p *providerport.Providers) error {
		p.Order = make([]string, len(words))
		for i, w := range words {
			p.Order[i] = Kind(w)
		}
		return nil
	})
}

// edit is the one way to a change: settings read from a file that others could write are
// not written back, which would make them the operator's own.
//
// spec: SPO-Xunlock-PRE-051
func edit(s providerport.Settings, withoutRemoved bool, change func(*providerport.Providers) error) (after providerport.Providers, err error) {
	err = s.Edit(withoutRemoved, func(p *providerport.Providers) error {
		if err := change(p); err != nil {
			return err
		}
		after = *p
		return p.Refusal
	})
	return after, err
}
