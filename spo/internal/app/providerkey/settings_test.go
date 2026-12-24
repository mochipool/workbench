package providerkey

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/providerport"
)

// file is a settings file in memory: it writes whatever a change leaves.
type file struct {
	p      providerport.Providers
	lost   bool
	writes int
	// withoutRemoved is what the last Edit was told
	withoutRemoved bool
}

func (f *file) Edit(withoutRemoved bool, change func(*providerport.Providers) error) error {
	if f.withoutRemoved = withoutRemoved; f.lost {
		return providerport.ErrNoSettings
	}
	p := f.p
	if err := change(&p); err != nil {
		return err
	}
	f.p, f.writes = p, f.writes+1
	return nil
}

func old() providerport.Providers {
	return providerport.Providers{Network: "preview", Mode: "light", Order: []string{"koios", "ogmios"}, Koios: &providerport.Koios{URL: "https://k", ParametersURL: "provider"},
		Ogmios: &providerport.Ogmios{URL: "https://o", TokenRecord: "mine"}, Node: &providerport.Node{Address: "/s", TimeoutSeconds: 7}}
}

func name(f *file, yes bool, asked *string) Name {
	return Name{Settings: f, Koios: func(n string) (string, error) {
		if n != "preview" {
			return "", errors.New("unknown network")
		}
		return "https://default", nil
	}, Confirm: func(_ context.Context, u string) (bool, error) { *asked = u; return yes, nil }}
}

// A change touches the provider it names and keeps what goes with it.
func TestNamingAProviderKeepsTheRest(t *testing.T) {
	ctx, web, asked := context.Background(), Endpoint{Given: true, Web: true, HTTPS: true}, ""
	for _, c := range []struct {
		word, url string
		e         Endpoint
		want      func(*providerport.Providers)
	}{
		{"koios", "", Endpoint{}, func(p *providerport.Providers) {
			p.Koios = &providerport.Koios{URL: "https://default", ParametersURL: "provider"}
		}},
		{"koios", "https://n/", web, func(p *providerport.Providers) {
			p.Koios = &providerport.Koios{URL: "https://n", ParametersURL: "provider"}
		}},
		{"demeter", "https://n/", web, func(p *providerport.Providers) {
			p.Ogmios = &providerport.Ogmios{URL: "https://n", TokenRecord: "mine"}
		}},
		{"ogmios", "https://n", web, func(p *providerport.Providers) {
			p.Ogmios = &providerport.Ogmios{URL: "https://n", TokenRecord: "mine"}
		}},
	} {
		f, want := &file{p: old()}, old()
		c.want(&want)
		target, after, err := name(f, true, &asked).Run(ctx, c.word, c.url, c.e)
		if err != nil || !reflect.DeepEqual(f.p, want) || !reflect.DeepEqual(after, want) || target != asked || f.writes != 1 || !f.withoutRemoved {
			t.Errorf("%s %s: %v %q %+v", c.word, c.url, err, target, f.p)
		}
	}
	f, want := &file{p: old()}, old()
	want.Node = &providerport.Node{Address: "/n"}
	if after, err := NameNode(f, providerport.Node{Address: "/n"}); err != nil || !reflect.DeepEqual(f.p, want) || after.Mode != "light" || !f.withoutRemoved {
		t.Errorf("%v %+v", err, f.p)
	}
	f, want = &file{p: old()}, old()
	want.Order = []string{"node", "ogmios"}
	if after, err := SetOrder(f, []string{"node", "demeter"}); err != nil || !reflect.DeepEqual(f.p, want) || !reflect.DeepEqual(after.Order, want.Order) || f.withoutRemoved {
		t.Errorf("%v %+v", err, f.p)
	}
}

// spec: SPO-Xunlock-PRE-051, SPO-Xcustody-PRE-804
func TestNothingIsWrittenWhenAChangeIsRefused(t *testing.T) {
	ctx, untrusted, asked := context.Background(), errors.New("not yours"), ""
	for _, c := range []struct {
		name string
		f    file
		run  func(f *file) error
		want string
	}{
		{"not confirmed", file{p: old()}, func(f *file) error {
			_, _, err := name(f, false, &asked).Run(ctx, "koios", "", Endpoint{})
			return err
		}, "not confirmed; nothing was changed"},
		{"another network", file{}, func(f *file) error {
			_, _, err := name(f, true, &asked).Run(ctx, "koios", "", Endpoint{})
			return err
		}, "unknown network"},
		{"no endpoint", file{p: old()}, func(f *file) error {
			_, _, err := name(f, true, &asked).Run(ctx, "demeter", "", Endpoint{})
			return err
		}, "demeter has no default endpoint"},
		{"untrusted: name", file{p: providerport.Providers{Network: "preview", Refusal: untrusted}}, func(f *file) error {
			_, _, err := name(f, true, &asked).Run(ctx, "koios", "", Endpoint{})
			return err
		}, "not yours"},
		{"untrusted: node", file{p: providerport.Providers{Refusal: untrusted}}, func(f *file) error { _, err := NameNode(f, providerport.Node{Address: "/n"}); return err }, "not yours"},
		{"untrusted: order", file{p: providerport.Providers{Refusal: untrusted}}, func(f *file) error { _, err := SetOrder(f, []string{"koios"}); return err }, "not yours"},
		{"no file", file{lost: true}, func(f *file) error { _, err := SetOrder(f, []string{"koios"}); return err }, providerport.ErrNoSettings.Error()},
	} {
		asked = ""
		if err := c.run(&c.f); err == nil || !strings.HasPrefix(err.Error(), c.want) || c.f.writes != 0 {
			t.Errorf("%s: %v, %d writes", c.name, err, c.f.writes)
		}
		if c.name == "no endpoint" && asked != "" {
			t.Error("the operator was asked about an endpoint that is refused")
		}
	}
}
