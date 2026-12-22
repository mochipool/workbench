package providerkey

import (
	"strings"
	"testing"
)

// spec: SPO-Xcustody-PRE-804
func TestWhichEndpointAProviderMayHave(t *testing.T) {
	web := Endpoint{Given: true, Web: true, HTTPS: true}
	with := func(f func(*Endpoint)) Endpoint { e := web; f(&e); return e }
	clear := with(func(e *Endpoint) { e.HTTPS = false })
	for _, tc := range []struct {
		word string
		e    Endpoint
		want string // "" when it is accepted
	}{
		{"koios", Endpoint{}, ""},
		{"koios", web, ""},
		{"koios", clear, ""},
		{"koios", Endpoint{Given: true}, "absolute http(s) URL"},
		{"ogmios", Endpoint{}, "ogmios has no default endpoint"},
		{"demeter", Endpoint{}, "demeter has no default endpoint"},
		{"ogmios", Endpoint{Given: true}, "absolute http(s) URL"},
		{"ogmios", web, ""},
		{"ogmios", clear, "must be https"},
		{"ogmios", with(func(e *Endpoint) { e.HTTPS, e.Local = false, true }), ""},
		{"demeter", with(func(e *Endpoint) { e.KeyInHost = true }), "API key in its host name"},
		{"demeter", with(func(e *Endpoint) { e.Extra = true }), "spo provider token set demeter"},
	} {
		if err := CheckEndpoint(tc.word, tc.e); tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s %+v: %v", tc.word, tc.e, err)
		}
	}
}
