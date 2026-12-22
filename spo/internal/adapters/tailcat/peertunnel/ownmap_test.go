package peertunnel

import "testing"

// A peer's address may name a relay on the loopback only when the operator's own
// relay map is served from this computer.
//
// spec: SPO-Xpeerlink-SEC-206
func TestOwnMapOnLoopback(t *testing.T) {
	for url, want := range map[string]bool{
		"":                               false,
		"https://controlplane.example/m": false,
		"https://10.0.0.5/derpmap":       false,
		"https://127.0.0.1.example/m":    false,
		"http://127.0.0.1:8080/derpmap":  true,
		"http://[::1]:8080/derpmap":      true,
		"http://localhost:8080/derpmap":  true,
		"://bad":                         false,
	} {
		if got := ownMapOnLoopback(url); got != want {
			t.Errorf("ownMapOnLoopback(%q) = %v, want %v", url, got, want)
		}
	}
}
