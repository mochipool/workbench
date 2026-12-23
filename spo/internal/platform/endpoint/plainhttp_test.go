package endpoint

import "testing"

// Plain http is for a host that only this computer can answer for.
//
// spec: SPO-Xhosts-IF-001, SPO-Xpeerlink-SEC-206
func TestPlainHTTPIsForThisComputerOnly(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://localhost:1/": true, "http://LOCALHOST/": true, "http://127.0.0.1/": true, "http://127.8.8.8:3/": true, "http://[::1]:1/": true, "http://[::ffff:127.0.0.1]/": true,
		"http://a.localhost/": false, "http://localhost./": false, "http://127.1/": false, "http://2130706433/": false, "http://0.0.0.0/": false, "http://[::]/": false,
		"http://localhost.example.org/": false, "http://10.0.0.1/": false, "": false, "/run/x.sock": false,
	} {
		if got := PlainHTTP(raw); got != want {
			t.Errorf("%q: %v", raw, got)
		}
	}
}
