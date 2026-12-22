package endpoint

import "testing"

func TestCheckNode(t *testing.T) {
	for _, a := range []string{"/run/node.socket", "node.socket", "unix:/run/n", "unix:///run/n", "tcp://127.0.0.1:3001", "tcp://[::1]:3001"} {
		if err := CheckNode(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{"", "a\nb", "a\x00", "tcp://host", "unix:", "unix://", "http://host:1", "ws://host:1"} {
		if CheckNode(a) == nil {
			t.Errorf("%q was accepted", a)
		}
	}
}
