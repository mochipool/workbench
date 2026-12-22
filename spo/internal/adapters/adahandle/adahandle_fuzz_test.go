package adahandle

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
)

type answering struct {
	status int
	body   []byte
}

func (a answering) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: a.status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(a.body)), Request: r}, nil
}

// Whatever the handle API answers: no panic, and a record is returned only with
// both of the members that are read.
//
// spec: SPO-Caddr-INV-005, SPO-Caddr-PRE-008
func FuzzResolveHandle(f *testing.F) {
	f.Add(uint16(200), []byte(`{"hex":"000de140616c696365","resolved_addresses":{"ada":"addr_test1x"}}`))
	f.Add(uint16(200), []byte(`{"hex":"x","resolved_addresses":{"ada":null}}`))
	f.Add(uint16(500), []byte(`{"message":"\u001b[2J"}`))
	f.Fuzz(func(t *testing.T, status uint16, body []byte) {
		if len(body) > 1<<16 || status < 200 || status > 599 {
			return
		}
		c, err := New(Config{BaseURL: "https://handles.invalid", HTTPClient: &http.Client{Transport: answering{int(status), body}}})
		if err != nil {
			t.Fatal(err)
		}
		r, err := c.ResolveHandle(context.Background(), "alice")
		if err == nil && (r.AssetNameHex == "" || r.Address == "" || status != 200) {
			t.Fatalf("an answer %d %q gave %+v", status, body, r)
		}
	})
}
