// Package netguard keeps a test process off the network: an attempt to reach a
// host that is not this computer fails, is printed with the host, and fails the
// package's tests, whatever the test made of the error.
//
// It is put in place by TestMain (Run) and changes no code of the program under
// test. It catches, in this process:
//
//   - a host name looked up with net.DefaultResolver, which every dialer of the
//     program uses;
//   - a request sent through the proxy of the environment, which covers the child
//     processes a test starts (curl of the upstream scripts, the re-run test
//     binary) as far as they honour the proxy variables;
//   - an IP address dialed by http.DefaultTransport.
//
// Names reserved never to resolve (.invalid, .example, .test) stay ordinary
// lookup failures: tests use them to mean an unreachable host.
package netguard

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// LiveVariables name the environment variables with which an operator of the
// test suite asks for the real services; with one of them set nothing is guarded.
var LiveVariables = []string{"SPO_PARITY_NETWORK", "SPO_PARITY_RECORD_AIRGAP"}

var (
	mu       sync.Mutex
	attempts []string
)

// ErrNetwork is what an attempt to leave this computer fails with.
var ErrNetwork = errors.New("netguard: a test must not reach the network; use a stand-in")

func record(what string) {
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(attempts, what) {
		attempts = append(attempts, what)
		fmt.Fprintln(os.Stderr, "netguard: a test tried to reach "+what)
	}
}

// Attempts lists what was refused so far.
func Attempts() []string {
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(attempts)
}

// Local reports that host is this computer, or a name that can reach nothing.
func Local(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	if host == "" || host == "localhost" {
		return true
	}
	for _, s := range []string{".localhost", ".invalid", ".example", ".test"} {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// Run is the body of a TestMain: it guards the process, runs the tests and
// returns the exit code, which is not 0 when anything tried to leave.
func Run(m *testing.M) int {
	for _, v := range LiveVariables {
		if os.Getenv(v) != "" {
			return m.Run()
		}
	}
	if err := Install(); err != nil {
		fmt.Fprintln(os.Stderr, "netguard:", err)
		return 2
	}
	code := m.Run()
	if a := Attempts(); len(a) != 0 {
		fmt.Fprintf(os.Stderr, "FAIL netguard: %d attempt(s) to reach the network: %s\n", len(a), strings.Join(a, ", "))
		if code == 0 {
			code = 1
		}
	}
	return code
}

// Install guards this process for its lifetime.
func Install() error {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return &dnsConn{}, nil
	}}
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		dial := (&net.Dialer{Timeout: 30 * time.Second}).DialContext
		t.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err == nil && !Local(host) {
				record(address)
				return nil, ErrNetwork
			}
			return dial(ctx, network, address)
		}
	}
	return proxy()
}

// proxy starts a proxy on loopback that refuses everything and names it in the
// proxy variables. Loopback hosts are not sent to a proxy.
func proxy() error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Hostname()
		if r.Method == http.MethodConnect {
			host, _, _ = net.SplitHostPort(r.Host)
		}
		if !Local(host) {
			record(host)
		}
		http.Error(w, ErrNetwork.Error(), http.StatusForbidden)
	})}
	go srv.Serve(l)
	url := "http://" + l.Addr().String()
	for _, v := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		os.Setenv(v, url)
	}
	for _, v := range []string{"NO_PROXY", "no_proxy"} {
		os.Setenv(v, "localhost,127.0.0.1,::1")
	}
	return nil
}

// dnsConn stands where the resolver would reach a name server: it reads the name
// asked for, records it and fails.
type dnsConn struct{}

func (*dnsConn) Write(b []byte) (int, error) {
	// the Go resolver frames a query with its length on a conn that is not a
	// PacketConn; the header is 12 bytes, then the labels of the name
	if len(b) > 14 && int(binary.BigEndian.Uint16(b)) == len(b)-2 {
		var labels []string
		for q := b[14:]; len(q) > 0 && q[0] > 0 && int(q[0]) < len(q); q = q[1+int(q[0]):] {
			labels = append(labels, string(q[1:1+int(q[0])]))
		}
		if name := strings.Join(labels, "."); !Local(name) {
			record(name)
		}
	}
	return 0, ErrNetwork
}

func (*dnsConn) Read([]byte) (int, error)         { return 0, ErrNetwork }
func (*dnsConn) Close() error                     { return nil }
func (*dnsConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (*dnsConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (*dnsConn) SetDeadline(time.Time) error      { return nil }
func (*dnsConn) SetReadDeadline(time.Time) error  { return nil }
func (*dnsConn) SetWriteDeadline(time.Time) error { return nil }
