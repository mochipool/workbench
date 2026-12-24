// Reproductions against github.com/tailscale/tailcat, with an in-process DERP
// relay on the loopback interface. Nothing leaves the machine.
//
//	go test -run TestForgedMeowed -v .
//	TS_DEBUG_ADDR=1 go test -run TestDebugAddr -v .
package repro

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netmon"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
	"tailscale.com/util/eventbus"
)

func quiet(string, ...any) {}

// startDERP runs a DERP relay and a STUN server on 127.0.0.1.
func startDERP(t *testing.T) *tailcfg.DERPRegion {
	t.Helper()
	d := derpserver.New(key.NewNode(), quiet)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewUnstartedServer(derpserver.Handler(d))
	hs.Listener.Close()
	hs.Listener = ln
	hs.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	hs.StartTLS()
	stunAddr, stunCleanup := stuntest.ServeWithPacketListener(t, nettype.Std{})
	t.Cleanup(func() {
		hs.CloseClientConnections()
		hs.Close()
		d.Close()
		stunCleanup()
	})
	return &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "t1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		STUNPort: stunAddr.Port, DERPPort: ln.Addr().(*net.TCPAddr).Port, InsecureForTests: true, STUNTestIP: "127.0.0.1",
	}}}
}

const port = 7

// startServer runs a tailcat server that accepts and closes connections on one port.
func startServer(t *testing.T, reg *tailcfg.DERPRegion, priv key.NodePrivate, psk tailcat.PresharedKey, logf func(string, ...any)) *tailcat.Server {
	t.Helper()
	s := &tailcat.Server{Key: priv, PresharedKey: psk, Region: reg.Clone(), Logf: logf}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ln, err := s.Listen(ctx, "tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	t.Cleanup(func() { s.Close() })
	return s
}

// A third DERP client that knows a tailcat client's public node key sends it the
// "meowed" acknowledgment. The client takes it for its server's: Ping succeeds
// with no server running, and once the real server is up the client cannot
// dial it, because it never registers.
func TestForgedMeowed(t *testing.T) {
	for _, forged := range []bool{false, true} {
		t.Run(fmt.Sprintf("forged=%v", forged), func(t *testing.T) {
			reg := startDERP(t)
			serverKey, clientKey := key.NewNode(), key.NewNode()
			var psk tailcat.PresharedKey
			if _, err := rand.Read(psk[:]); err != nil {
				t.Fatal(err)
			}
			ci := tailcat.ConnInfo{
				ServerPublic:      tailcat.NodePublic{NodePublic: serverKey.Public()},
				ServerDiscoPublic: tailcat.DiscoPublicForNode(serverKey),
				PresharedKey:      psk,
				Region:            []*tailcfg.DERPRegion{reg.Clone()},
			}
			c := &tailcat.Client{Server: ci.Addr(), Key: clientKey, Logf: quiet}
			t.Cleanup(func() { c.Close() })

			stop, stopped := make(chan struct{}), make(chan struct{})
			var once sync.Once
			stopSending := func() { once.Do(func() { close(stop) }); <-stopped }
			if forged {
				mon, err := netmon.New(eventbus.New(), quiet)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { mon.Close() })
				third := derphttp.NewRegionClient(key.NewNode(), quiet, mon, func() *tailcfg.DERPRegion { return reg })
				cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := third.Connect(cctx); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { third.Close() })
				go func() {
					defer close(stopped)
					for {
						select {
						case <-stop:
							return
						case <-time.After(20 * time.Millisecond):
							third.Send(clientKey.Public(), tailcat.EncodeMeowed())
						}
					}
				}()
			} else {
				close(stopped)
			}
			t.Cleanup(stopSending)

			// No server is running.
			pctx, pcancel := context.WithTimeout(context.Background(), 15*time.Second)
			_, pingErr := c.Ping(pctx)
			pcancel()
			t.Logf("Ping with no server running: err = %v", pingErr)
			stopSending()

			// The real server starts, with the keys of the address.
			startServer(t, reg, serverKey, psk, quiet)
			dctx, dcancel := context.WithTimeout(context.Background(), 15*time.Second)
			conn, dialErr := c.DialTCPPort(dctx, port)
			dcancel()
			t.Logf("DialTCPPort once the server is up: err = %v", dialErr)
			if dialErr == nil {
				conn.Close()
			}

			switch {
			case !forged && (pingErr == nil || dialErr != nil):
				t.Fatalf("control: want Ping to fail and the dial to work, got ping %v, dial %v", pingErr, dialErr)
			case forged && pingErr != nil:
				t.Fatalf("the forged acknowledgment was not accepted (fixed?): ping %v", pingErr)
			case forged && dialErr == nil:
				t.Fatalf("the client recovered after a forged acknowledgment (fixed?)")
			}
		})
	}
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// With TS_DEBUG_ADDR set, the server's address, which holds the pre-shared key,
// goes to the global logger and not to the Logf the caller gave the server.
func TestDebugAddr(t *testing.T) {
	if os.Getenv("TS_DEBUG_ADDR") == "" {
		t.Skip("run with TS_DEBUG_ADDR=1")
	}
	var global, mine syncBuf
	log.SetOutput(&global)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	logf := func(format string, a ...any) { fmt.Fprintf(&mine, format+"\n", a...) }

	reg := startDERP(t)
	var psk tailcat.PresharedKey
	if _, err := rand.Read(psk[:]); err != nil {
		t.Fatal(err)
	}
	s := startServer(t, reg, key.NewNode(), psk, logf)
	addr := string(s.TailcatAddr())

	pskHex := hex.EncodeToString(psk[:])
	inGlobal := bytes.Contains([]byte(global.String()), []byte(pskHex))
	inMine := bytes.Contains([]byte(mine.String()), []byte(pskHex)) || bytes.Contains([]byte(mine.String()), []byte(addr))
	lines := bytes.Count([]byte(global.String()), []byte("tailcat address:"))
	t.Logf("global logger: %d lines starting \"tailcat address:\"; pre-shared key in hex present: %v", lines, inGlobal)
	t.Logf("the server's own Logf: pre-shared key or address present: %v", inMine)
	if !inGlobal {
		t.Fatalf("the pre-shared key was not printed to the global logger (fixed?)")
	}
	if inMine {
		t.Fatalf("the caller's Logf received it too")
	}
}
