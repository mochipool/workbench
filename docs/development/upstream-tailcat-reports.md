# Upstream reports for tailcat

**Nothing here has been sent, filed or shared anywhere.** These are findings about `github.com/tailscale/tailcat` and `tailscale.com`, read in source and reproduced in process. They contain no detail of this project. The owner sends what is to be sent ([owner decisions](./owner-decisions.md)); issue #31 tracks it.

## Where each stands (2026-12-24)

Checked against upstream `main` at `4b79d11c` (2026-12-12; `tailscale.com` v1.107.0-pre.0.20261201224323-cd4f62139953) and against v0.8.0, which this repository builds with. "Run" means the reproduction below was run against that commit, in a virtual machine, with an in-process DERP relay on the loopback interface.

| Report | In upstream's code now | Known upstream | Left to send |
| --- | --- | --- | --- |
| U1 forged "meowed" | **Present** (run) | Half of it. Issue [#159](https://github.com/tailscale/tailcat/issues/159) reports that a client registers once and never again. Its fix, the open pull request [#209](https://github.com/tailscale/tailcat/pull/209) (not merged since 2026-12-02), also makes the client take "meowed" from its server's key only, which closes the forgery. Nobody has said in public that the acknowledgment can be forged. | At most [a comment](#u1-comment-for-pull-request-209) that says so, with the reproduction, so that the check is not dropped in review. |
| U2 `Close` hangs | **Fixed** in v0.8.0 (run, 2026-12-22) | | Nothing. |
| U3 registration without the pre-shared key | **Present** (source) | Yes, by others. Issue [#223](https://github.com/tailscale/tailcat/issues/223) (2026-12-15) reports the unbounded registrations and their cost; the maintainer answered that fixes are coming. Issue [#219](https://github.com/tailscale/tailcat/issues/219) (2026-12-11) reports the race between the hook and `DisconnectClient`. Two points of the draft are in neither: [the oracle and the first disco key](#u3-what-the-open-issues-do-not-say). | Nothing now. Read the fix when it lands; if registration still carries no proof of the pre-shared key, the two points are worth one comment on #223. |
| U4 `TS_DEBUG_ADDR` | **Present** (run) | No | [One issue](#u4-issue-to-file), a small request. |

Upstream's `SECURITY.md` asks that security issues go to Tailscale's security contact (`https://tailscale.com/.well-known/security.txt`), and says that tailcat's threat model has so far not included an adversary. U4 is a request about a debug variable and fits the public tracker. U1 as a forgery is a denial of service by a stranger who knows a client's public node key; it is public already as a reliability fault in #159 and #209, so a comment there discloses nothing new. The maintainer wrote on #223 that many reports of that finding arrived at once and that their severity was overstated: keep whatever is sent short, with a reproduction and no severity score.

**A fix for U4, ready to review:** the branch [`tailcat-debug-addr-logf`](https://github.com/rezarajan/tailcat/tree/tailcat-debug-addr-logf) (`3874d01e7`) of the owner's fork sends the server's debug lines to its `Logf`, in upstream's commit style with a test. [Issue 1 of the fork](https://github.com/rezarajan/tailcat/issues/1) holds the problem, the steps to reproduce it with versions and output, the checks that were run and the text for a pull request. Nothing has been sent upstream: the owner reviews and opens the pull request. Keep links to the fork out of issues, comments and commit messages of this repository, so that no back-reference with this repository's name appears on the fork's page.

**To walk through U4 and U1:** [upstream-proofs](./upstream-proofs/README.md#issue-90-the-debug-switch-of-tailcat) has the test as a file, the commands, the versions and the output.

`spo` does not depend on any of this being fixed: it builds a new client after a failed dial (U1), admits only listed keys and closes a revoked key's connections at its own accept (U3), and refuses to start with any `TS_DEBUG_*` variable set (U4).

## U4: issue to file

**Title:** `TS_DEBUG_ADDR` writes the address through the global logger, not the server's `Logf`

**Body:**

> With `TS_DEBUG_ADDR` set, `locoBackend.tailcatAddr` and `ConnInfo.Addr` print the connection info and the encoded address with `log.Printf` (tailcat.go 1106, 1155 and 1156 at `4b79d11c`). The address contains the pre-shared key, and the output goes to the standard logger, not to the `Logf` the caller gave the `Server`.
>
> For the command that is fine: it prints the address anyway. For a program that embeds a `Server`, keeps the address out of its logs and gives the server a `Logf` to control what is written, it is a surprise: one variable in the environment of the process puts the pre-shared key on standard error (or wherever the standard logger goes), and the program's `Logf` never sees the line.
>
> Reproduction: a `Server` with a `Logf` that collects, `log.SetOutput` to a buffer, `TS_DEBUG_ADDR=1`, then `Server.TailcatAddr()`. The buffer of the standard logger has three lines starting `tailcat address:`, among them the bytes of the pre-shared key in hex; the server's `Logf` has none of it.
>
> Suggestion: write these lines through the backend's `logf`. Listing the `TS_DEBUG_*` variables that change what is secret or what is encrypted (`TS_DEBUG_USE_DERP_HTTP` is another) in the documentation would help embedders decide whether to refuse them.

<details><summary>Reproduction (a Go test)</summary>

```go
// TS_DEBUG_ADDR=1 go test -run TestDebugAddr -v .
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
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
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

func TestDebugAddr(t *testing.T) {
	if os.Getenv("TS_DEBUG_ADDR") == "" {
		t.Skip("run with TS_DEBUG_ADDR=1")
	}
	var global, mine syncBuf
	log.SetOutput(&global)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	logf := func(format string, a ...any) { fmt.Fprintf(&mine, format+"\n", a...) }

	var psk tailcat.PresharedKey
	if _, err := rand.Read(psk[:]); err != nil {
		t.Fatal(err)
	}
	s := &tailcat.Server{Key: key.NewNode(), PresharedKey: psk, Region: startDERP(t), Logf: logf}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := s.Listen(ctx, "tcp", ":7"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	addr := string(s.TailcatAddr())

	pskHex := hex.EncodeToString(psk[:])
	t.Logf("standard logger: %d lines starting \"tailcat address:\"; pre-shared key in hex present: %v",
		bytes.Count([]byte(global.String()), []byte("tailcat address:")), bytes.Contains([]byte(global.String()), []byte(pskHex)))
	t.Logf("the server's Logf: pre-shared key or address present: %v",
		bytes.Contains([]byte(mine.String()), []byte(pskHex)) || bytes.Contains([]byte(mine.String()), []byte(addr)))
}
```

Output at `4b79d11c`:

```
standard logger: 3 lines starting "tailcat address:"; pre-shared key in hex present: true
the server's Logf: pre-shared key or address present: false
```

</details>

## U1: comment for pull request 209

Only if the owner wants it said. The pull request already has the check.

> A note for review, since the description does not mention it: the new check of `src` in the client's `onDERPRecv` also closes a forgery. Before it, any DERP client that knows a tailcat client's public node key and its region can send it `EncodeMeowed()`. The client takes that for its server's acknowledgment: `Client.Ping` returns nil with no server running, `upDone` is set, and once the real server is up `DialTCPPort` times out for the life of the client, because it never registers. Reproduced on `main` at `4b79d11c` with a third `derphttp` client sending the packet every 20 ms: without it `Ping` fails with `context deadline exceeded` and the dial works once the server is up; with it `Ping` returns nil and the dial fails with `context deadline exceeded`. I can post the test if it is of use.

<details><summary>Reproduction (a Go test; uses <code>startDERP</code> and <code>quiet</code> of the test above)</summary>

```go
// go test -run TestForgedMeowed -v .
// more imports: "tailscale.com/derp/derphttp", "tailscale.com/net/netmon", "tailscale.com/util/eventbus"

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
			s := &tailcat.Server{Key: serverKey, PresharedKey: psk, Region: reg.Clone(), Logf: quiet}
			lctx, lcancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer lcancel()
			ln, err := s.Listen(lctx, "tcp", ":7")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { s.Close() })
			go func() {
				for {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					conn.Close()
				}
			}()
			dctx, dcancel := context.WithTimeout(context.Background(), 15*time.Second)
			conn, dialErr := c.DialTCPPort(dctx, 7)
			dcancel()
			t.Logf("DialTCPPort once the server is up: err = %v", dialErr)
			if dialErr == nil {
				conn.Close()
			}
		})
	}
}
```

Output at `4b79d11c`:

```
forged=false  Ping with no server running: err = context deadline exceeded
              DialTCPPort once the server is up: err = <nil>
forged=true   Ping with no server running: err = <nil>
              DialTCPPort once the server is up: err = context deadline exceeded
```

</details>

## U3: what the open issues do not say

Read in source, not reproduced. Both follow from the registration ping carrying no proof of the pre-shared key, and both need the DERP server's operator (or whoever can send in a node key's name through it), not a stranger:

* `onMeow` answers "meowed" only to a key the server admits, which tells the sender whether a node key is on the server's allow-list.
* The server keeps the first disco key it receives for a node key. A forged ping sent before the real client's binds that client to a disco key of the sender's choosing until the client is disconnected or the server replaced.

A MAC of the ping under the pre-shared key would close both, and the flood of #223 with them.

## The findings, as first written

Written against v0.7.0, whose line numbers these are. Kept because the code, the concerns list and the decision records point here.

### U1. A client accepts a forged "meowed" acknowledgment

`Client.initLocked` installs a DERP receive hook (`lb.onDERPRecv`, tailcat.go around lines 1935 to 1941; 2200 to 2210 at `4b79d11c`). For any packet for which `IsMeowedPacket(pkt)` holds it runs `onMeowed`, which closes `meowWait` and treats the client as registered with the server. The hook never looks at the sender (`src`). Any DERP client that knows a victim client's public node key and the DERP region can send an `EncodeMeowed()` packet to it. The victim then believes the server registered it, `upDone` stays true (`Client.up` never registers again), and every `DialTCPPort` times out, because the server never added the client as a peer.

The same wedge happens without an attacker when the server restarts between the acknowledgment and the first successful dial, and whenever a client that registered once talks to a server that has lost its client table: registration happens once and is never repeated.

Fix: accept a meowed packet only when `src` is the server's public key, and register again when a dial through an up client times out. Until then a caller can only discard the client and build a new one after a failed dial.

### U2. `Server.Close` and `Client.Close` never return with about 512 or more TCP endpoints

Fixed in v0.8.0: `netstack.Impl.Close` closes the link endpoint before the stack (netstack.go 480 to 486), and a full outbound queue returns `ErrNoBufferSpace` instead of blocking (link_endpoint.go 79 to 84). With 700 connections from one client held open, `Server.Close` and `Client.Close` each returned in under 10 ms. `spo` keeps its stream caps and its bound on `Close` (concern T9).

In v0.7.0 `Close` first cancelled the goroutines that drain the link endpoint's outbound queue (512 slots) and then closed the stack, which writes a reset for every endpoint into that queue: with more endpoints than slots the write blocked and `Close` never returned.

### U3. With an empty allow-list anyone who knows the server's key and region can register, and registrations are permanent

The registration ("meow") ping carries only the sender's node key and disco key. `onMeow` checks the allow-list, or since v0.8.0 the `AllowClient` hook, and never the pre-shared key, which is applied later for the WireGuard handshake. With no list and no hook every sender is admitted. In v0.7.0 nothing removed a client; v0.8.0 added `Server.DisconnectClient`. Each registration rebuilds and sorts the network map, starts `advertiseEndpoints`, which sends a sealed CallMeMaybe to every peer, and lengthens the linear scan of `peerByIP`, which runs under the lock for every outbound packet.

In v0.8.0 `onMeow` releases the lock to ask `AllowClient`, takes it again and adds the client without asking anew, so a revocation in that window is lost (upstream issue #219). `spo` is not exposed past the tunnel: it closes every connection of a revoked key at its own accept.

### U4. `TS_DEBUG_ADDR` prints the address, with the pre-shared key, through the global logger

`tailcat.go` reads `envknob.Bool("TS_DEBUG_ADDR")` at package initialisation. When it is set, `locoBackend.tailcatAddr` and `ConnInfo.Addr` print the whole connection info, the pre-shared key included, with `log.Printf`, the global logger, not the `Logf` the caller gave the server. A program that filters its logs cannot catch the line. `TS_DEBUG_USE_DERP_HTTP` (derphttp) turns TLS to DERP off for the whole process in the same way. `spo` refuses to start with any `TS_DEBUG_*` variable.
