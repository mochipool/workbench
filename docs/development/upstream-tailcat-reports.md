# Upstream reports for tailcat: drafts

**These are drafts. None has been sent, filed or shared anywhere.** They describe behaviour of `github.com/tailscale/tailcat` and `tailscale.com` as read in source and reproduced in process. The drafts below were written against v0.7.0 and their line numbers are v0.7.0's; the re-check says what holds in the version this repository now builds with. Check each against the current upstream before filing. They contain no detail of this project.

## Re-check against v0.8.0, as built (2026-12-22)

`github.com/tailscale/tailcat` v0.8.0 with `tailscale.com` v1.105.0-pre.0.20261118173401-6a92f86aceb2, the versions in `spo/go.mod`. Line numbers in this section are v0.8.0.

| Report | Status | Checked how | Evidence |
| --- | --- | --- | --- |
| U1 forged "meowed" | **Still present.** | source | The client's `onDERPRecv` (tailcat.go 2152 to 2164) takes `src` and never reads it; any packet for which `IsMeowedPacket` holds runs `onMeowed` (2156). `Client.up` returns at once once `upDone` is set (2297), so registration is never repeated. |
| U2 `Close` hangs | **Fixed.** | run | 700 connections from one client, held open: `Server.Close` and `Client.Close` each returned in under 10 ms (in-process DERP, loopback). `netstack.Impl.Close` now calls `linkEP.Close()` before `ipstack.Close()` (netstack.go 480 to 486), and a full outbound queue returns `ErrNoBufferSpace` instead of blocking (link_endpoint.go 79 to 84). `spo` keeps its stream caps and its bound on `Close` (concern T9). |
| U3 registration without the pre-shared key | **Partly addressed.** | source | New: `Server.AllowClient` (a hook, asked without the lock) and `Server.DisconnectClient` / `removeClientLocked` (1046, 1909), so a server can bound and drop clients. Unchanged: the meow ping carries no proof of the pre-shared key; a nil hook admits everyone; a listed client keeps the first disco key seen for it; the "meowed" answer is still a membership oracle; `peerByIP` scans linearly (1591); every registration still starts `advertiseEndpoints` (1871). New, see below: a race between the hook and `DisconnectClient`. |
| U4 `TS_DEBUG_ADDR` prints the pre-shared key | **Still present.** | run (a line appears in the global log); content from source | `debugAddr` (1079) and `log.Printf` of the whole connection info (1097) and of the address (1146, 1147), through the global logger. `TS_DEBUG_USE_DERP_HTTP` still exists (derphttp_client.go 253). `spo` refuses to start with any `TS_DEBUG_*` variable. |

Before filing: drop U2, reword U3's fix to what is still missing (the proof of the pre-shared key and the indexed lookup), and add the race.

**Addition to U3 (not reproduced, read in source).** `onMeow` (tailcat.go 1817 to 1872) releases the lock to ask `AllowClient`, takes it again and adds the client without asking anew. A caller that revokes as the documentation says (make the hook reject the key, then `DisconnectClient`) can lose: the hook answered yes before the change, `DisconnectClient` runs while the client is not yet in the table and does nothing, and `onMeow` then adds it. The revoked key stays a connected peer until the server is replaced, and is never asked about again. Suggested fix: have `DisconnectClient` mark a pending admission of that key as void. `spo` is not exposed past the tunnel: it closes every connection of a revoked key at its own accept.

## U1. A client accepts a forged "meowed" acknowledgment

**Description.** `Client.initLocked` installs a DERP receive hook (`lb.onDERPRecv`, tailcat.go around lines 1935 to 1941). For any packet for which `IsMeowedPacket(pkt)` holds it runs `onMeowed`, which closes `meowWait` and treats the client as registered with the server. The hook never looks at the sender (`src`). Any DERP client that knows a victim client's public node key and the DERP region can send an `EncodeMeowed()` packet to it. The victim then believes the server registered it, `upDone` stays true (`Client.up` never registers again), and every `DialTCPPort` times out, because the server never added the client as a peer.

The same wedge happens without an attacker when the server restarts between the acknowledgment and the first successful dial, and, more generally, whenever a client that registered once talks to a server that has lost its client table: registration happens once and is never repeated.

**Minimal reproduction.**

1. Run a DERP server and a tailcat `Server` with an allow-list that names client A.
2. Start client A (a `tailcat.Client` for that server) in the same process or another.
3. From a third DERP client that knows A's public node key and the region, send `EncodeMeowed()` to A every 20 ms.
4. Keep the server down while this runs, then start it with the same keys.
5. `A.DialTCPPort` never succeeds; without the forged packets and with the server started before A's first dial it succeeds at once.

**Suggested fix.**

* In `onDERPRecv`, accept a meowed packet only when `src` is the server's public key (`lb.serverPub`).
* Re-run the registration handshake (`upDone.Store(false)`) when a dial through an up client fails by timeout, or after a WireGuard handshake failure towards the server, so that a restarted server is found again.

Until then a caller can only work around it by discarding the client and building a new one after a failed dial.

## U2. `Server.Close` and `Client.Close` never return with about 512 or more TCP endpoints

**Description.** `wgengine/netstack.Impl.Close` (netstack.go around lines 445 to 454) first cancels the injection goroutines (`ns.ctxCancel()`) and then calls `ipstack.Close()`. gVisor's `Stack.Close` (stack.go around lines 2064 to 2067) aborts every registered endpoint, and each abort writes a reset into the link endpoint's outbound queue. That queue has 512 slots (`newLinkEndpoint(512, ...)`, netstack.go around line 408) and nothing drains it any more, because the goroutines that did were just cancelled. When the stack holds more endpoints than the queue has slots, the write blocks and `Close` never returns. The engine, its UDP sockets and its DERP connection stay up for the life of the process.

**Minimal reproduction.**

1. A tailcat `Server` with a TCP listener on one port (accepting nothing, or accepting and holding).
2. 600 clients, or 600 connections from one client, dialled and held open.
3. Call `Server.Close()`. It does not return; the same happens with `Client.Close()` on the dialling side.

**Suggested fix.** Drain or discard the outbound queue while closing: cancel the injection goroutines only after `ipstack.Close()` has returned, or make the queue write non-blocking once closing has started. Document that `Close` aborts connections. Until it is fixed, callers must keep the endpoint count well below 512 and bound their wait for `Close`.

## U3. With an empty allow-list anyone who knows the server's key and region can register, and registrations are permanent

**Description.** The registration ("meow") ping carries only the sender's node key and disco key (`EncodeMeowPing`, `ParseMeowPing`, disco.go around lines 30 to 65). `onMeow` (tailcat.go around lines 1670 to 1730) checks only the allow-list (`b.allowedClients != nil && !b.allowedClients[src]`), never the pre-shared key; the pre-shared key is applied later, in `peerConfig`, for the WireGuard handshake. When the allow-list is empty, `allowedClients` is nil and every sender is admitted.

Each admitted registration is permanent: `onMeow` adds the client to `b.clients`, nothing in tailcat.go ever deletes from it, and `AddAllowedClient` only inserts. Each registration also costs work that grows with the number of clients:

* the whole network map is rebuilt and sorted (around lines 1710 to 1716), then `SetNetworkMap` and `UpdateNetstackIPs` run (around lines 1722 to 1725);
* `go b.advertiseEndpoints()` starts for every registration (around line 1730) and sends a sealed CallMeMaybe to every peer (around lines 1521 to 1556); N registrations send N(N+1)/2 messages;
* `peerByIP` scans `b.clients` linearly, under the lock, for every outbound packet (around lines 1458 to 1462), because it is installed as the engine's `SetPeerByIPPacketFunc` (around line 1642) and WireGuard calls it instead of its allowed-IPs trie.

A server in this mode therefore degrades without bound under registrations from anyone who knows its public key and DERP region.

**Minimal reproduction.**

1. A `Server` with no `AllowedClients`.
2. From many fresh node keys, send a registration ping through the DERP region, without the pre-shared key.
3. Observe `len(b.clients)` grow, never shrink, and the time of each registration and of each outbound packet grow with it.

**Suggested fix.** Make registration require proof of the pre-shared key (for example a MAC of the registration ping under the key), so that a stranger cannot add clients. Let the server drop clients (`delete(b.clients, k)` with a network-map update), bound their number, and replace the linear `peerByIP` scan by an indexed lookup.

**The same applies to the DERP server's operator, with an allow-list.** The DERP server labels each packet with its sender's node key, so its operator can send a registration ping in the name of any node key it has seen. `onMeow` answers "meowed" only to a listed key, which tells the operator whether a key is on the server's allow-list (a membership oracle), and it keeps the first disco key it receives for a key (`if _, ok := b.clients[src]; ok { return true }`), so a forged ping sent before the real client's binds that client to a disco key of the operator's choosing until the server is rebuilt. A MAC of the ping under the pre-shared key would close both.

## U4. `TS_DEBUG_ADDR` prints the address, with the pre-shared key, through the global logger

**Description.** `tailcat.go` reads `envknob.Bool("TS_DEBUG_ADDR")` at package initialisation (around line 1011). When it is set, `locoBackend.tailcatAddr` and `ConnInfo.Addr` (around lines 1027 and 1071 to 1073) print the whole connection info, the pre-shared key included, with `log.Printf`, the global logger, not the `Logf` the caller gave the server. A program that filters its logs cannot catch the line. `TS_DEBUG_USE_DERP_HTTP` (derphttp) turns TLS to DERP off for the whole process in the same way.

**Suggested fix.** Write debug output through the caller's `Logf`, never print the pre-shared key (print its hash), and document the debug variables that weaken security. Until then a caller can refuse to start when any `TS_DEBUG_*` variable is set and send the global logger's output nowhere.
