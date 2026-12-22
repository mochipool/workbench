# Tests against real services

The default suite runs against stand-ins and dials loopback only. The tests whose names contain `Real` (`TestRealS3…`, `TestRealVault…`) ask a server that is not ours. Each is skipped unless its variables name one.

## Variables

| Variable | Meaning |
| --- | --- |
| `SPO_TEST_S3_ENDPOINT` | `https://host[:port]`, or `http://` to a loopback address |
| `SPO_TEST_S3_ACCESS_KEY`, `SPO_TEST_S3_SECRET_KEY` | the access key and its secret |
| `SPO_TEST_S3_BUCKET` | a bucket for tests |
| `SPO_TEST_S3_REGION` | the region to sign for (default `us-east-1`) |
| `SPO_TEST_VAULT_ADDR`, `SPO_TEST_VAULT_TOKEN` | a running Vault or OpenBao and a token for it |
| `SPO_TEST_VAULT_BIN` | a `vault` or `bao` binary: the tests start servers of their own |

Each package of helpers (`spo/test/s3real`, `spo/test/realsvc`) lists the optional ones.

## In CI

The `services` job of [`go.yml`](../../.github/workflows/go.yml) runs them against Vault in dev mode, Vault binaries of two releases, MinIO built from its source tag, and the KMS and STS emulator `spo/test/realsvc/moto_kms.py`. It runs the `Real` tests of every package that imports one of the helpers, and fails when none of `TestRealS3…` or `TestRealVault…` passed.

None of this is AWS or a production Vault.

## Networks

`tools/netlab.sh up` builds a small internet of Linux network namespaces on one machine, and `TestNetlab…` runs the real binary in it: each operator on a host of their own, with their own home and workspace, and the group's own [private relay](../how-to/run-a-private-relay.md) on a public address. This is **verified against network namespaces, not between machines** (issue #44).

```sh
cd spo
SPO_NETLAB=1 go test -p 1 -count=1 -v -timeout 60m -run TestNetlab ./cmd/spo/
```

It needs Linux, root, `ip` (iproute2), `nft` (nftables) and Python 3.12 or later, and is skipped without `SPO_NETLAB`. `SPO_PROCS_BIN` names a binary to test instead of building one. The tests remove the lab when they end; after a crash run `tools/netlab.sh down`. `tools/netlab.sh --help` lists the commands to move a host, drop UDP, slow a line or cut it.

| Host | Its network |
| --- | --- |
| relay, dave | public addresses |
| alice, bob | each behind a router that keeps one port for all destinations; both have the private address 192.168.1.10 |
| carol | behind a router that gives a new random port for each destination |
| erin | behind a router that drops all UDP |
| (cafe) | an empty network to move to |

Every router drops what comes in unasked. The slow line has 150 ms each way and loses 2 % of the packets.

Results on 2026-12-22, on one 4-core machine, several journeys at a time, each in a lab of its own:

| Journey | Result | What was seen |
| --- | --- | --- |
| `TwoHomes` | passed | Direct both ways. After alice moved to another network with the session open, a message and its receipt took 3 to 4 s, and bob never saw her offline. While the relay was away, direct messages went on. When bob lost UDP, messages went through the relay; what was written while that relay was away arrived 7 s after it came back |
| `FourNetworks` | passed | alice and carol reach dave directly. Between carol's port-randomising NAT and alice's, and wherever erin takes part, everything goes through the relay |
| `ServiceMode` | passed | Mail waits in the outbox for a device that was never online, and is delivered 1 to 2 s after its `spo serve` starts, on a public address and behind a NAT |
| `CoOwnerSigns` | passed | A co-owner in carol's network signs a pool registration made in alice's, which is submitted to the chain stand-in |
| `BadLine` | passed | Direct, then through the relay, with 150 ms each way and 2 % loss. A line that is cut reads "offline" after 44 s, and the mail that waited arrives about 3 s after the line is back |
| `Revoked` | passed | The revoked peer sees the end after 2 to 4 s, directly and through the relay, and nothing it sends later is taken |
| `Holder` | passed | alice and carol are not online together; dave holds the message, the answer and the receipt |

No packet went to an address outside the lab in any of them.

At the end of each test, a packet to any address outside the lab, a name server included, is a failure: the operators named one relay and nothing else. The way that messages take is not reported by the tunnel; the tests read it from byte counters.

### Findings

* **A revoked peer read "online" for about 40 s.** Ours, fixed. The reset of its connection could be lost when the engine closed right after it, and the peer then waited for its own silence limit of 45 s. In the lab the peer behind the relay noticed after 42.5 s with the old code and after 3 to 4 s with the new (SPO-Xpeerlink-OUT-780). A reset that the line itself loses still costs up to 45 s (concern NET1).
* **The tunnel sends probes to a peer's private addresses.** That is how it finds a peer on the same LAN. When the peer is elsewhere, the probe goes to whatever has that address in the operator's own network, or is dropped by the router. It is encrypted for the peer (concern NET2).

### What only real machines show

Carrier-grade NAT, IPv6, real MTU limits and middleboxes, other vendors' NAT behaviour, the default public relay map, clocks that differ, and computers that sleep. To run the same journeys on real machines, follow [Run a private relay](../how-to/run-a-private-relay.md) on a host with a public address, then on two computers in different networks:

```sh
spo relay check          # each: is this device admitted, and are the calls of its peers
spo session              # both, left open; then, in another terminal of each:
spo message NAME "hello" # the session of the other prints it, and this one its receipt
```

Then move one computer to another network with the session open, restart the relay, stop one session and write to it, start it again as `spo serve`, and revoke the peer while it is connected.
