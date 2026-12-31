# Run a private relay

Let the tunnels of your group pass a machine of your own instead of a public one. The relay is the same `spo` binary: there is nothing else to install.

> **Not confirmed between networks.** This is tested on one computer: with operators and the relay in processes of their own, and between simulated networks behind NAT routers ([what that covers](../development/real-service-tests.md#networks)). Nobody has yet run it on a VPS or behind a home router (issue #44), nor the systemd unit below.

## Do you need one?

Two devices first look for a direct way to each other. A relay helps them to find it, and passes their packets when there is none. Without this page that is a public server of Tailscale, which works with no setup. Run your own when you do not want to depend on it, or do not want its operator to see that your devices talk.

A relay is **not** a mailbox. What you send to a peer who is away waits in your own outbox. When the relay is down, devices that need it wait and try again, and nothing is lost.

### What the relay sees

| Its operator can learn | Its operator cannot |
| --- | --- |
| The network address of each device, and when it is connected | Read a message, a request or a signature: the packets are encrypted between the two devices |
| Which tunnel key talks to which, when, and how much | Sign, approve or change anything, or get a key |
| Whose key it is, with a card or identity file of that party, or from the name given with `--as` | Make a device talk to a party it has not enrolled |

It can also drop or delay packets, and find out whether a device admits a given key. So it is run by one of you, or by somebody you would let know who works with whom.

## Before you begin

* A machine that is on, and that **every** member can reach: one TCP port (443 is let out by most networks) and one UDP port (3478).
* A name or a fixed IPv4 address for it. Both are part of each member's address, so choose what lasts: a DNS name you control can move to another machine.
* The `spo` binary on it. It needs no workspace, no passphrase and no key of yours. Do not put it on a block producer.

You need no certificate and no domain validation: the relay makes its certificate, and the address that you hand out carries its hash.

## 1. Make the relay

As root on the machine:

```console
# useradd --system --home-dir /var/lib/spo-relay --create-home --shell /usr/sbin/nologin spo-relay
# sudo -u spo-relay spo -C /var/lib/spo-relay relay init --host relay.example.org
Made a relay in /var/lib/spo-relay. Its address, for every member:

[tailcat]
relay = "spo-relay://relay.example.org:443?stun=3478&cert=5b0c..."
```

Always run `spo relay` as the account that owns the directory: `relay.json` is readable by its owner only.

### On a VPS

Open TCP 443 and UDP 3478 in the firewall of the machine and of the provider. If a web server already has 443, use `--port 8443`: some networks do not let that out.

### At home

* Forward TCP 443 and UDP 3478 on the router to the machine.
* `--host` is a name that follows your address, such as one of a dynamic DNS service.
* If port 443 of the machine is taken, forward to another one and start with `relay serve --listen :8443`. The address keeps the outer port.
* If your provider gives you no address of your own (carrier-grade NAT), nobody can reach a relay at your home: use a VPS.
* A member in the same house may not reach the outer address from inside. That depends on the router ("hairpin NAT"); a local DNS entry for the name helps.

## 2. Keep it running

`/etc/systemd/system/spo-relay.service`:

```ini
[Unit]
Description=spo private relay
Wants=network-online.target
After=network-online.target

[Service]
User=spo-relay
ExecStart=/usr/local/bin/spo -C /var/lib/spo-relay relay serve
Restart=always
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitCORE=0

[Install]
WantedBy=multi-user.target
```

`sudo systemctl daemon-reload && sudo systemctl enable --now spo-relay`. Unlike `spo serve` it starts again after a reboot without you, because it opens no workspace.

## 3. Each member moves to it

1. Write the two lines of step 1 in `config.toml`, in place of a `derp_map_url`.
2. Make a new address, and a new card for each peer: `spo party card export bob.card --for bob --new-address` for the first, and the same **without** `--new-address` for the others. Each peer imports it: `spo party card import FILE`. New to each other? [Meet](./collaborate-with-a-peer.md#1-meet-once) now, with the relay in `config.toml` first.
3. Make the pass and give it to whoever runs the relay: `spo relay pass alice.pass`. It holds public keys only, but take care that it reaches them unchanged.

The relay's operator admits each pass, while the relay runs:

```console
# sudo -u spo-relay spo -C /var/lib/spo-relay relay allow alice.pass --as alice
```

(The file must be readable by that account.)

4. Each member checks it a few seconds later:

```console
$ spo relay check
admitted      this device
admitted      the calls of bob
```

Then `spo session` as always. Your device now uses no public relay. If a peer's card names another relay, your device goes there to call that peer: each member may run their own, and nobody has to use yours.

## When something changes

| What | Do |
| --- | --- |
| You enrolled somebody | `spo relay pass FILE --overwrite`, and give the new pass to the relay. Until then they cannot call you there; `spo relay check` says `NOT admitted  the calls of ...`. |
| You replaced your tunnel key (`spo party rotate --tailcat`) | `spo relay pass FILE --overwrite` at once, and give it to the relay: until then the relay admits your **old** key and not the new one, so nobody reaches you there. With `relay allow FILE --as NAME`, under the same name as before, the new pass takes the place of the old one, and the old key is out. |
| You accepted the new identity of a member that replaced its key | A new pass from you too: the member calls you under a new key. `spo relay check` shows what is missing. |
| A member leaves or loses a device | Each of you: `spo party revoke NAME`, and a new pass. The relay: `spo relay deny NAME`. The revocation is what protects you; the relay only stops passing their packets. |
| The relay moves, same name and ports | Copy `relay.json` over a safe way, start it there, stop the old one. Members do nothing. |
| `relay.json` is lost, or somebody may have copied it | Make a new relay in an empty directory. Every member repeats step 3. |
| You want to stop | Members remove the `relay` line and make new cards with `--new-address`. Nothing is on the relay that you need. |

## If it does not work

| You read | Do |
| --- | --- |
| `NOT admitted  this device` | The relay does not have your pass, or has an older one. |
| `note: listening for peers: the relay in config.toml is not the one of this device's link address` | Step 3.2: your address still lies at the old one. |
| `the pinned DERP region cannot be reached` | The relay is down, a firewall is in between, or the `cert=` in `config.toml` is not the one that `spo relay show` prints. |
| In the relay's log: `refused ... connection(s) with a tunnel key that no member's pass names` | A member enrolled somebody and gave you no new pass, or a stranger tried. |

To try it on one computer, use `--host 127.0.0.1`. Cards that name a relay on the loopback are accepted only by a device whose own `config.toml` does so too.
