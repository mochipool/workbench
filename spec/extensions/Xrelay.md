+++
id = "Xrelay"
kind = "extension"
title = "A private relay for the peer link"
status = "draft"
contexts = ["pool-operations"]
use_cases = []
depends_on = ["Xpeerlink"]
+++

# Xrelay: a group's own relay for its tunnels

This spec is not upstream behaviour. It holds the point "A private relay for the connection" of decision 4 of [ADR 0016](../../docs/explanation/adr/0016-one-binary-peer-mail.md): the same binary can be the server that passes the packets of two devices that find no direct way to each other. [Xpeerlink](./Xpeerlink.md) is the link that uses it.

Terms: a **relay** here is a DERP server, which passes encrypted packets between tunnel keys that are connected to it. It is not the relay of ADR 0013 and 0014, which held mail and is gone. Its **operator** runs it. A **member** is a name that the operator gave to one pass. A **pass** is the set of tunnel keys that the relay must admit so that one device can be reached there.

## Interface

- **SPO-Xrelay-IF-001** **The address.** `spo-relay://HOST:PORT?stun=PORT&cert=HASH`, written in one way only. HOST is a lower-case DNS name or an IPv4 address, `cert` the SHA-256 of the relay's certificate. It is the whole configuration of a member: `[tailcat] relay` in `config.toml`, which excludes `derp_map_url`. There is no map document to serve.
- **SPO-Xrelay-IF-002** **The pass.** A JSON file with the public tunnel key that the device listens under, the one that each enrolled party dials it under, and the label of the device. At most 512 keys. It holds no secret and no name of a peer. It is not signed: the operator takes it over a way they trust.
- **SPO-Xrelay-IF-003** **The commands.** On the machine of the relay, in a directory that is no workspace: `spo relay init`, `show`, `allow PASS --as NAME`, `deny NAME` and `serve`. They ask nothing, so a service manager can start the relay after a reboot. In a member's workspace: `spo relay pass FILE` and `spo relay check`. `allow` and `deny` take effect on a running relay within seconds. A new pass of a member replaces the old one.
- **SPO-Xrelay-IF-004** **The check.** `spo relay check` asks the relay about each key of the device's pass and says of each whether it is admitted: a refusal is told apart from a relay that does not answer, and from one of an older version, which has to be updated. It fails when one is missing. It asks with the gRPC service `spo.relay.v1.Relay` (ADR 0018) on the relay's one TLS port, on a connection of its own, so a tunnel that runs under the key is not disturbed. It goes straight to the relay, also where the environment names an HTTP proxy.
- **SPO-Xrelay-IF-005** **A replaced tunnel key needs new passes.** The relay knows keys, not devices. After `spo party rotate --tailcat` (SPO-Xpeerlink-INV-208) it admits the replaced key and refuses the new one until it has a new pass of that device, and a peer that accepted the new identity needs one as well, because the device now calls it under another key. Both commands say so when `[tailcat] relay` is set, with the command that writes the pass. A new pass given under the same name takes the old keys away. A key that is still admitted lets a thief use the relay, and nothing more at a peer that accepted the new identity: its tunnel refuses the key.

## Invariants

- **SPO-Xrelay-INV-001** **The relay holds nothing.** What it keeps on the disk is its address, its certificate and the keys of its members. A packet for a key that is not connected is dropped. A relay that is replaced from its one file, or restarted, serves on, and the devices come back by themselves: nothing that waits in an outbox depends on it.
- **SPO-Xrelay-INV-002** **No way around it.** With a relay of its own a device uses no public one: its new address lies at that relay, it does not listen on an address that lies at another (it says so, and how to make a new one), a peer's address without a relay is not dialled, no map is fetched, and the two older commands that know only maps refuse to run. A peer's card may name another relay: the peer chose where it can be reached.

## Security

- **SPO-Xrelay-SEC-001** **Only the listed keys are served.** The server asks an admission gate in the same process for each client, after the client proved its key. A key in no pass is refused, and so is every client when the gate cannot answer. A key that is taken away loses its connection within seconds; the connections of the others end with it and are made again. The program makes a DERP server in one function, which sets the gate, and never as a mesh peer (an architecture test).
- **SPO-Xrelay-SEC-002** **The certificate is pinned.** The relay makes its own certificate; a member accepts the one whose hash is in the address, for the host in it, and no other. No authority, no name server and no ACME account is trusted. TLS is version 1.3. The relay does not start with a certificate that its address does not name.
- **SPO-Xrelay-SEC-003** **The file of the relay** is `relay.json`, readable by its owner only, or it is refused; it is written whole and never over another relay. It is not encrypted, because the relay starts without an operator. Its one secret is the key of the certificate: whoever has it can stand in for the relay, which gives what SEC-004 says of the relay's operator, and no content.
- **SPO-Xrelay-SEC-004** **What the relay is and learns.** Its code reaches no key, no envelope and no store. It passes ciphertext between tunnel keys. Its operator can learn the network address of each device, the public tunnel keys, which key talks to which, when and how much, and can drop or delay packets, and do what SPO-Xpeerlink-SEC-085 says of a DERP server's operator. A holder of a member's card or identity can match the listen key to it. The log names no connection; a refused key is named by its first digits. To a stranger it answers a STUN request and two empty probes, and nothing else.
- **SPO-Xrelay-SEC-005** **Bounds.** 1024 connections at once and 128 from one source (an IPv4 address or an IPv6 /64); a request has 10 seconds and 16 KiB of headers; refusals are logged at most once a minute.
- **SPO-Xrelay-SEC-900** **A question needs an admitted key.** Before HTTP/2, the relay sends a public key that it made at its start, and the client answers with its tunnel key and a box, made with the two, that holds a label and a secret exported from this TLS connection. A proof is good on that connection and for this purpose only. A key that is not admitted gets no further byte. An admitted one may ask one question; a second call or an unknown one ends the connection, and so do 15 seconds. The answer says no more than that the key is admitted.
