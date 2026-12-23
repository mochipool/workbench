+++
id = "Xhosts"
kind = "extension"
title = "Third-party hosts: every one is named, said and replaceable"
status = "draft"
contexts = ["chain-access", "peer-link"]
use_cases = ["ListCapabilities"]
depends_on = ["Cconf", "Clight", "Caddr", "21b", "Xpeerlink", "Xrelay"]
+++

# Xhosts: third-party hosts

This spec is not upstream behaviour. Upstream's scripts name fixed servers: a parameters document, an IPFS gateway, a Handle API, a token registry. The port keeps those names as defaults where there is one, and adds that no server is one that every operator must use. The list of hosts is the reference page [Hosts](../../docs/reference/hosts.md), which a test holds equal to the code.

## Interface

- **SPO-Xhosts-IF-001** `[koios] parameters_url` names the light-mode parameters document (SPO-Cconf-EXT-001): absent, the network's hosted one; `"provider"`, no document, and the parameters are the configured chain provider's own answer; else the URL of another copy, checked as the hosted one is (SPO-Cconf-PRE-006, SPO-Cconf-PRE-007). `[ipfs] gateway` names the root that the path of an `ipfs://` URL is appended to; absent, the gateway upstream uses (SPO-21b-EXT-002). Both must be `https`, or `http` to this computer, without credentials. This computer is the name `localhost` or a loopback address in its usual form: any other spelling (`x.localhost`, `localhost.`, `127.1`, `0.0.0.0`) is given to a resolver, which somebody on the network may be.
- **SPO-Xhosts-IF-002** The word `"off"` switches a host off: `[ipfs] gateway` (an `ipfs://` document is then refused, an `https://` one is still read), `[handles] url` (sub-handles are refused; a root handle is still looked up at the chain provider, which contacts no other host) and `[registry] url` (the registry is not asked).

- **SPO-Xhosts-IF-540** `[tickers] url` names a ticker-protection service that is asked about a pool's ticker before a registration. There is no default: absent, or `"off"`, no service is asked, since no server is one that every operator must use. The URL is `https`, or `http` to this computer as IF-001 says, without credentials or a fragment; a query it has is kept. Only light and online mode ask it.
- **SPO-Xhosts-IF-542** The question is `GET <url>` with the parameter `ticker` added, and nothing else: never the registration protection key that upstream also sends (SPO-05c-SEC-002). The answer is read only with status 200, as one of: the text `OK` (free, upstream's contract, SPO-05c-EXT-001); the JSON object `{"ticker":"<the ticker asked>","pool":null}` (free) or with `"pool":"pool1..."` (held by that pool), with those two members and no other; any other single line of printable text of at most 200 bytes, which does not begin with `<` or `[` (not confirmed free, and repeated as the service's words).
- **SPO-Xhosts-SEC-543** The answer is hostile input: at most 4096 bytes are accepted, the question ends after 10 seconds, at most 3 redirects are followed and only to the same scheme and host, JSON is read strictly (no duplicate or unknown member, nothing after it, the pool id decoded), and what is printed from it is escaped. Anything else is no answer.

## Invariants

- **SPO-Xhosts-INV-541** The ticker list never stops a registration by itself, because the chain does not enforce tickers. A ticker held by another pool, or not confirmed free, is a warning that the operator answers; no answer from the service is recorded as a check that was not made.

- **SPO-Xhosts-INV-001** In offline mode no command makes a chain, web or peer request, whatever the sections of `spo.toml` say: no reader of one is wired, and the peer link refuses to start and to fetch a relay map. What the operator named outside the chain (the unlock backend, the place of the workspace, a backup sink) is used in every mode.
- **SPO-Xhosts-INV-002** With `parameters_url = "provider"` and no other source, what only the hosted document holds is absent with that reason and never derived: with Koios alone the constitution and the last enacted actions, and a transfer file is refused, since Koios' answer is not in the names the offline machine reads (SPO-01workOffline-EXT-002). A parameter the provider does not state is an error, never a default.
- **SPO-Xhosts-INV-003** A setting given replaces the default: the default host is then contacted by no command.
- **SPO-Xhosts-SEC-994** **A URL the chain names is fetched over https only.** The published pool metadata and the anchor documents are fetched at URLs that the chain, a provider or a file chose: plain http is refused for them, the loopback included, before any request is made, so such a URL cannot reach a service of the operator's own machine. Plain http, on the first hop only and only to `localhost` or a loopback address, is allowed for the IPFS gateway of `[ipfs] gateway`, a URL the operator typed (a local IPFS node). A redirect is followed to https only (SPO-Xhosts-SEC-543 for the ticker service).
- **SPO-Xhosts-SEC-995** **An answer that is not 200 is reported by its status code alone.** No byte of its body, and not the reason phrase the server sent, appears in the error printed to the terminal.

## Messages

- **SPO-Xhosts-OUT-540** `spo pool register` asks before anything is signed, for a first registration and for a re-registration unless the chain shows the pool already registered with this ticker or this metadata hash. The review says which: the ticker is free, is registered to this pool, is registered to pool `<id>`, is not confirmed free (with the service's line), was not checked because the service did not answer, or was not checked against a protection list because none is configured (with how to configure one). A reservation by another pool, or an answer that is not confirmed free, is asked about on its own before the transaction's question; a later run that finds the witness collection open asks the list again. `spo offline execute` of a queued registration asks too (SPO-01workOffline-EXT-009): the answer is a warning in its summary, and it is asked about even with `--yes`.

- **SPO-Xhosts-OUT-001** `spo capabilities` lists every host that commands can contact under the configuration, what for, the setting that names it, and whether the operator chose it. Hosts that a chain record or a peer's link card names cannot be listed; the output says so for the chain's.
- **SPO-Xhosts-OUT-002** Before a device makes its link address (the first card, `--new-address`, `party rotate --tailcat`, the first start of a session), and before `party serve` and `party connect` start, the command prints once the host that gives it a relay: the group's own (`[tailcat] relay`, SPO-Xrelay-IF-001; no map is then read), or that of the relay map and whether it is the default. A later session keeps the relay of its address, and prints nothing. Before an anchor document is read through the gateway, it prints the gateway's host as such, not as a host named on chain.
- **SPO-Xhosts-OUT-003** When the relay map cannot be fetched, the command that needs it (the first start of `serve` or `session`, a first or a new card) fails with the map's host, the reason and the two settings that do without that host: `[tailcat] relay` and `[tailcat] derp_map_url`. No address is stored.
- **SPO-Xhosts-OUT-885** An announcement of a host names the loopback in plain words (`this machine`), neither quoted nor escaped as a host name is.
