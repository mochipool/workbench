# Hosts

Every host the `spo` binary can contact, when, and how to replace it or turn it off. No server belongs to the project, and none is one that every operator must use. `spo capabilities` prints the list for your workspace, without contacting anything. Behaviour: [Xhosts](../../spec/extensions/Xhosts.md).

Hosts in the first table are compiled in as defaults. A test compares this page with the code, so that a new host, or a new setting that names one, cannot appear without a row here.

## Built-in hosts

| Host | For | Mode and command | Chosen by you? | Replace, or turn off |
| --- | --- | --- | --- | --- |
| `api.koios.rest`, `preprod.koios.rest`, `preview.koios.rest` | Chain reads and submission; learns the addresses you ask about | Light with `[koios]`; online only when named in `spo provider order`. Every command that reads the chain or submits | Yes: shown and confirmed at `init` or `provider set koios` | `[koios] url`; or no `[koios]` section, with `[ogmios]` or `[node]` |
| `uptime.live` | The protocol parameters document, with the constitution and the last enacted actions | Light with `[koios]`. Every command that builds a transaction, `offline new`, `offline add`, governance commands | No: a default | `[koios] parameters_url`: another copy, or `"provider"` for the provider's own answer. Not asked without `[koios]` or in online mode |
| `ipfs.io` | An anchor document at an `ipfs://` address | Light and online. Governance commands that read an anchor; said before the request | No: a default | `[ipfs] gateway`: another gateway, or `"off"` |
| `api.handle.me`, `preprod.api.handle.me`, `preview.api.handle.me` | ADA sub-handles (`$sub@name`); the answer is checked on chain | Light, or online with a web provider named. Only when you type a sub-handle; no command looks one up unasked | No: a default | `[handles] url`: another API, or `"off"` |
| `tokens.cardano.org` | The token registry | Light and online, mainnet. `asset meta check`, and the ticker and decimals of tokens in confirmations | No: a default | `[registry] url`: another server, or `"off"` |
| `api.projectcatalyst.io`, `api.testnet.projectcatalyst.io` | What the Catalyst service reports about a voting key or a stake key; it learns the keys asked about | Light and online; mainnet and preprod. Only `catalyst status`; said before the first request | No: a default | `[catalyst] url`: another API, or `"off"` |
| `tailcat.dev` | The relay map of the peer link, and with it the relays it lists, which pass encrypted packets when two devices have no direct path | Light and online. Read when a device makes its address: the first link card, a card with `--new-address`, `party rotate --tailcat`, or the first start of `session` or `serve`; a later start keeps the relay of its address. Also `party serve`, `party connect`, and a call to a peer whose address names no relay. Said before the request. When the map does not come, the command fails and names this host and the two settings | No: a default of the tunnel library | `[tailcat] relay`: [your group's own relay](../how-to/run-a-private-relay.md), and no map is read; or `[tailcat] derp_map_url`: another map. Not contacted by a workspace that never starts a link |
| `*.amazonaws.com`, `*.amazonaws.com.cn` | AWS KMS, STS and S3 of a region you name | Any. Unlocking with a KMS slot; a workspace or a backup sink at `s3://` | Yes: only with `[kms]` or an `s3://` location | `[kms] private_endpoint`, `[kms] private_sts_endpoint`; for S3 the variable `AWS_ENDPOINT_URL_S3` |
| `metadata.cardano-testnet.iohkdev.io` | Nothing: the test networks' registry of upstream, which no longer resolves | Never contacted: named in the code as a note only | - | `[registry] url` gives a test network a registry |

`"provider"` has a price with Koios alone: Koios states neither the constitution nor the last enacted actions, and its answer cannot go into a transfer file, so `offline new` and `offline add` refuse. A command that needs one of them says so. With Ogmios beside Koios, the constitution comes from Ogmios.

The code that checks the author signatures of a governance document also holds links to `github.com`, `raw.githubusercontent.com` and `www.w3.org`. They are names inside those documents, not addresses: the CIP contexts they stand for are copies in the binary, and that code cannot open a connection.

## Hosts you name

They have no default. Without the setting, nothing of the kind is contacted.

| Setting | For | Mode |
| --- | --- | --- |
| `[ogmios] url` | Chain reads and submission | Light; online when named in `spo provider order` |
| `[node] address` | Chain reads and submission | Online; light when the node is in the order |
| `[tickers] url` | A ticker-protection service, asked about a pool's ticker before a registration. It learns the ticker and your network address ([Xhosts](../../spec/extensions/Xhosts.md)) | Light and online. `pool register`, and `offline execute` of a queued registration |
| `[tailcat] relay` | Your group's own relay, `spo relay serve` on a machine of a member: it passes encrypted packets, and is asked by `relay check` ([Xrelay](../../spec/extensions/Xrelay.md)) | Light and online, during a link |
| `[store] location` (`--store`, `SPO_STORE`) | The workspace in your own bucket | Any |
| `--sink` of `store backup` and `store restore` | A backup sink | Any |
| `[vault] address` | An unlock slot with Vault | Any, at unlock |
| `[kms] key_arn` | An unlock slot with KMS, at AWS in the key's region (`*.amazonaws.com` above) | Any, at unlock |
| `[kms] private_endpoint` | An unlock slot with KMS through a private endpoint | Any, at unlock |
| `[kms] private_sts_endpoint` | The same, for STS | Any, at unlock |

## Hosts that others name

| Named by | For | Mode |
| --- | --- | --- |
| A chain record | An anchor document, or published pool metadata. `https` only, bounded in size; the command prints the host before the first request | Light and online |
| A peer's link card | The relay that peer is reached by. Checked against your own map before it is used (SPO-Xpeerlink-SEC-206) | Light and online, during a link |

## Who calls you

`spo relay serve` listens for the members of a relay and calls nobody: it needs no workspace, and asks no host for its certificate or for who may connect. `spo serve` and `spo session` are called by the peers you enrolled, through the relay of your address or directly.

## Offline mode

`mode = "offline"` contacts none of the built-in hosts, no chain provider, no host a record names and no peer, whatever the sections of `config.toml` say. The exceptions are the ones you name for another purpose than the chain: a Vault or KMS slot, a workspace in a bucket, a backup sink. A workspace on an air-gapped computer has none of them.

## What nobody is asked

There is no update check, no telemetry and no lookup of a price. No ticker is looked up unless you name a service for it (`[tickers] url`): the upstream scripts ask a fixed one, `spo` none.
