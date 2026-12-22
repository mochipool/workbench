# Hosts

Every host the `spo` binary can contact, when, and how to replace it or turn it off. No server belongs to the project, and none is one that every operator must use. `spo capabilities` prints the list for your workspace, without contacting anything. Behaviour: [Xhosts](../../spec/extensions/Xhosts.md).

Hosts in the first table are compiled in as defaults. A test compares this page with the code, so that a new one cannot appear without a row here.

## Built-in hosts

| Host | For | Mode and command | Chosen by you? | Replace, or turn off |
| --- | --- | --- | --- | --- |
| `api.koios.rest`, `preprod.koios.rest`, `preview.koios.rest` | Chain reads and submission; learns the addresses you ask about | Light with `[koios]`; online only when named in `spo provider order`. Every command that reads the chain or submits | Yes: shown and confirmed at `init` or `provider set koios` | `[koios] url`; or no `[koios]` section, with `[ogmios]` or `[node]` |
| `uptime.live` | The protocol parameters document, with the constitution and the last enacted actions | Light with `[koios]`. Every command that builds a transaction, `offline new`, `offline add`, governance commands | No: a default | `[koios] parameters_url`: another copy, or `"provider"` for the provider's own answer. Not asked without `[koios]` or in online mode |
| `ipfs.io` | An anchor document at an `ipfs://` address | Light and online. Governance commands that read an anchor; said before the request | No: a default | `[ipfs] gateway`: another gateway, or `"off"` |
| `api.handle.me`, `preprod.api.handle.me`, `preview.api.handle.me` | ADA sub-handles (`$sub@name`); the answer is checked on chain | Light, or online with a web provider named. Only when you type a sub-handle; no command looks one up unasked | No: a default | `[handles] url`: another API, or `"off"` |
| `tokens.cardano.org` | The token registry | Light, mainnet. `asset meta check` | No: a default | `[registry] url`: another server, or `"off"` |
| `tailcat.dev` | The relay map of the peer link, and with it the relays it lists, which pass encrypted packets when two devices have no direct path | Light and online. `session`, `serve`, the first `party card export`, `party serve`, `party connect`; said before the request | No: a default of the tunnel library | `[tailcat] derp_map_url`: your own map with your own relay. Not contacted by a workspace that never starts a link |
| `*.amazonaws.com`, `*.amazonaws.com.cn` | AWS KMS, STS and S3 of a region you name | Any. Unlocking with a KMS slot; a workspace or a backup sink at `s3://` | Yes: only with `[kms]` or an `s3://` location | `[kms] private_endpoint`, `[kms] private_sts_endpoint`; for S3 the variable `AWS_ENDPOINT_URL_S3` |
| `metadata.cardano-testnet.iohkdev.io` | Nothing: the test networks' registry of upstream, which no longer resolves | Never contacted: named in the code as a note only | - | `[registry] url` gives a test network a registry |

`"provider"` has a price with Koios alone: Koios states neither the constitution nor the last enacted actions, and its answer cannot go into a transfer file, so `offline new` and `offline add` refuse. A command that needs one of them says so. With Ogmios beside Koios, the constitution comes from Ogmios.

## Hosts you name

They have no default. Without the setting, nothing of the kind is contacted.

| Setting | For | Mode |
| --- | --- | --- |
| `[ogmios] url` | Chain reads and submission | Light; online when named in `spo provider order` |
| `[node] address` | Chain reads and submission | Online; light when the node is in the order |
| `[store] location` (`--store`, `SPO_STORE`) | The workspace in your own bucket | Any |
| `--sink` of `store backup` and `store restore` | A backup sink | Any |
| `[vault] address` | An unlock slot with Vault | Any, at unlock |
| `[kms] private_endpoint` | An unlock slot with KMS through a private endpoint | Any, at unlock |

## Hosts that others name

| Named by | For | Mode |
| --- | --- | --- |
| A chain record | An anchor document, or published pool metadata. `https` only, bounded in size; the command prints the host before the first request | Light and online |
| A peer's link card | The relay that peer is reached by. Checked against your own map before it is used (SPO-Xpeerlink-SEC-206) | Light and online, during a link |

## Offline mode

`mode = "offline"` contacts none of the built-in hosts, no chain provider, no host a record names and no peer, whatever the sections of `spo.toml` say. The exceptions are the ones you name for another purpose than the chain: a Vault or KMS slot, a workspace in a bucket, a backup sink. A workspace on an air-gapped computer has none of them.

## What nobody is asked

There is no update check, no telemetry, and no lookup of a ticker or a price.
