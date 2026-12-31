# config.toml

`config.toml` holds the non-secret settings of an `spo` workspace. It lives beside `workspace.spo`, with mode `0600`. `spo init` writes it; `spo provider set koios` and `spo mode set` edit it. Hand edits are allowed.

Secrets are never in this file: the passphrase and the provider API token are not settings. The token is a record in the sealed store, bound to the endpoint it was stored for: changing `url` withholds it until `spo provider token set` is run again.

## Another file, or no file

| Variable | Meaning |
| --- | --- |
| `SPO_WORKSPACE` | The workspace directory, when `-C` is not given |
| `SPO_CONFIG` | The settings file, in place of `config.toml` in the workspace directory |
| `SPO_<SECTION>_<KEY>` | One setting, over the file: `SPO_NETWORK`, `SPO_MODE`, `SPO_KOIOS_URL`, `SPO_TUI_THEME` |

With `SPO_NETWORK` set, no file is needed. What a variable says is never written to the file. The section `[store]` has `SPO_STORE` and `SPO_DEVICE` instead. A workspace made by an earlier version has its settings in `spo.toml`; that file goes on working.

## Syntax

A subset of TOML, parsed by `spo` itself:

* `key = value` lines and `[section]` headers (one level, plain names);
* values: basic strings in double quotes (escapes `\"`, `\\`, `\n`, `\t`), decimal integers, `true`, `false`;
* `#` comments, on their own line or after a value.

Arrays, inline tables, dotted keys, single-quoted strings, floats and dates are errors.

## Schema

The schema is strict. An unknown key or section, a duplicate key, or a value of the wrong type is an error that names it and the line. A missing `network` is an error. Without `mode` the workspace is offline.

```toml
network = "preview"     # required: mainnet, preprod or preview
mode = "light"          # online, light or offline (the default)

[store]                 # optional; absent = the workspace is in this directory
location = "s3://my-bucket/pool"   # written by store move and store attach
device = "desk"                    # optional: the name others see

[koios]                 # optional; present = Koios is the chosen chain provider
url = "https://preview.koios.rest/api/v1"   # optional endpoint override
parameters_url = "provider"                  # optional: the parameters from Koios itself, not from the hosted document

[ogmios]                # optional; a second provider (Demeter or self-hosted)
url = "https://ogmios.example/"             # required in the section

[hardware]              # optional; every key optional
wait_seconds = 60       # wait for a hardware wallet to answer, 1 to 3600
min_ledger = "8.0.8"    # minimum Cardano app version per vendor
min_trezor = "2.7.2"
min_keystone = "1.7.7"

[handles]               # optional
url = "https://preview.api.handle.me"       # ADA Handle API root override, or "off"

[ipfs]                  # optional
gateway = "https://ipfs.io/ipfs/"           # the gateway for ipfs:// anchor documents, or "off"

[registry]              # optional
url = "https://tokens.cardano.org/metadata"  # token-registry server root, or "off"

[catalyst]              # optional
url = "https://api.projectcatalyst.io/api/v1"  # Catalyst API root, or "off"

[tickers]               # optional
url = "https://tickers.example.org/check"    # ticker-protection service of your choice, or "off" (the default)

[party]                 # optional; multi-party signing, file transport
inbox = "party/inbox"   # default; relative to the workspace directory
outbox = "party/outbox" # default

[tailcat]               # optional; multi-party signing, tailcat transport
port = 7345             # the one TCP port a coordinator serves and a signer dials
derp_map_url = "https://controlplane.tailscale.com/derpmap/default"   # DERP map override
# relay = "spo-relay://relay.example.org:443?stun=3478&cert=..."   # instead of a map: your group's own relay

[tui]                   # optional; the terminal UI
idle_lock = 15          # minutes without a key press before the screen locks; 0 = off
locked_session = "stop" # what a lock does with a session: "stop" or "keep"
theme = "auto"          # "auto" (from the background), "dark", "light" or "mono"
glyphs = "auto"         # "auto" (ASCII when the locale is not UTF-8), "unicode" or "ascii"
motion = "on"           # "off": no spinner
cards = "off"           # "on": v on a peer shows their card as a picture
activity = "off"        # "on": you and a peer who has it on too see when the other writes, reads your request or signs it
companion = "off"       # "on": a cat

[vault]                 # optional; a Vault Transit unlock factor (workspace slot add-backend)
address = "https://vault.example:8200"
namespace = "ops"       # optional (Vault Enterprise, HCP Vault)
mount = "transit"       # default
key = "spo-unlock"      # an aes256-gcm96, aes128-gcm96 or chacha20-poly1305 key, not derived
ca_file = "/etc/spo/vault-ca.pem"   # optional; default: the system roots
auth = "token"          # token (VAULT_TOKEN, else token_file) or jwt
token_file = "/home/op/.vault-token" # default: $HOME/.vault-token
jwt_mount = "jwt"       # auth = "jwt" only
jwt_role = "spo"
jwt_file = "/run/user/1000/vault.jwt"
timeout_seconds = 30    # 1 to 600
allow_loopback_http = false  # default; true allows http:// to a loopback IP only

[kms]                   # optional; an AWS KMS unlock factor
key_arn = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
# KMS and STS: the public endpoints of the key's region, with the system roots.
# The private_* keys are for private (VPC) endpoints only:
# private_endpoint = "https://vpce-0abc.kms.eu-west-1.vpce.amazonaws.com"
# private_ca_file = "/etc/spo/kms-ca.pem"       # the CA of private_endpoint only
# private_sts_endpoint = "https://vpce-0def.sts.eu-west-1.vpce.amazonaws.com"
# private_sts_ca_file = "/etc/spo/sts-ca.pem"   # the CA of private_sts_endpoint only
role_arn = "arn:aws:iam::111122223333:role/spo-unlock"  # with web_identity_token_file
web_identity_token_file = "/run/user/1000/aws.jwt"
role_session_name = "spo-unlock"  # default
timeout_seconds = 30
```

| Key | Type | Meaning |
| --- | --- | --- |
| `network` | string | `mainnet`, `preprod` or `preview`. Selects the preset below and the built-in genesis values. |
| `mode` | string | `online` (your own node, `[node]`), `light` (Koios) or `offline` (clock; no chain check). |
| `[store]` | section | Where the sealed workspace is, when it is not in this directory. The file itself always stays on this computer. Written by `store move` and `store attach`; see [work from any computer](../how-to/work-from-any-computer.md). |
| `[store] location` | string | `s3://bucket[/prefix]`, or a directory (relative to this file). `--store` and `SPO_STORE` come before it. It is not used, and the command fails, when another user could change this file (a link, another owner, group or world writable, on macOS an access control list on the file or its directory, or a volume that ignores ownership), as for `[vault]` and `[kms]`; on the BSDs it is never used, so name the location with `--store` or `SPO_STORE` there. |
| `[store] device` | string | 1 to 32 of `A-Z a-z 0-9 . _ -`: the name another computer shows while this one holds the workspace. `SPO_DEVICE` comes before it. Absent: no name is sent. |
| `[node] address` | string | The operator's own node, for `online` mode or in the provider order: a socket path, `unix:PATH`, or `tcp://HOST:PORT` (`spo provider set node ADDRESS`). No default: no node is contacted without it. |
| `[node] timeout_seconds` | integer | The longest wait for one answer of the node, 1 to 600. Absent: the program's default. |
| `[koios]` | section | The operator's choice of Koios as chain provider. `mode = "light"` needs `[koios]`, `[ogmios]` or `[node]`. Ignored in `offline` mode. |
| `[koios] url` | string | Koios API root. When absent, the network's public endpoint. `https` is required except for a loopback host. |
| `[koios] parameters_url` | string | Where light mode reads the protocol parameters document. Absent: the network's hosted document in the table below, as upstream. `"provider"`: no document; the configured provider answers for the parameters, and with Koios alone the constitution, the last enacted actions and a new transfer file (`offline new`, `offline add`) are then not available, with the reason (SPO-Xhosts-INV-002). Else the URL of another copy, which is checked as the hosted one is: the network, and an age of at most six hours. `https` is required except for a loopback host. `provider set koios` keeps it. Not used in online mode. |
| `[ogmios]` | section | The operator's choice of an Ogmios endpoint as chain provider: hosted by Demeter or self-hosted. Written by `provider set demeter` or `provider set ogmios`. |
| `[ogmios] url` | string | The endpoint, required: there is no public one. `https` is required except for a loopback host. A host name that starts with `dmtr_` carries a Demeter API key and is refused. |
| `[ogmios] token_record` | string | Name of the Secret record that holds the API key (default `ogmios`). |
| `[blockfrost]` | section | Removed ([ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md)). Refused with a message that names the replacement; `spo provider set demeter --url URL` leaves the section out when it writes. |

| `[hardware]` | section | Tuning of the hardware wallet signer. A bare section keeps every default. Not read when the binary has no `cardano-hw-cli`. |
| `[hardware] wait_seconds` | integer | How long a command waits for the device to answer before failing with "no hardware wallet answered" (1 to 3600; default 60). |
| `[hardware] min_ledger`, `min_trezor`, `min_keystone` | string | Minimum app (Ledger) or firmware version of that vendor, dotted numbers such as `8.0.8`. Defaults are upstream's (`8.0.8`, `2.7.2`, `1.7.7`). Lowering one is the operator's decision and the device's profile is judged against it. |
| `[handles]` | section | ADA Handle API settings. |
| `[handles] url` | string | Handle API root. When absent, the network's (`mainnet` `https://api.handle.me`, `preprod` `https://preprod.api.handle.me`, `preview` `https://preview.api.handle.me`). `https` is required except for a loopback host. An unusable value makes capability `ada-handle` absent with the reason; other commands are unaffected. `"off"`: the API is never asked and sub-handles are refused; a root handle is still looked up at the chain provider. |
| `[ipfs]` | section | How `ipfs://` documents are read. |
| `[ipfs] gateway` | string | The root that the path of an `ipfs://` anchor URL is appended to. When absent, `https://ipfs.io/ipfs/`, which upstream uses. `"off"`: such a document is refused; `https://` ones are still read. `https` is required except for a loopback host. The document is checked against its hash either way. |
| `[registry]` | section | The token-registry server (CIP-26) that `asset meta check` asks, and confirmations ask for the ticker and decimals of [tokens](./spo-cli.md#tokens-in-a-confirmation). |
| `[registry] url` | string | The server root; a subject is appended to it (`GET <url>/<subject>`). When absent, mainnet uses the public server `https://tokens.cardano.org/metadata`; **preprod and preview have none**, because the testnet host of upstream's preset (`metadata.cardano-testnet.iohkdev.io`) no longer resolves. On a test network, capability `token-registry` is absent, with that reason, until a `url` is set. `https` is required except for a loopback host; a URL with credentials, a query or a fragment is unusable and makes the capability absent with the reason. `"off"`: no registry is asked. Read in light mode only: offline there is no registry. `asset meta generate` needs no registry. |
| `[catalyst]` | section | The Catalyst service that `catalyst status` asks for voting power. |
| `[catalyst] url` | string | The API root; the registration paths are appended to it. When absent, the one upstream uses: mainnet `https://api.projectcatalyst.io/api/v1`, preprod `https://api.testnet.projectcatalyst.io/api/v1`; **preview has none**, and capability `catalyst-status` is absent with that reason. `https` is required except for this computer; a URL with credentials, a query or a fragment is refused. `"off"`: the service is never asked. Read in light and online mode only; the host is said before the first request, and it learns the keys asked about. |
| `[tickers]` | section | The ticker-protection service that is asked before a pool registration. |
| `[tickers] url` | string | No default: when absent or `"off"`, nothing is asked and the review of `pool register` says that the ticker was not checked. `https`, or `http` to this computer; no credentials and no fragment. Asked as `GET <url>?ticker=<TICKER>` (a query in the URL is kept); only the ticker is sent. The service answers, with status 200, the text `OK` (free), or `{"ticker":"ABC","pool":null}` (free) or `{"ticker":"ABC","pool":"pool1..."}` (held by that pool), or one line of text (not confirmed free). Light and online mode only. A ticker held by another pool is a warning you answer, never a refusal; a service that does not answer stops nothing ([Hosts](./hosts.md)). |
| `[party]` | section | Where the file transport keeps its directories. |
| `[party] inbox` | string | The inbox directory, relative to the workspace directory unless absolute. Default `party/inbox`. It must be a local directory only the operator can write to (not a link, not group- or other-writable, not a network or FUSE file system) and **never a synced folder**. `spo party inbox import` refuses it otherwise. |
| `[party] outbox` | string | Where `party request export` and the invitations of `party serve` write by default. Default `party/outbox`. |
| `[mail]` | section | Peer mail. |
| `[mail] hold_padding` | boolean | `true` (default): what this device gives to a [holder peer](./spo-cli.md#holder-peers) is filled up to one of four sizes, so that the holder cannot tell a message from a signing request by its length. `false`: it has its own size and takes less of the room at the holder. |
| `[tailcat]` | section | The tailcat transport. |
| `[tailcat] port` | integer | The TCP port a coordinator serves and a signer dials, 1 to 65535. Default 7345. |
| `[tailcat] derp_map_url` | string | Where tailcat fetches its DERP map from (the servers that pass packets between two machines with no direct path; they see no plaintext). `https`, or `http` from this computer. Default: the tunnel library's, `https://tailcat.dev/derpmap.json`; the command says which host it asks ([Hosts](./hosts.md)). |
| `[tailcat] relay` | string | The address of [your group's own relay](../how-to/run-a-private-relay.md), as `spo relay show` prints it. Then no map is fetched and no public server is used. Not together with `derp_map_url`. After a change, make new cards: `spo party card export FILE --new-address`. |
| `[tui]` | section | The [terminal UI](./spo-tui.md#screen-lock). |
| `[tui] idle_lock` | integer | Minutes without a key press before the screen locks, 0 to 1440. Default 15. `0` turns the idle lock off. |
| `[tui] locked_session` | string | `stop` (default): locking ends the session and the lists. `keep`: the session goes on behind the lock. |
| `[tui] theme` | string | The [look of the TUI](./spo-tui.md#look). `auto` (default): `light` or `dark` by the background colour the terminal reports when `spo tui` starts, `dark` when it reports none. `dark`, `light`: that theme, and the terminal is asked nothing. `mono`: no colour; bold, faint and reverse video only. `NO_COLOR` set to anything makes it `mono` whatever this says. |
| `[tui] glyphs` | string | `auto` (default): Unicode where the locale (`LC_ALL`, `LC_CTYPE` or `LANG`, the first that is set) is UTF-8, ASCII otherwise. `unicode`, `ascii`: those. |
| `[tui] motion` | string | `on` (default): a spinner turns while a command or a session works. `off`: a still mark instead. |
| `[vault]` | section | A Vault Transit key used as an unlock factor ([how-to](../how-to/unlock-with-vault-or-kms.md)). **Linux and macOS**: on macOS `config.toml` and the workspace directory must have no access control list (`chmod -N` removes one) and must not be on a volume that ignores ownership. Not supported on the BSDs, where `[vault]` and `[kms]` are never used because access control lists are not read there (the command that needs them refuses and says so), and Windows is not supported at all. `address`, `namespace`, `mount` and `key` are read by `workspace slot add-backend --backend vault`, which stores them in the slot. They stay the authority: the slot's copy is a claim, and every unlock, verify and restore refuses a slot whose backend differs from these before any credential is read or any call is made (SPO-Xunlock-PRE-045). |
| `[vault] address` | string | `https://host[:port]`. No path, query or credentials. |
| `[vault] allow_loopback_http`, `[kms] allow_loopback_http` | boolean | `true` allows plain `http` to a loopback IP address (`127.0.0.1`, `[::1]`) for that section's endpoints: a local agent or a test server. Default `false`: TLS always. A slot cannot turn it on. |
| `[vault] namespace`, `mount`, `key` | string | The namespace (optional), the Transit mount (default `transit`) and the key name. The key must be of a type that takes associated data and must not be a derived key; the client reads its configuration and refuses otherwise. |
| `[vault] ca_file` | string | A PEM file of the CA certificates that sign the server's certificate. Default: the system roots. |
| `[vault] auth` | string | `token` (default): the token in `VAULT_TOKEN`, else in `token_file` (default `$HOME/.vault-token`, where `vault login` keeps it). `jwt`: a JWT login at `auth/<jwt_mount>/login` with `jwt_role` and the JWT in `jwt_file`. Token and JWT files must be regular files (no symbolic link, no pipe) owned by you and readable by you only. The token is looked up first; a token with TTL 0 or the `root` policy is refused. |
| `[vault] timeout_seconds` | integer | The deadline of each call, connection included, 1 to 600. Default 30. |
| `[kms]` | section | An AWS KMS symmetric key used as an unlock factor. `key_arn` and the endpoint (the public one of its region, or `private_endpoint`) are read by `workspace slot add-backend --backend kms`, which stores them in the slot; as with `[vault]`, they stay the authority at every unlock. |
| `[kms] key_arn` | string | A key ARN (`arn:aws:kms:<region>:<account>:key/<id>`). An alias or a bare key id is refused: every answer's key id is compared with this ARN. The KMS and STS endpoints are the public ones of its partition and region, with the system roots. |
| `[kms] private_endpoint`, `private_ca_file` | string | For a private (VPC) KMS endpoint only: its URL, and the PEM file of its CA (used for this endpoint only). `private_ca_file` without `private_endpoint` is refused. |
| `[kms] private_sts_endpoint`, `private_sts_ca_file` | string | For a private (VPC) STS endpoint only: where the web identity token is sent instead of the public STS endpoint, and its CA (for this endpoint only). `private_sts_ca_file` without `private_sts_endpoint` is refused. |
| `[kms] role_arn`, `web_identity_token_file`, `role_session_name` | string | A web identity exchanged at STS `AssumeRoleWithWebIdentity` for 15-minute credentials. Default: `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_SESSION_NAME` (default `spo-unlock`). The token file may be a regular file or kubelet's projected token (the link `token -> ..data/token`, mode 0644 or 0640, owned by root); it must be owned by you or root, not writable by group or others, at most 16 KiB, and every directory on its path must be closed to other users (or root's with the sticky bit, as `/tmp`). Read bits for group and others are allowed: the token is short-lived, and nobody else can replace it. Without a web identity, the environment must hold temporary credentials: an `ASIA` key id with `AWS_SESSION_TOKEN`; any other key id is refused. |
| `[kms] timeout_seconds` | integer | As for `[vault]`. |

The key `relay_login_max` in `[party]`, of a file written before [ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md), is accepted and ignored, and is left out when `spo` next writes the file (SPO-Xparty-INV-043).

No Vault token, JWT, AWS access key, secret key or session token is ever a setting: `[vault]` and `[kms]` have no key for one, and such a key is an unknown key and an error.

The tailcat node key, the pre-shared key and the coordinator's address are **sealed records**, never settings: a key such as `psk`, `node_key`, `address` or `auth_key` is an unknown key and an error. There is no tailcat auth key anywhere: the pre-shared key is part of the address, which a coordinator gives only inside an invitation sealed to one signer.

There is no default provider. `[koios]` is written only after the operator confirms the privacy statement, at `init --mode light` or `provider set koios`; `[ogmios]` likewise at `provider set demeter` or `provider set ogmios`.

## Network presets

From the upstream presets ([Cconf](../../spec/upstream/common/Cconf.md): SPO-Cconf-INV-004, INV-006, INV-011).

| Network | Network id | Address prefix | Byron epochs | Koios URL | Light-mode parameters | Handle API |
| --- | --- | --- | --- | --- | --- | --- |
| `mainnet` | `mainnet` | `addr` | 208 | `https://api.koios.rest/api/v1` | `https://uptime.live/data/cardano/parms/mainnet-parameters.json` | `https://api.handle.me` |
| `preprod` | `1` | `addr_test` | 4 | `https://preprod.koios.rest/api/v1` | `https://uptime.live/data/cardano/parms/preprod-parameters.json` | `https://preprod.api.handle.me` |
| `preview` | `2` | `addr_test` | 0 | `https://preview.koios.rest/api/v1` | `https://uptime.live/data/cardano/parms/preview-parameters.json` | `https://preview.api.handle.me` |

The address prefix is CIP-19, not part of Cconf. `[koios] parameters_url` replaces the light-mode parameters URL. Every host, with how to replace it: [Hosts](./hosts.md).

## Genesis files

Not in `config.toml`, and not needed: the values `spo` uses of the Shelley and Byron genesis of the three networks are built in. For a private network that answers to one of these names, `--shelley-genesis` and `--byron-genesis` replace them, and after them `networks.<name>.shelleyGenesis` and `byronGenesis` of the [tool manifest](../how-to/install-spo.md#the-external-tools) (the packaged binary names the published files there). A file whose values are not the network's own is used and reported with what differs. In online mode, without a file, the node is asked.
