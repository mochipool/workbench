# spo CLI

This page lists every `spo` command and option that is wired. `spo` is the Go reference implementation in `spo/`. Commands not listed here do not exist yet.

The same commands are available as menus and forms in the terminal UI: see [spo TUI](./spo-tui.md).

Run it with `nix run --accept-flake-config .#spo -- <args>`. A binary without the package (a release file, `go build`) works alone too: the genesis values of the three networks are built in, and only a hardware wallet, a security key and upstream's gpg-encrypted keys need [programs of their own](../how-to/install-spo.md#the-external-tools), which the package brings.

## Synopsis

```
spo [-C DIR] [--passphrase-fd N] [--accept-rollback] COMMAND ...
```

With no command, `spo` opens the [terminal UI](./spo-tui.md) when a person is at a terminal. Otherwise it prints its help.

## Global options

| Option | Meaning |
| --- | --- |
| `-C`, `--workspace DIR` | Workspace directory. Default: the current directory. |
| `--passphrase-fd N` | Read the workspace passphrase from inherited file descriptor `N` instead of prompting. The trailing newline is stripped. An empty value is refused. |
| `--accept-rollback` | Open a workspace file that is older than the state recorded for it (see [Rollback detection](#rollback-detection)). Never saved; a warning is printed whenever it is used. Use it once, after you restored an older backup on purpose. |

| `--store LOCATION` | Where the sealed workspace is, when not in the workspace directory: `s3://bucket/prefix`, or a directory. Default: the variable `SPO_STORE`, then `[store] location` in `config.toml`, then the workspace directory. The settings stay in `-C`. See [below](#store-location-store-attach-store-move-store-checkpoint). |

There is no option that works on a plain directory in the upstream scripts' file layout, and none that writes a signing key or any other secret unprotected: the release binary is unable to (ADR 0011 (proposed), [Xcustody](../../spec/extensions/Xcustody.md)). A directory in that layout is brought in with [`workspace import`](#workspace-import-dir). A build made with `-tags plainlayout` (the parity and differential checks, not a release) adds a global `--upstream-layout` for its tests; the release has no such flag.

There is no passphrase flag and no passphrase environment variable. A passphrase is never taken from `argv` or the environment. Without `--passphrase-fd`, the passphrase is read from the terminal without echo; with no terminal the command fails and names `--passphrase-fd`.

Prompts, warnings and `note:` lines go to stderr; results go to stdout. After every successful open of the store, the notices the store produced (for example a recreated head file) are printed to stderr, each prefixed `note:`.

A command that needs a chain capability, a transfer file or a genesis checks for it when it starts, before it asks for the passphrase or anything else, and fails with one error listing everything it lacks and why. `spo capabilities` shows the same list. Locked memory: `spo` locks the pages that hold secrets. When the locked-memory limit is too low it exits with advice naming `ulimit -l` (`RLIMIT_MEMLOCK`). Opening one secret of the largest size needs 3,203,072 bytes on Linux with 4 KiB pages and 3,637,248 bytes on macOS with 16 KiB pages; macOS sets no limit unless you do.

Shell completion (`spo completion SHELL`) completes the names a command takes (wallet, pool, stake key, policy, asset, DRep, committee key, voting key, Calidus key, party), directories and files of the extension a flag names. Names are read from the workspace without a passphrase prompt, and a sealed workspace cannot be opened without one, so the shell never offers workspace names in the release (it has no plain directory to read them from); it completes paths only, directories and the files of the extension a flag names. The TUI uses the same hints; see [spo tui](./spo-tui.md).

A command that documents flags as mutually exclusive or required together declares them to cobra, so the error is cobra's (`if any flags in the group [a b] are set none of the others can be; [a b] were all set`) and the TUI form shows it before the run. `wallet new` (`--mnemonic`, `--mnemonic-in-fd`, `--hardware`), `pool opcert check` (`--number`, `--opcert-file`) and `workspace export` (`--password-fd`, `--generate-password`: exactly one) do.

## Workspace

A workspace is a directory with:

* `workspace.spo`: the sealed store. Every record, name and key is encrypted; see [ADR 0003](../explanation/adr/README.md).
* `workspace.spo.head`: the chain head recorded after every write, for rollback detection. Not secret; keep it beside `workspace.spo`.
* `config.toml`: non-secret settings, mode `0600`. See [config.toml](./config-toml.md).
* `offlineTransfer.json` (offline mode only, made on the online machine with `offline new` and `offline add`): read by `wallet send` and `address`, and managed by the `offline` commands; see `--transfer-file`.
* `extracted/` (created by `offline extract`): the files carried in the transfer file.

Every command that touches keys or records opens the sealed store.

## Commands

### `workspace migrate`, and `<kind> rename`, `<kind> merge`

`spo workspace migrate [--quarantine POOL]... [--remove-copies]` converts a workspace of the old format (records keyed by the name of their owner) to the current one, where a record is keyed by the anchor identity of its owner and a name is a label ([ADR 0010](../explanation/adr/0010-object-identity.md); how to: [Migrate a workspace](../how-to/migrate-a-workspace.md)). Every other command on an old workspace refuses and names this one. It asks for the passphrase, copies the file beside it first (`<file>.pre-migrate-v1`, mode 0600), converts in one transaction (a failure leaves the original), and prints the copy, the counts, the descriptors rewritten, the pools quarantined and the witness slots whose party no longer resolves. It refuses with a list, and changes nothing, when a name in a descriptor resolves to no key or its registration data disagrees with the keys, when one key would belong to two owners, or when two records that become one differ. `--quarantine POOL` goes on for a pool whose own problems those are and leaves it unusable. After the conversion to format 2 the command goes on to store format 3 (ADR 0011: slot kinds and a workspace policy on disk) in a second transaction with a copy of its own, `<file>.pre-migrate-v2`; the workspace gets the policy `standard` and its passphrase and recovery slots are unchanged. A workspace already in format 2 (no records to convert) runs only that step. The copies hold a pool cold key or committee cold key sealed the older way (under the master key alone, no cold-key passphrase); the command prints a warning saying so. `--remove-copies` unlinks the copies after the migrated file passes `VerifyFile` and opens, and keeps them with a message when either fails; deletion is best effort on modern storage (no overwrite is attempted, the bytes may remain). The migration also records a role history from the stored verification key for a Calidus or Catalyst voting signing key that has none. Every other command on a workspace of format 2 refuses, names `spo workspace migrate`, and derives no key first.

`spo wallet rename OLD NEW`, `spo pool rename OLD NEW`, `spo drep rename OLD NEW`, `spo committee rename OLD NEW` and `spo policy rename OLD NEW` give an owner another name. A name is a label, so one record is replaced and no other record of the workspace changes; a name another owner of the kind has is refused.

`spo <kind> merge NAME --from DIR [--as NAME]` (same five kinds) declares an owner of an upstream directory the same as `NAME` in the workspace when their member sets are identical: the workspace keeps its anchor and records the directory's as an alias. It resolves the residual case of the wallet anchor rule (a wallet made stake-only here that gained a payment key; the directory's copy is anchored by its payment key), which an import refuses, showing both. Owners with different member sets cannot merge.

### `init`

```
spo init [--network {mainnet,preprod,preview}] [--mode {online,light,offline}]
         [--recovery-key-fd N] [--yes]
```

Creates the directory if needed, then `config.toml` and `workspace.spo`. Refuses when either file exists. Without `--network`, at a terminal it asks which network; without a terminal it is required. Without `--mode`, at a terminal it asks which mode, with a line on what each means (`offline`: an air-gapped computer, no sessions with peers; `light`: a provider such as Koios, sessions; `online`: your own node, sessions); without a terminal the mode is `offline`, as before. With one computer and no backup nothing can be recovered if it is lost: `init` and `store backup` say so.

* The passphrase is asked for twice without echo, or read once from `--passphrase-fd`. It must be at least 12 characters; an empty passphrase is refused. There is no other strength rule.
* The recovery key is shown once, with an instruction to write it down. The operator must then type back its last group (4 characters, case-insensitive; three tries).
* With `--recovery-key-fd N` (which requires `--passphrase-fd`), the key is written to descriptor `N` and neither shown nor confirmed. `N` must be the write end of a pipe or a Unix socket (a password manager, or the process that consumes the key): a regular file, a directory, a device or terminal, descriptors 0, 1 and 2, and a closed or read-only descriptor are refused before anything is created, because a secret is never written to a file ([Xcustody](../../spec/extensions/Xcustody.md) OUT-005, PRE-006). The same rule applies to `--recovery-key-fd` of `store` commands. If the pipe then fails on write, `init` removes the workspace it just created, since the recovery key went nowhere. A network socket is refused too. `spo` can only check the descriptor: if the program reading the pipe writes the key to a file, the key is on disk in the clear, and that is outside what `spo` can prevent.
* `--mode light` prints what Koios will learn (the pools, addresses and stake addresses queried, the transactions submitted, the requester's network address) and asks `[y/N]`. The default is no; nothing is created on no. `--yes` answers yes, and the statement is still printed. `--mode offline` and `--mode online` configure no provider; for online mode name the node afterwards with `spo provider set node`.

### `list`

`spo list` prints the names of what the workspace holds, by kind: wallets, stake accounts, pools, DReps, parties. Nothing else: no key, address or balance, and it asks no chain. A wallet is named without `.payment` and a stake account without `.staking`; every command that takes a key name accepts the short name or the long one. Two things of a kind cannot share a short name, because creating the second is refused.

### `status`

```
spo status [--check] [--format text|json] [--pool NAME]... [--soon-days N] [--urgent-days N]
           [--shelley-genesis FILE] [--byron-genesis FILE] [--byron-to-shelley-epochs N]
```

The operator's overview of the workspace. It reads the records and changes nothing: no chain or provider is asked in any mode, no provider token is read, no audit row is written and no message is marked read. It runs beside an open session (`spo desk`, `party serve`), and on a sealed layout opened read-only (`-C DIR --pin PIN`). [Xcustody](../../spec/extensions/Xcustody.md) IF-017 to IF-019, INV-024 to INV-026, MODE-006, OUT-012, SEC-006.

The text output starts with `Needs attention:`, one line for each pool that is not ok (worst first), one for the transactions that wait for confirmation and one for the decisions in the inbox, each with the next command. When nothing needs attention it prints `Nothing needs attention.`. Four sections follow:

* **Pools.** For each pool (a cold key, its device file or its descriptor): the KES key (`key 003`) of the newest operational certificate, its start and expire periods and the current one, the expiry time and the days left, and the severity; the counter of the certificate in use and the next counter; a KES key that was generated and has no certificate yet. The expiry is the start of the expire period, worked out from the network's genesis values (built in for mainnet, preprod and preview; `--shelley-genesis` for a private network). Without them the date that `pool opcert issue` stored is used, and the output says so: that date is the issue time plus the whole span, so it can be up to one KES period (36 hours on mainnet) late.
* **Waiting for confirmation.** The pending records that `spo tx settle` applies (asset mints and burns, pool registrations and retirements): the count, then up to 20 of them, oldest first, with the kind, the transaction id, what it is for and when it was recorded.
* **Mail.** The signing requests and other decisions (rotations, proofs, renewals) that wait, the unread messages, and what waits in the outbox with its soonest expiry. Counts only, no text. If the mail cannot be read, this section says why and the rest still shows.
* **Workspace.** Where it is (a directory, a location, a sealed layout) and how it is held, the unlock policy, the number of slots, whether one of them is a recovery slot, and when the checkpoint of its location was signed, or `not recorded` (a workspace on this computer keeps no checkpoint; no backup time is recorded in the workspace). It also says whether a checkpoint key is enrolled.

Severity of a pool: `expired` when the key has expired, `urgent` within `--urgent-days` (default 3), `soon` within `--soon-days` (default 14), otherwise `ok`. A key exactly at a threshold has the worse severity. `unknown` means the workspace cannot say: there is no `kes.expire` record (no certificate was issued in this workspace), it cannot be read, or it does not agree with the genesis values: its expire period is beyond its start period plus the evolutions a key lives (`maxKESEvolutions`, 62 on mainnet), or its start is after its expiry; the reason gives the periods, and the record is not clamped. Unknown is never ok. Both thresholds are whole days from 1 to 3650 and `--urgent-days` must be less than `--soon-days`; anything else is refused before the workspace is opened. `--pool NAME` (repeatable) shows only these pools; a name the workspace does not hold is an error.

**`--check`.** The exit status reports the worst severity of the pools shown: `0` ok (also when there is no pool), `30` soon, `31` urgent, expired or unknown. `1` means any other failure. The overview is still printed. Pending transactions and mail do not change the exit status. With `--passphrase-fd` nothing is asked at the terminal, so it can run as a scheduled job: see [Watch KES expiry](../how-to/watch-kes-expiry.md).

**`--format json`.** One object. Version 1 has these keys. A later version adds keys but does not remove or rename any, and changes the `version` number for any other change. A value that is not known is `null` and is never left out. Times are RFC 3339 in UTC. Names and other text taken from records are escaped as in the text output.

```json
{
  "version": 1,
  "at": "2027-01-15T08:00:00Z",
  "worst": "urgent",
  "thresholds": {"soonDays": 14, "urgentDays": 3},
  "attention": [
    {"kind": "pool", "name": "hurry", "severity": "urgent", "text": "key 002, periods 40 to 102 (now 100), ...", "command": ["pool", "kes", "generate", "hurry"]},
    {"kind": "pending", "text": "1 transaction waits for confirmation, ...", "command": ["tx", "settle"]}
  ],
  "pools": [
    {"name": "hurry", "severity": "urgent", "why": "", "key": 2, "startPeriod": 40, "expirePeriod": 102, "currentPeriod": 100,
     "expiresAt": "2027-01-17T08:00:00Z", "daysLeft": 2, "expirySource": "genesis",
     "certCounter": null, "nextCertCounter": 5, "waitingKey": null, "nextKey": 3, "next": ["pool", "kes", "generate", "hurry"]}
  ],
  "genesisNote": "...",
  "pending": {"count": 1, "oldest": "2027-01-15T07:00:00Z", "more": 0, "damaged": [],
              "items": [{"kind": "pool-registration", "txid": "abab...", "target": "hurry", "action": "", "since": "2027-01-15T07:00:00Z", "queued": false, "validUntil": null}]},
  "mail": {"read": true, "error": "", "requests": 0, "decisions": 0, "unread": 1, "outboxWaiting": 0, "outboxSoonestExpiry": null},
  "workspace": {"where": "/srv/pool", "kind": "directory", "access": "on this computer", "policy": "standard", "slots": 2,
                "recovery": true, "checkpoint": null, "checkpointKey": false, "error": ""}
}
```

* `worst`, `severity`: `ok`, `soon`, `urgent`, `unknown` or `expired`. `worst` is `ok` when there is no pool.
* `attention[].kind`: `pool`, `pending` or `mail`. `command` gives the words after `spo`.
* `pools[]`: `why` says why a pool is unknown, or why its date is the stored one. `key`, the periods, `expiresAt` and `daysLeft` are `null` when they are not known. `currentPeriod` is `null` without genesis values. `expirySource` is `genesis` or `stored`, and empty when the pool is unknown. `waitingKey` is the KES key that waits for its certificate. `nextKey` is the number the next `pool kes generate` will use. `next` is the command that moves the rotation on: `pool opcert issue NAME` when a key waits, else `pool kes generate NAME`.
* `genesisNote` (present only when there are pools and no genesis values): why the expiry was not worked out from genesis values.
* `pending.items[].kind`: `asset`, `pool-registration` or `pool-retirement`. `damaged` names the records that could not be read. `more` counts the items past the first 20.
* `mail.read` is `false` and `mail.error` is set when the mail could not be read. `outboxSoonestExpiry` is the earliest expiry of the outbox items that wait.
* `workspace.kind`: `directory`, `location` or `layout`. `checkpoint` is `null` when none is recorded. `error` says what could not be read (the slot table, the checkpoint key).

### `lost`

`spo lost [--peer NAME]` prints the ordered steps for the loss of your own computer, with this workspace's wallets, pools and peers in the commands: the unlock policy, the wallet proof, telling each peer, the identity, the funds if the passphrase was weak, and restoring from a backup or a bucket. With `--peer`, the steps for when that peer's device is lost: `party revoke`, and what the lost device can still have read. It only prints.

### `store verify`

```
spo store verify [--backup FILE] [--head SEQ:MAC] [--checkpoint FILE.checkpoint --pin PIN] [--layout DIR --pin PIN [--at SEQ] [--locked | --deep]]
```

Opens the workspace (or `FILE`) read-only and checks every record's authentication and the audit chain. Writes nothing. Prints the chain head (sequence number and MAC, hex) and every notice, among them "N cold records without a recovery wrap" (same rule as `store slots`). It also notes each cold record that was healed from its previous wrap, and it FAILS (non-zero exit) while a cold record is out of step with the workspace: a header kind that does not match the policy, a FIDO2 credential that belongs to no current daily slot, or a record a rotation or recovery left under its old factor (`--leave-unreachable`); each is named as `kind/label`. `--with-cold-factor` asks for the factor with no read snapshot held. It does not need `--accept-rollback`.

With `--head SEQ:MAC` the audit chain must also contain that head, after it verified. Two computers that use one location find out this way whether they are shown the same history: give each the head the other prints; one of the two must contain the other's.

Record the head somewhere other than the workspace directory. Replacing both `workspace.spo` and its head file by an older matching pair cannot be detected from the files; comparing with a recorded head can.

With `--backup FILE --checkpoint FILE.checkpoint --pin <workspace id>:ck:<key hash>[:<minimum sequence>]` only the pair is checked, and no passphrase is asked: the checkpoint's SSH signature against the pinned key hash (user presence and user verification must be set), the workspace id and the minimum sequence, then the file's SHA-256, size, workspace id, head and slot-table hash against the signed statement. It does not open the backup; run `store verify --backup FILE` for that. SPO-Xbackup-OUT-016.

With `-C DIR` naming a sealed layout (see "Read-only layout" below), `store verify --pin PIN` is `store verify --layout DIR --pin PIN`, byte for byte; `--deep` presents the credential once, opens the scratch file read-only and decrypts every record through the handle, a cold-role record only as far as the workspace key goes. `--deep` goes with `--layout` too, and not with `--locked`. `--backup`, `--checkpoint` and `--with-cold-factor` do not apply to a layout. SPO-Xlayout-MODE-007.

### Read-only layout: `-C DIR --pin PIN`

`--pin PIN` is a global flag. With `-C` naming a sealed layout (a directory with `heads/` and no `workspace.spo`) the command runs against the layout read-only (SPO-Xlayout-MODE-001 to MODE-006). The pin is required and has the forms of `store verify --layout` except `local`. The top-level `--pin` is only for a layout: with it given and `-C` naming a directory that holds `workspace.spo` (with or without `heads/`) or has no `heads/`, every command is refused first, before the pin is parsed and before anything is read, asked or written (SPO-Xlayout-MODE-010); the mode is decided once at the start of the command (MODE-009). Commands with a `--pin` of their own (`store verify --layout`, `store restore`, `store backups`) are not affected. `--locked` with `--deep` is refused through `-C` as through `--layout`. The commands that work are `store slots`, `store verify`, `workspace slot list`, `workspace policy show` and `workspace checkpoint-key show`; `version`, `toolchain check`, `help` and `completion` do not use the directory; `tui` is refused; every other command is refused with "this is a sealed layout opened read-only; convert it into a workspace to change it: spo store convert --from-layout DIR --pin PIN", before anything is asked. The layout directory is never written and nothing is audited. A cold-role record is never opened from a layout and no cold factor is asked for. The credential is presented once. The scratch store file is private, and removed on every exit. Some commands (`store verify --pin`, `store restore --pin`, `store backups --pin`) have a `--pin` of their own, which wins for them. `--pin` has no effect when `-C` names a workspace.

### `store purge-retired`

```
spo store purge-retired [--dry-run]
```

The relay client was removed ([ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md)); a workspace written before may still hold its list of relays (`relay.list`) and each relay's sealed address with its pre-shared key (`relay.addr`). No other command reads them, and `store verify` says when they are there. The command lists them (never an address or a key) and, after you type `delete`, removes them and writes a `purge-retired-relay` entry to the workspace audit log; no flag answers the question. `--dry-run` only lists. Backups and exports made before keep their copies: treat a pre-shared key that others may have had as known to them.

### `store backup`

```
spo store backup DEST [--no-checkpoint] [--checkpoint-device PATH] [--checkpoint-pin-fd N]
spo store backup --sink URL [--no-checkpoint] [--checkpoint-device PATH] [--checkpoint-pin-fd N]
```

Writes a consistent copy of `workspace.spo` to `DEST` (must not exist, mode `0600`), then verifies the copy and prints its head. The copy opens with the passphrase and recovery key of the moment it was made; a later passphrase change or new recovery key does not reach it. It does not include `config.toml`.

With `--sink URL` (`s3://bucket/prefix` or `dir:/absolute/path`) the verified copy goes to a sink instead of `DEST`; exactly one of the two is given. The object is `backups/<workspace id>/<head sequence, 20 digits>-<sha256>.spo`. An S3 sink is refused for a `standard` workspace and for a bucket that has no versioning, no Object Lock in COMPLIANCE mode with a default retention, or credentials that are not short-lived; (all of this is checked before the workspace is unlocked, so no passphrase, PIN or touch is asked) and credentials must expire within 12 hours and the endpoint must be https. Credentials are read only from the environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` and `AWS_CREDENTIAL_EXPIRATION`, all four) or from a web identity (`AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE`); shared AWS configuration files, SSO caches, container and instance roles are not read, and the region comes from `AWS_REGION` or `AWS_DEFAULT_REGION`; a directory sink is allowed for every policy and prints the `standard` warning. The copy is verified, sent with its SHA-256, read back and compared; then the command prints the object, the head and a `Pin:` line (`<workspace id>:<head sequence>:<head hash>:<file sha256>`) with the advice to keep the pin somewhere other than the sink. An interrupted run says what state is left and can be run again; see [Back up to a sink](../how-to/back-up-to-a-sink.md). [Xbackup](../../spec/extensions/Xbackup.md). Nothing has been run against a real bucket (issues #13 and #17).

**The checkpoint (ADR 0012 stage 2).** When the workspace has a checkpoint key ([`workspace checkpoint-key`](#workspace-checkpoint-key-enrollshowremove)), a backup to a sink is also signed: after the object has been put and read back (nothing is asked of the checkpoint authenticator before that), the checkpoint authenticator asks for its PIN (`--checkpoint-pin-fd` or a prompt; `--checkpoint-device`) and one touch, and the signed statement is put as `backups/<workspace id>/<sequence>-<sha256>.checkpoint`, create-if-absent and read back. The command prints the exact `Pin:` and a `Long-lived pin:` (`<workspace id>:ck:<checkpoint key hash>`) with the sentence that adding `:<sequence>` makes a restore refuse anything older. A signing failure after a verified upload is "uploaded and verified, but NOT signed", with the exact pin and a non-zero status; run the command again and it signs without uploading again. `--no-checkpoint` skips signing. With no key the behaviour is stage 1. A backup to `DEST` with a key writes `DEST.checkpoint` beside it (mode 0600, never overwritten). SPO-Xbackup-OUT-013, OUT-014.

### `store backups`

```
spo store backups --sink URL [--pin <workspace id>:ck:<key hash>] [--below SEQ]
```

Lists the backups of this workspace id in the sink, newest first (sequence, size, SHA-256, object name, and whether a checkpoint sits beside it). With `--pin` it also reads the checkpoints (at most 16) and says whether each verifies against the pinned key hash. SPO-Xbackup-OUT-016. A name under the workspace's prefix that does not parse is listed as `unrecognised (ignored)`. It asks for no passphrase and downloads nothing. Names that a sink supplied are printed quoted, with control and non-printable characters escaped.

With `--layout DIR --pin PIN` the sealed object layout in `DIR` is checked and nothing is changed (SPO-Xlayout-IF-002). `--pin` is required: `<workspace id>:layout:<sequence>:<head hash>`, the long-lived `<workspace id>:ck:<key hash>[:<minimum sequence>]`, or `local`. A locked pass (pin, head chain, signatures, slots object and manifest root by hash, the unlock-policy check) asks for no credential; `--locked` stops there. An unlocked pass opens every object with the workspace credential (never a passphrase for `hardware` or `strict`; `--unlock recovery-composite` is refused), checks INV-007 to INV-011 and INV-017, and writes the rebuilt rows into a private scratch store file that must pass the store's full verification. A failing head stops the check and is named; `--at SEQ` uses an older head the pin accepts. The slot table that picks the credential must be one the pin vouches for (the pinned head's, or a later one that is not weaker, binds the same recovery key and names only this workspace's RP id), else the check refuses before any prompt (PRE-028); a signature counts only for a key the pin vouches for (PRE-029); the slots object is at most 256 KiB (PRE-027). SPO-Xlayout-PRE-020 to PRE-026, OUT-020 to OUT-022, INV-024 to INV-026.

### `store convert`

```
spo store convert --to-layout DIR [--no-checkpoint] [--adopt-layout] [--checkpoint-device PATH] [--checkpoint-pin-fd N]
spo store convert --from-layout DIR --pin PIN [--at SEQ] [--force] [--allow-older] [--allow-other-workspace] [--allow-weaker-policy ...] [--accept-lower-counters] [--network NAME]
```

`--from-layout` checks the layout as `store verify --layout` does and installs it as the workspace through the path of `store restore`: the counter rule, the weaker-policy refusal, older or diverged, another workspace and the checkpoint-key carry all apply, and an existing workspace needs `--force`. It never writes a store file onto the destination itself, opens no record payload, retires nothing, and records the layout pin beside the new workspace so a later `--to-layout` continues the chain. In an empty directory it writes `config.toml` (`--network` is needed) and, since nothing was replaced, says that no counter was compared (as `store restore` now does into an empty directory). The layout pin is recorded only for a head note the workspace would have written. `--pin`, `--at` and the restore flags are refused with `--to-layout`, the checkpoint flags with `--from-layout`. A hardware or strict layout costs two authenticator presentations for a verify (one with `--deep`, or when it is opened read-only) and three for an import. SPO-Xlayout-IF-003, OUT-023, OUT-024, PRE-025, PRE-026. The text below is the `--to-layout` direction.

ADR 0012 stage 3, work package 3 ([Xlayout](../../spec/extensions/Xlayout.md); how-to: [Convert a workspace to a sealed layout](../how-to/convert-to-a-sealed-layout.md)). Writes the workspace into the local directory `DIR` as sealed, padded, content-named objects (`objects/<aa>/<hash>`), the manifest, the plaintext slots object and a head note (`heads/<sequence, 20 digits>`). The workspace file is not changed and stays the only writable store; nothing is retired. The other direction, and the check of a layout, are described above; there is no read-only open yet.

| Option | Meaning |
| --- | --- |
| `--to-layout DIR` | Required. An absolute or relative path or `dir:/absolute/path`. Empty or new, or already a layout of this workspace. Not the workspace directory or inside or above it, owned by you, not group- or world-writable. An `s3://` URL is refused. |
| `--no-checkpoint` | Do not sign the head although the workspace has a checkpoint key. |
| `--adopt-layout` | Trust an existing layout in `DIR` that this machine has no pin for, when the workspace has NO checkpoint key. With a key it never overrides a head that fails verification. The tool prints what it trusts (sequence, audit sequence, hash, time) before it records the pin. |
| `--checkpoint-device PATH`, `--checkpoint-pin-fd N` | The checkpoint authenticator and where its PIN is read, as for `store backup`. |

The workspace is unlocked as for any command (`--passphrase-fd`; `--fido2-device`, `--fido2-pin-fd` for `hardware` and `strict`); `--unlock recovery-composite` is refused. Every refusal that needs no secret is made before anything is asked (anything in `DIR` that is not a layout's regular file, including a FIFO or a link, is refused by name). Every object a head will name is read and hashed in the run, and a file with the wrong content under an object's name refuses the export (a fresh directory is the remedy); a signature file counts only when it verifies against the checkpoint key; heads above this machine's pin are chained onto only when they link, leave no gap and (with a key) verify. Every head built on must be this workspace's history (audit position and MAC; epoch and recovery key since the last rotation). An export interrupted between a head and its signature is completed by the re-run under strict conditions (OUT-019). SPO-Xlayout-PRE-018, PRE-019, OUT-019, INV-018 to INV-023. A single-writer lock (`DIR/.spo-export.lock`) is held for the whole run. Objects are put first (each create-if-absent and read back), then the manifest, then the head; an object that is already there is found, not written again, and with nothing changed since the newest head no head is written ("already up to date"). With a checkpoint key the head note is signed (namespace `spo/head-provisional/v1`) after everything else succeeded and put as `heads/<sequence>.sig`; a signing failure writes no head. Output: counts of objects written and reused, the head sequence and hash, `Pin: <workspace id>:layout:<sequence>:<head hash>` (also kept forward-only in `workspace.spo.layout-<16 hex>.pin` beside the workspace file), `Long-lived pin:` when signed, the advice that an unsigned head protects against accidents only, and a paragraph on what a reader of the directory sees. SPO-Xlayout-IF-001, OUT-014 to OUT-018, PRE-013 to PRE-017, SEC-006, SEC-007, INV-012 to INV-014.

### `store restore`

```
spo store restore (BACKUP | --sink URL --pin PIN | --sink URL --pin <workspace id>:ck:<key hash>[:<minimum sequence>] [--below SEQ]) [--force] [--allow-older] [--allow-other-workspace] [--allow-weaker-policy
                         [--recovery-key-in-fd N] [--current-recovery-device PATH] [--recovery-pin-fd N]] [--network NAME]
```

Verifies `BACKUP` with its passphrase, or through its FIDO2 factors when it is a backup of a `hardware` or `strict` workspace (the daily authenticator: `--fido2-device`, `--fido2-pin-fd`), and installs it as `workspace.spo`, rewriting the head file from it, so the restored workspace opens normally. A backup whose unlock policy is weaker than the workspace it would replace is refused with or without `--force` and `--allow-older`; see `--allow-weaker-policy`.

| Option | Meaning |
| --- | --- |
| `--sink URL`, `--pin PIN` | Download the backup the pin names from a sink instead of reading `BACKUP`. The file is used only when its SHA-256, workspace id and head equal the pin's; then the restore below runs on it unchanged. A restore without a pin is refused. With the long-lived pin `<workspace id>:ck:<checkpoint key hash>[:<minimum sequence>]` instead, the newest backup whose checkpoint verifies is used: at most 16 candidates newest first; for each the checkpoint (at most 16 KiB) is read and verified against the pinned key hash, workspace id, minimum sequence and the object's own name, and only then is the object downloaded and its size, SHA-256, workspace id, head and slot-table hash checked against the statement; a candidate whose checkpoint does not verify is reported and skipped; once a checkpoint verified for sequence N it is a floor: an object that is missing or does not match refuses the restore and names N, and an older backup needs an explicit `--below N`. `--below SEQ` starts the search below a sequence (also after a stop at a limit, which says how many candidates were not examined). A transport or restore failure ends the search, and no valid candidate is a refusal. **Without a sequence the pin proves the backup is authentic, not that it is the newest**: a sink can hide newer backups and offer an older valid one (SPO-Xbackup-SEC-019). An interrupted download is resumed by running the command again with the same pin (partial file `.spo-fetch-<sha256>.partial`, mode 0600, in the workspace directory). The flag combinations that can be checked without the file (an existing workspace needs `--force`, `--allow-weaker-policy` and `--allow-other-workspace` need `--force`) are checked before anything is downloaded; a refusal after the download that is not about the file (a wrong passphrase or PIN) keeps the verified file for the re-run. `--allow-older` works with `--sink` under the counter rule below. |
| `--force` | Replace an existing workspace. |
| `--allow-older` | Accept a backup that is older than the workspace or has diverged from it. Without it such a restore is refused, because it discards every change made since. The counter rule applies: the operational-certificate and KES counters of the workspace are carried forward, never lowered (below). |
| `--accept-lower-counters` | Go on although the counters of the workspace being replaced cannot be fully read because its file is unusable: it does not parse as a workspace or fails verification (nothing is compared), or it is older than its head file with no restore sidecar (the counters in the file are still carried as a floor, and the true counters may be higher: a warning says to check on chain). The restored copy records an audit event. Never honoured for a credential problem, a busy file or an I/O error, and never applies when the workspace being replaced can be opened and its head file agrees. |
| `--allow-other-workspace` | Dangerous. Accept a backup of a different workspace; the current workspace and all it holds is lost. Prints a warning. Needs `--force`. |
| `--allow-weaker-policy` | Accept a backup whose policy is weaker than the workspace's (`hardware` or `strict` replaced by an older `standard` copy). Needs `--force` and the current workspace's recovery credential, checked on the current file before anything is replaced: the recovery key (`--recovery-key-in-fd` or a prompt) and, under `hardware`, the second authenticator (`--current-recovery-device`, PIN from `--recovery-pin-fd` or a prompt). A `strict` workspace has none and is never replaced by a weaker backup. SPO-Xunlock-PRE-033. |
| `--network NAME` | When the directory has no `config.toml`, write one for `NAME` in mode `offline` (change it with `mode set`). Required in that case. |

**The counter rule.** A restore never lowers an operational-certificate counter or a KES counter of the workspace it replaces (ADR 0012 decision 9; [Xbackup](../../spec/extensions/Xbackup.md) PRE-011 to PRE-014). It applies whenever the destination exists and can be opened, whatever its workspace id and whether or not the backup contains its head (a chain can hold a lower counter: `pool opcert issue --counter N` writes N+1 whatever was stored). The destination is opened read-only with the credential given for the backup; when its slots changed since, with its own recovery key (`--recovery-key-in-fd` or a prompt; under `hardware` also `--current-recovery-device` and `--recovery-pin-fd`), asked for only then. If neither opens it the restore refuses, names those flags and shows no value; for a `strict` workspace, which has no recovery key or recovery authenticator, the refusal says instead that it can be opened only with one of its own enrolled authenticators and, if none is left, that the file is to be moved aside, the backup restored into the empty directory and every pool's counter checked on chain (SPO-Xbackup-PRE-015); `--accept-lower-counters` is not honoured for a credential problem (if the credentials are lost, move `workspace.spo` aside and restore into the empty directory; nothing is compared). Per pool, the issue counter (`node.counter`) and the KES counter-next (`kes.counter-next`) are written into the restore's private copy when the destination's is larger, as one audited write with an event per counter, before the copy is installed; a KES key generated and not yet used for a certificate that the backup lacks moves counter-next past its number. The command prints each. `kes.counter` (the newest key) is not carried. A counter record that cannot be carried is refused naming the pool. A destination that does not parse or fails verification compares nothing and refuses with `--accept-lower-counters` as the way through (a file that is not a workspace at all, replaced with `--allow-other-workspace`, needs `--allow-weaker-policy` and `--accept-lower-counters` too; the first refusal names them all). A destination that unlocks but whose head file is ahead of it (rolled back, or the head file rewritten) refuses saying the true counters may be higher, and with the flag its own counters are still carried as a floor, with a warning. The rule never applies as a shortcut: a credential that does not open the destination is a refusal with or without `--allow-older`. A read-only open can leave an empty `-wal` and `-shm` beside the destination until the swap or the next open.

### `workspace checkpoint-key enroll|show|remove`

ADR 0012 stage 2 ([Xbackup](../../spec/extensions/Xbackup.md); how-to: [Back up to a sink](../how-to/back-up-to-a-sink.md#the-checkpoint-key-and-the-long-lived-pin)). The checkpoint key is a FIDO2 credential used as an OpenSSH security-key signing key (`sk-ecdsa-sha2-nistp256@openssh.com`, application `ssh:spo-checkpoint`); the workspace keeps its public key, credential id and key hash in one sealed record.

```
spo workspace checkpoint-key enroll --checkpoint-device PATH [--checkpoint-pin-fd N]
        [--recovery-key-in-fd N] [--recovery-device PATH] [--recovery-pin-fd N]
        [--old-checkpoint-device PATH] [--old-checkpoint-pin-fd N]
spo workspace checkpoint-key show
spo workspace checkpoint-key remove [same recovery and --old-checkpoint-* flags]
```

* `enroll` makes the credential (the authenticator asks for its PIN and a touch) and records it. The authenticator may not be the one the command unlocked the workspace with (compared after auto-pick and symbolic links are resolved) and is probed, without a touch, for each daily slot's credential and refused if it holds one (not under `standard`, which has none; the probe has not been run on a real authenticator); it may be the recovery authenticator (the recovery token is then used at every backup). The first key needs only the unlocked workspace. It prints the key hash, the SSH fingerprint, the SSH public key line and the long-lived pin. The flag is `--checkpoint-device`, not `--fido2-device`, because `--fido2-device` already names the authenticator that unlocks a `hardware` or `strict` workspace.
* Replacing an existing key, and `remove`, need the current recovery credential under `standard` and `hardware` (`--recovery-key-in-fd` or a prompt; under `hardware` also `--recovery-device` and `--recovery-pin-fd`), presented before any credential is made. A `strict` workspace has no recovery path: it needs a signature by the EXISTING key (`--old-checkpoint-device`, `--old-checkpoint-pin-fd`) over a replacement statement (namespace `spo/checkpoint-replace/v1`). SPO-Xbackup-PRE-016 to PRE-018.
* `show` prints the same facts. A workspace rotation keeps the record (SPO-Xbackup-PRE-019). `store restore` carries it into a restored workspace whose backup has none, keeps the backup's own when it differs (naming both hashes), and with the long-lived pin says whether the restored key is the pin's (SPO-Xbackup-PRE-020). `store verify` reports the record as present and `--deep` parses it (PRE-021). `init --policy hardware|strict` and `workspace migrate` say no key is enrolled (PRE-022).

### `workspace slot list|add-fido2|add-backend|remove`, `workspace policy show|set`, `workspace rotate`, `init --policy`, `node export`

ADR 0011 ([Xunlock](../../spec/extensions/Xunlock.md), [Xcustody](../../spec/extensions/Xcustody.md)). How-to: [slots, policy, rotation and node export](../how-to/slots-policy-and-rotation.md).

* `workspace policy show` and `workspace slot list` read the policy and the slot table without any key (kinds, ids, factor kinds; a slot carried over from store format 2 is marked "legacy (rekey to bind policy)"). A FIDO2 factor shows the stored result of the touch probe made at enrolment: `touch enforced`, `touch not enforced` (the authenticator returned its secret to an assertion without a touch: the touch requirement of a cold-role key is then a stated residual risk) or `touch enforcement not confirmed`. "Two different authenticators" is checked by device path and credential only; one token unplugged and plugged again would pass, so use two physically separate tokens.
* `workspace slot add-fido2` opens the workspace, makes a passkey on the authenticator named by `--new-fido2-device` (PIN from `--new-fido2-pin-fd N` or a prompt; without either, the one of `--fido2-device`) with credProtect 3, hmac-secret and user verification, and adds a `fido2-hmac` slot. `--fido2-device` stays the one that opens the workspace. An authenticator that holds a slot, one of the recovery composite and a passkey that can be synced are refused; under `standard` that is a convenience, not a strengthening, and a legacy-only workspace must be rekeyed first.
* `workspace slot add-backend --backend vault|kms --with passphrase|fido2` adds a `composite` slot of a Vault Transit or AWS KMS factor AND a factor the backend does not control (ADR 0011 decisions 5 and 6). The backend is the one `[vault]` or `[kms]` of `config.toml` names. `--with passphrase` asks for a new passphrase for this slot only (twice, or `--new-passphrase-fd N`); it is refused under `hardware` and `strict`, where the other factor must be FIDO2. `--with fido2` makes a new credential on `--fido2-device`, after every refusal of the store (policy, a workspace that needs a rekey, a recovery session) has been checked, so a refused slot leaves no credential on the authenticator. A random 32-byte secret is wrapped at the backend under the workspace's genesis nonce and the new slot id, unwrapped once to check it, unwrapped once more under another slot id (which must be refused: a backend that ignores the context is not accepted), and stored in the slot with the backend's address and key name (or ARN); no credential is stored. The listing shows `backend (<kind> <address> [namespace N] <key>, fingerprint F)`; `add-backend` prints the same fingerprint F and the notice before every backend call ends with it. F is 16 hex digits over the whole reference and the client settings of `[vault]` or `[kms]` that decide where a credential goes (CA, token and JWT files, the JWT mount and role, the private STS endpoint and CA files, the role ARN, the web identity token file, `allow_loopback_http`; paths and flags, not file contents). A slot whose backend `config.toml` does not name is listed with the reference's own fingerprint and "config.toml does not name it" (SPO-Xunlock-OUT-023). `[vault]` and `[kms]` are used only from a `config.toml` that is a regular file (not a symbolic link) with one hard link, owned by the user or root, not writable by group or others, in a workspace directory owned by the user or root that group and others cannot write (the sticky bit does not help), and on macOS only when neither the file nor that directory has an access control list or is on a volume that ignores ownership; never on the BSDs (Vault and KMS unlock are not supported there, and Windows is not supported at all), where access control lists are not read. Otherwise an unlock through a backend and `add-backend` are refused, naming the file, the reason and the remedy (inspect the file, then recreate it and rename it into place), and every other command works as before (SPO-Xunlock-PRE-050). `provider set`, `provider order` and `mode set` refuse to rewrite such a file and change nothing: a rewrite would make its `[vault]` and `[kms]` trusted (SPO-Xunlock-PRE-051). A rotation does not re-create such a slot, and `workspace slot remove` of another slot is refused while one exists: remove the backend slot first and add it again after. How-to: [unlock with Vault or KMS](../how-to/unlock-with-vault-or-kms.md). SPO-Xunlock-OUT-018 to OUT-022, PRE-038 to PRE-049, SEC-014.
* `workspace rotate --policy standard|hardware|strict` (and `workspace policy set`, the same operation) replaces the workspace key and every data key, re-encrypts every payload and writes the slot table of the policy in one transaction. **It makes no copy of the file** (a copy opens with the credentials the rotation revokes); `--keep-copy FILE` asks for one (never overwriting, mode 0600, removed again if the rotation fails; the command says it opens with the OLD credentials and is to be destroyed once the new factors are confirmed). A rotation of a workspace that has a recovery path first asks for the **current recovery credential**: the recovery key (`--recovery-key-in-fd N` or a prompt) and, under `hardware`, the recovery authenticator (`--current-recovery-device`, default `--recovery-device`, PIN from `--old-recovery-pin-fd` or `--recovery-pin-fd`); the daily credential alone cannot rotate. A `strict` workspace has no recovery path and is not loosened. `hardware` needs the new daily authenticator (`--new-fido2-device`, default `--fido2-device`; PIN `--new-fido2-pin-fd`, or `--fido2-pin-fd` when it is the session device) and a different `--recovery-device`; each authenticator has its own PIN (`--fido2-pin-fd`, `--new-fido2-pin-fd`, `--recovery-pin-fd`, or one prompt each that names the role and the device), and the PINs are checked before any credential is made. After a lost daily authenticator the session is opened with `--unlock recovery-composite --fido2-device RECOVERY-DEVICE`: then `--fido2-device` is the current recovery authenticator, `--new-fido2-device` is required and may not be that device, and the recovery key typed for the session is presented again as the proof. Cold-role keys are re-established through their recovery wraps; a cold record that cannot be re-established refuses the rotation, naming it as `kind/label`, unless `--leave-unreachable kind/label` (repeatable) accepts leaving it under its old cold factor (the recovery credential must be presented; a `cold-left` event is audited and `store verify` fails until it is re-established). `workspace slot add-fido2` is refused in a recovery-composite session. `--unlock recovery-composite` is accepted only by `workspace rotate`, `workspace policy set` and `store slots`; another command refuses it before any prompt. `--new-passphrase-fd N` (standard table) and `--recovery-key-in-fd N` (the recovery key of the session and the proof) make the flow scriptable; a recovery-session's recovery key is used once and destroyed. A cold mnemonic made with `--account` or `--index` other than 0 records that path in its record, so a rotation re-establishes it. A record left with `--leave-unreachable` carries a left mark: `store verify` fails and `store slots` lists it until a rotation re-establishes it. `strict` needs `--yes-strict` and has no recovery key. The new recovery key is delivered as `store passphrase change` delivers it (`--recovery-key-fd`). A rekey makes a passphrase and a recovery slot, so it is refused under `hardware` and `strict` with a message that names `workspace rotate`; under `standard` `store passphrase change` and `store recovery-key new` first present the current recovery key (`--recovery-key-in-fd` or a prompt), and `passphrase change` keeps that key. A strict rotation needs `--yes-remove <slot id>` for every slot it removes.
* `workspace slot remove <id or its first characters>` removes a slot by a rotation that re-creates the others (their factors must be present; a recovery slot or composite that stays gets a new recovery key), with the same recovery presentation and flags as `rotate`, and refuses the last slot the policy needs. The removal is in the audit chain.
* `init --policy hardware|strict` creates the workspace under that policy at once (`--fido2-device`, `--recovery-device`, `--fido2-pin-fd`, `--recovery-pin-fd`, `--recovery-key-fd`, `--yes-strict`); no passphrase is asked. The file `workspace.spo.init-pending` marks it unfinished until the rotation has committed. An unknown rotation outcome is settled from the file's policy; a kill between the first workspace and the commit leaves a marker that the next `init` finds, and it removes the leftover only after confirmation (`--remove-unfinished` or `y`). SPO-Xunlock-PRE-035.
* A rotation and `workspace slot remove` write an audit event per removed slot id (`slot-removed`, kind, id). SPO-Xunlock-OUT-017.
* `node export` seals a pool's hot keys to a block producer (see [`node export`](#node-export) below).
* `store backup` prints a warning that names the offline-guessing exposure when the workspace has the `standard` policy.

Session flags: `--unlock passphrase|fido2|backend|recovery-composite` (default: the passphrase when the workspace has a passphrase slot, else `fido2`), `--fido2-device PATH`, `--fido2-pin-fd N`. `--unlock backend` opens through a composite slot with a Vault or KMS factor: the composite's own passphrase (a prompt, or `--passphrase-fd N`, read once per command) or its authenticator, and the backend, reached with the client's own credential (Vault: `VAULT_TOKEN`, the token helper file, or a JWT login, a token with a TTL and without the root policy; KMS: short-lived credentials only). The backend a slot names is checked against `[vault]` or `[kms]` of `config.toml` first: a slot whose backend differs is refused before any credential is read, any prompt or any call, with both values shown (the workspace file may have been altered). Any backend error ends the open (no other slot is tried), naming the slot, the backend kind and address and the kind of failure, never the credential or what the backend sent; `--unlock passphrase`, `fido2` or `recovery-composite` remain. It is refused before any prompt when no slot has a backend factor. In a backend session the approval gate asks for the composite again: the backend and its passphrase typed at the terminal (never `--passphrase-fd`), or its authenticator; a backend-plus-passphrase session signs in a binary without FIDO2 support. In a FIDO2 session the approval gate of `party approve` asks the authenticator again (PIN and touch) instead of the passphrase, and `store backup`/`store verify` verify through the factors. With no FIDO2 factor source in the binary (the libfido2 tools are not in the toolchain manifest) a command that needs one fails before it prompts. Cold-role keys (ADR 0011 decision 6; [how-to](../how-to/slots-policy-and-rotation.md#cold-keys-what-asks-for-the-factor-and-when)): a signing key whose identity has a cold role is sealed under a sub-key, so a command that writes, imports, migrates, signs with or rotates such a key asks for a factor at that moment: `--cold-passphrase-fd N` (the sub-key passphrase, standard; also a prompt, twice when a sub-key is made, never the workspace passphrase), `--new-cold-passphrase-fd N` (the table a rotation writes), or the daily authenticator again under `hardware` and `strict` (`--fido2-device`, `--fido2-pin-fd`; one assertion per cold key per operation). A binary that has no source for the policy refuses before asking. `store verify --deep` reports how many cold-role payloads it could not open; `--with-cold-factor` opens them read-only. `workspace import` refuses a pool whose VRF or KES verification key has the Ed25519 identity of a key the workspace knows in another role. A cold key also carries an HPKE wrap to the recovery public key (not under `strict`), so a rotation through the recovery credential re-establishes it.

### `store location`, `store attach`, `store move`, `store checkpoint`

The sealed workspace can be somewhere else than in `-C`: in a bucket of yours, or in another directory. How-to: [work from any computer](../how-to/work-from-any-computer.md). Spec: [Xstate](../../spec/extensions/Xstate.md). Never run against a real bucket (issue #13).

* `spo store location` prints where the workspace is. For a bucket it also prints the workspace id, whether a computer holds it and which, where a session runs, the newest state this computer saw, the signed checkpoint and what this computer keeps. It asks no credential and changes nothing.
* `spo store attach LOCATION [--network NAME] [--mode offline|online] [--device NAME] [--head SEQ:MAC] [--pin WS:ck:KEYHASH[:MINSEQ]]` sets `-C` up for a workspace kept elsewhere: it opens it once, read-only, with your credential, then writes `[store]` and records the state. `--network` is needed when there is no `config.toml`. With `--head` a state that does not contain that head is refused; with `--pin` the location must have a checkpoint signed by that key (not older than the minimum sequence) that the state contains; with neither a first attach cannot notice an old state. Refused when `-C` holds a workspace file, and when the bucket does not honour conditional writes.
* `spo store move LOCATION [--device NAME] [--keep-old] [--yes]` moves the workspace and leaves one copy in use: open and verify, store a sealed copy, read it back, retire the old place, change `[store]`, and delete the old file, which no later rotation would reach (`--keep-old` keeps it as `workspace.spo.moved-SEQUENCE`; a bucket keeps its last sealed copy). A bucket needs the `hardware` or `strict` policy and must honour conditional writes; both are checked, the first before a credential is asked. It never replaces a workspace in use or another workspace. An interrupted move leaves the workspace in one place and a note, `workspace.spo.move`; other commands and `store location` say so, and the same command finishes it.
* `spo store checkpoint [--checkpoint-device PATH] [--checkpoint-pin-fd N]` signs the current state of a workspace in a bucket with its checkpoint key (PIN and touch) and stores the signature beside it, in place of the one before. Every computer then refuses a state there that does not contain it. Works while another computer or a session has the workspace. Asks nothing when the state is signed already. Needs `workspace checkpoint-key enroll` first.

On a bucket, a command works on a sealed copy in a private directory under `$TMPDIR`, removed when it ends. Every change is stored in the bucket before the command reports it.

| The command | In a bucket |
| --- | --- |
| only reads (`store slots`, `verify`, `backup`, `backups`; `workspace slot list`, `policy show`, `checkpoint-key show`; `address`; the `status` commands of stake, pool, DRep, committee, `tx` and Calidus; `pool opcert check`, `counter`; `pool descriptor show`, `pool metadata show`, `asset show`, `poll show`, `vote tally`, `party list`, `party events`) | Takes no lease, works while another computer holds the workspace, and says so. |
| `init`, `store restore`, `store convert`, `workspace migrate` | Refused: they work on a workspace in a directory. The refusal names the commands to run instead. |
| `session`, `serve` | Holds the workspace only for the moments in which it stores something. One runs over all computers; a second one is refused with the name of the first. |
| does not open the workspace (`mode set`, `capabilities`, `provider set`, `provider order`, most of `offline`) | As before; no request is made. |
| any other | Holds the workspace while it runs. If another computer holds it, waits up to 2 minutes, then stops with nothing changed. |

### `store slots`

Lists key slots: kind (`passphrase`, `recovery`, `fido2-hmac` or `composite`), id, and the key-derivation parameters of a passphrase slot or the factors of a factor slot. A slot carried over from store format 2 says so (it binds no policy and no recovery key; a rekey replaces it). Nothing secret. When some cold-role records have no recovery wrap (a workspace migrated from store format 2 before its first rekey; never reported under `strict`, which has none by design) it ends with "N cold records without a recovery wrap" and the command that adds them (`store passphrase change`, or `store recovery-key new`). The count needs the workspace key and no cold factor: the wrap is authenticated by the outer layer of the cold record. It also lists, by `kind/label` and reason, the cold records that are out of step with the workspace (the same ones `store verify` fails on). No command adds, removes or opens through a FIDO2 slot yet (see the handoff).

### `store passphrase change`

```
spo store passphrase change [--old-passphrase-fd N] [--new-passphrase-fd N] [--recovery-key-in-fd N]
```

Replaces the passphrase. The **old passphrase is typed again**, from a prompt of its own (`Old passphrase (type it again)`) or `--old-passphrase-fd`, apart from the passphrase the session was opened with (SPO-Xunlock-PRE-036); a typing that differs, or no way to ask, refuses before anything else is asked. Then the current recovery key is presented (`--recovery-key-in-fd` or a prompt), and the new passphrase is asked for twice or read from `--new-passphrase-fd`; the 12-character minimum applies. The workspace key is replaced, the recovery key **stays the same** and no new one is made. Backups made earlier keep the old passphrase. The command is refused in a FIDO2 session and under `hardware` and `strict` (use `workspace rotate`).

### `store recovery-key new`

```
spo store recovery-key new [--recovery-key-fd N]
```

Opens with the current passphrase, replaces the workspace key and shows the new recovery key once (type-back check). **The old recovery key no longer works**: a recovery key cannot be added beside another without leaving the old one able to open the workspace, so making one always revokes the old. There is no `--remove-old`, and no command that adds a recovery key without revoking. `--recovery-key-fd` requires `--passphrase-fd`.

### `store recover`

```
spo store recover [--recovery-key-in-fd N] [--new-passphrase-fd N] [--recovery-key-fd N]
```

For a lost passphrase. Reads the recovery key without echo, or from `--recovery-key-in-fd`; the printed grouped form is accepted, in any case, with or without dashes and spaces. Then requires a new passphrase (asked twice, or `--new-passphrase-fd`; 12-character minimum), replaces the workspace key and shows the new recovery key once. The key just used no longer works. This is the only command that reads a recovery key. `--passphrase-fd` is refused here. `--recovery-key-fd` requires both `--recovery-key-in-fd` and `--new-passphrase-fd`. It re-establishes the cold-role keys under a new cold-key passphrase (`--new-cold-passphrase-fd N`, or two prompts) and refuses, naming each such record, when one cannot be re-established; `--leave-unreachable kind/label` (repeatable) accepts leaving a named record under its old cold factor. It refuses on a `hardware` or `strict` workspace and names the recovery-composite procedure above.

### Rollback detection

The store writes `workspace.spo.head` (sequence number and MAC of the newest audit row) after every write. Opening a file whose chain does not contain that head fails: the file is older than its recorded state, which is what an old copy put back looks like. The error says so and names `--accept-rollback`. A missing head file is recreated with a `note:`. Errors from the store are translated into one sentence that says what happened and what to do:

| Situation | Advice |
| --- | --- |
| File older than its head (`workspace.spo.head`) | Restore your newest backup, or if the older file is deliberate, run once with `--accept-rollback`. |
| The location gave an older state than the signed checkpoint beside it | The same. `--accept-rollback` also removes that checkpoint; sign again with `store checkpoint`. |
| The signed checkpoint at the location is damaged or not of this workspace | Bring the object `checkpoint` back (versioned bucket), or compare the state with another computer, run once with `--accept-rollback` and sign again. |
| Head file of another workspace | Restore the right pair of files, or `--accept-rollback` if the swap was deliberate. |
| The location gave an older state than this computer saw (workspace in a bucket) | Run again and compare with another computer; `--accept-rollback` only if the older state is deliberate. |
| Workspace open elsewhere or being replaced | Wait for the other `spo` process. |
| Restore of an older backup | Add `--allow-older`. |
| Restore of another workspace's backup | `--allow-other-workspace` with `--force`; destroys the current workspace. |
| Wrong recovery key (maybe a revoked one) | Use the newest recovery key. |

### `provider set`

```
spo provider set koios [--url URL] [--yes]
spo provider set demeter --url URL [--yes]
spo provider set ogmios --url URL [--yes]
spo provider set node ADDRESS [--timeout-seconds N]
```

`node` names a cardano-node's socket (see [Online mode](#online-mode-and-the-node-provider)): it writes `[node]` with `address` and, with `--timeout-seconds` (1 to 600, default 30 per operation), `timeout_seconds`. `ADDRESS` is a socket path, `unix:PATH` or `tcp://host:port`. The node is your own, so there is no privacy statement and nothing to confirm; the node is not contacted. A `tcp://` address that is not loopback is accepted and the plain-TCP warning is printed (below). `provider token set node` is refused: the socket has no token.

Names a chain provider: writes `[koios]` or `[ogmios]` to `config.toml`. Koios takes the network's public endpoint, or `URL`. `demeter` and `ogmios` configure the same provider, an Ogmios v6 endpoint asked over HTTPS: `demeter` for one hosted by [Demeter](https://demeter.run), `ogmios` for your own. Neither has a default endpoint, so `--url` is required. For Demeter, take the endpoint of the Ogmios port from its console in the form without the API key in the host name (a URL whose host starts with `dmtr_` is refused, because the key would be in `config.toml`), and store the key with `provider token set demeter`. An endpoint that serves another network than the workspace's is refused when a command uses it. The adapter has not been run against a live service: [what is not confirmed](../development/ogmios-unconfirmed.md). Prints the privacy statement and asks `[y/N]` first (default no). A provider is never configured without this step. URLs must be https, except to a loopback address.

With both configured, the harmful-class reads (reward balance and deposit before a deregistration, pool registration, DRep deposit) are cross-checked: see [Two providers](#two-providers-and-the-cross-check).

### `provider order`

```
spo provider order {node,koios,ogmios}...
```

Sets `[provider] order`: the first named provider answers reads, the next is the second source of the harmful-class reads. Every name must have its section and none may be named twice (a second source must be a different provider). `demeter` is accepted for `ogmios`. Without it the order is node, koios, ogmios (the node, when configured, first). In online mode the order also decides which web providers may be asked at all (below).

### `provider token set`, `provider token clear`

```
spo provider token set {koios,demeter,ogmios} [--token-fd N]
spo provider token clear {koios,demeter,ogmios}
```

Store or remove the provider's API token as a secret record in the sealed workspace. `set` reads the token without echo or from `--token-fd`; with neither a terminal nor `--token-fd` it fails with "no terminal to ask for the token on". The token is not written to `config.toml` and is never printed. In light mode it is loaded from the store when a command starts and given to the client. `clear` says `No token was stored.`, and exits 0, when there is none. `demeter` and `ogmios` name the same record: `ogmios`, or the `token_record` of `[ogmios]`. That key is sent as the `dmtr-api-key` header; no redirect is followed.

**A key belongs to one endpoint.** `set` stores, beside the key and inside the sealed store, the scheme, host and port of the endpoint `config.toml` names at that moment (for Koios without a `url`, the network's public API), prints it, and the key is sent there and nowhere else. A command runs without the key, and says on standard error `The stored <provider> API key is NOT sent: ...`, when:

* the endpoint's scheme, host or port changed;
* the key was stored by an earlier version, which recorded no endpoint: run `provider token set` again (nothing is bound on first use);
* `config.toml` is a symbolic link, another user's file, writable by group or others, or in an open directory (`set` is refused then too). On a system where the tool cannot check access lists (not Linux) the file is not refused for that reason alone; the endpoint binding holds there.

`set` needs the endpoint to be named first (`provider set ogmios --url URL`). A change of the path only keeps the key.

**Blockfrost was removed** (the service has shut down, [ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md)). A `config.toml` that still has a `[blockfrost]` section, or names it in the order, is refused with that message by every command that reads it, except `provider set`, which leaves both out when it writes the provider you name. A stored Blockfrost token does no harm and is never sent: `spo provider token clear blockfrost` removes the record named `blockfrost`. For a record of another name, set `token_record` of `[ogmios]` to it, run `spo provider token clear ogmios` and take the line out again.

### Two providers and the cross-check

```toml
[koios]
[ogmios]
url = "https://ogmios.example/"   # required; your Demeter endpoint, or your own Ogmios
token_record = "ogmios"          # optional; the Secret record holding the API key
[provider]
order = "koios,ogmios"           # optional
```

`same_host_ok = true` under `[provider]` (not set by any command; edit `config.toml`) acknowledges that two providers that share a host are independent. Without it a cross-check whose two sources share a normalised host (the host name lower-cased, without port; a loopback address, `localhost` and a Unix socket all count as this machine; no name is resolved) is refused when the Env is built. It weakens the check: independence means different operators running different chain followers, and `spo capabilities` says when the setting is on and which cross-checks it let through. The comparison is of names, not of machines: it does not resolve a name, so two different names for one machine (a DNS alias, a reverse proxy in front of two services) pass it. Numeric IPv4 forms (decimal, hexadecimal, octal, short), IPv4-mapped IPv6 addresses, IPv6 zones, case and trailing dots are read as one address; all of 127.0.0.0/8 and `::1` are this machine. When the setting was what let a cross-check through and the command relied on that cross-check, the transaction summary says so: "the two sources share a host (...); independence acknowledged in config.toml (same_host_ok)". A control character or bidirectional control in a provider URL or the node address is refused when `config.toml` is read or written.

A web provider that answers or corroborates a read of this class, as the first source or as the second, must have a tip less than ten minutes old, judged by the time the provider states for its tip (Koios `block_time`; for Ogmios the time of its ledger tip's slot) against this machine's clock; otherwise its answer is Unknown with the reason, and the command refuses or, with `--single-source`, goes on with the first source (a first source that is stale has no answer to go on with: the command refuses, or needs `--allow-unverified` where that flag exists). The message gives both times. A machine clock more than ten minutes off makes every web source look stale, or hides a stale one: the message says that the local clock may be the wrong one, so check it first. A node has the sync check instead. A node used as a second source must pass the same sync check as the node used as the first.

Light mode needs at least one of these sections (or `[node]`). The Ogmios adapter reads the tip, the epoch, the protocol parameters, UTxOs by address and by reference, a stake account with its deposits, a pool, a DRep, the operational certificate counters, the constitution, the committee and the open governance actions; it evaluates scripts and submits. It has no pool-import data (Ogmios does not say whether a pool is retiring), no last enacted action, no stake distributions, no asset holders and no transaction metadata, so an Ogmios-only workspace lists those as absent, naming the reason, and a command that needs them is refused before any prompt.

The harmful-class reads take the answer of the first provider and ask the second:

| The second provider | Result |
| --- | --- |
| answers and agrees | the command goes on; the summary names both sources; no warning |
| answers and disagrees | refused, naming both providers and both answers; `--single-source` does not override it |
| does not answer (down, refused, not found, unreadable) | refused, naming both providers and the first one's answer; `--single-source` goes on with the first and the summary warns |
| not configured | refused unless `--single-source`, as before |

A field the second provider does not state is not compared: Ogmios does not say whether a pool's retirement is pending, so that rests on the other provider. The registration state, the deposits, the reward balance, the pool and the vote delegation are compared.

The opcert counter has a second source when two of the node, Koios and Ogmios are in play; `spo capabilities` lists `reward-account-crosscheck`, `pool-state-crosscheck`, `drep-state-crosscheck` and `opcert-counter-crosscheck` with the second provider, or the reason there is none. The two counters mean different things (Koios: the counter of the pool's last block; the node and Ogmios: the one the node enforces). Only equal readings agree. Readings exactly one apart do not (the ledger accepts a certificate numbered n when the stored counter m satisfies m <= n <= m+1, and refuses m+2, so a source one ahead of the truth could get the pool's blocks rejected): the command is refused or the verdict is `UNKNOWN`, with "the two sources differ by one: the indexer may lag the node by a block; retry in a few minutes". Any other difference is a disagreement. A disagreement is a refusal that names both answers (`pool opcert issue`) or an `UNKNOWN` verdict that does (`pool opcert check` and `counter`), and `--single-source` does not override it. If the second provider does not answer the same commands refuse unless given `--single-source`, which goes on with the first one's counter. These three commands take `--single-source` for that reason. A refusal for readings one apart may last a few minutes (an indexer is usually a block or two behind a node): retry. With one provider the counter rests on it: `pool opcert issue` (which signs) refuses unless `--single-source` is given; `check` and `counter` are informational, print the source, and need no flag.

Every use of `--single-source` that was needed (stake, pool register, drep retire, opcert, pool import) is recorded in the workspace audit log: the operation `single-source-read`, the command, what was read, the source and that the flag was given. The record is made before the effect it permits (before anything is signed, submitted, queued or written; for `pool import`, just before the first write, so a dry run or a declined import records nothing), and one record is made per accepted read: `stake deregister` reads the account twice, for the certificate and for the transaction, and writes two. If a record cannot be written the command stops with nothing done. The sealed store holds it in its MAC-chained audit log. A run that had two agreeing sources or was refused writes nothing. The summary prints the warning; when two sources agree but the second does not state deposits, `stake deregister` also says "deposit N lovelace from <first> only; <second> does not state deposits; the ledger refuses a wrong amount".

### Online mode and the node provider

```toml
mode = "online"
[node]
address = "/run/cardano/node.socket"   # a socket path, unix:PATH, or tcp://host:port
timeout_seconds = 30                   # optional, 1 to 600: bounds each operation
[koios]                                # optional: a web provider
[provider]
order = "node,koios"                   # optional: names the web providers that may be asked
```

**This mode has never been run against a real cardano-node.** The node-to-client adapter is tested only against an in-process fake node whose replies are hand-written or encoded by the library, plus one reply copied from a node. Work through [the node-socket checklist](../development/node-socket-checklist.md) on a preview node before relying on it, and treat what it prints as unconfirmed until then.

In online mode every chain read the node implements comes from the node: the tip, the sync state, the protocol parameters, UTxOs, reward accounts, pool and DRep state, the opcert counter it enforces, the governance state (committee, actions, constitution, last enacted action, stake distributions, epoch), and submission. The genesis values come from a genesis file when one is bundled or given, else from the node. The connection is made when a command first reads the chain, once, and closed when the command ends; a command that reads nothing from the chain (key generation, `capabilities`, `provider`, `mode`, a refusal for a missing capability) never connects. An unreachable node gives `unknown` readings that name the address, after at most the timeout; a node that accepts the connection and says nothing is given the timeout and no more.

What the node cannot answer is absent, with the reason in `spo capabilities` and in the refusal of a command that needs it (before any prompt): asset holders (so `ada-handle`), transaction metadata (so `poll-question` and `calidus-registrations`), the time of a pool's last update (`pool-updates`), a voting summary, script evaluation (`plutus-script-evaluation`), and the era name for the air-gap commands (`era`). `tx-queue` and `transfer-attach` are absent too: online mode submits. A Koios or Ogmios section supplies those it can, and is the second source of the harmful-class reads, only if the section exists **and** `[provider] order` names it. A configured web provider that the order does not name is never asked in online mode, so no address, pool or transaction goes to a third party unless you wrote it down; `spo capabilities` then names the remedy. `spo capabilities` shows which provider answers each read, and the endpoint (for the node, the socket address). The node answers in online mode whatever the order says. In light mode the order decides: a node first answers (every configured web provider then supplies what it lacks), a node right after the answering web provider is the second source of the reward account, the pool, the DRep and the opcert counter, and a node elsewhere is unused.

**Sync refusal.** As upstream, a command that reads the chain refuses when the node is not synced: the tip of the node must be within two minutes of the clock. The address query, `pool opcert check` and the air-gap commands ask the node's sync check themselves; every other state read of the node (UTxOs, accounts, pools, DReps, the counter, governance state) is gated by the same check, once per command, so a payment, a registration or a vote on an unsynced node stops before anything is built. Light mode has no such check.

**Plain TCP.** Node-to-client has no authentication and no encryption. A `tcp://` address whose host is not loopback is accepted, with the warning `warning: the node address is plain TCP to a non-loopback host. Node-to-client has no authentication and no encryption; use an SSH or VPN tunnel and give a loopback address.` on stderr, once when `provider set node` names it and once, when the connection is first made, by a command that reads the chain. Anyone on the path can read the queries and submit transactions through the connection: forward the socket over SSH or a VPN and give the loopback end.

### `mode set`

```
spo mode set {online,light,offline}
```

Changes `mode` in `config.toml`. `light` is refused while there is no `[koios]`, `[ogmios]` or `[node]` section. `online` is accepted without a `[node]` section; its chain capabilities are then absent with the reason "no node address is configured".

### `capabilities`

Prints what the environment of this workspace's configuration provides, from the same `Env` the commands use. It opens no store and uses no network.

* **Chain capabilities**: for each of `tip`, `sync-check`, `opcert-counter`, `protocol-parameters`, `utxo`, `reward-account`, `pool-state`, `drep-state`, `reward-account-crosscheck`, `pool-state-crosscheck`, `opcert-counter-crosscheck`, `tx-submit`, `tx-queue`, `tx-status` (one entry for the configured providers; absent offline), and the governance readers `committee-state`, `governance-actions`, `constitution`, `last-enacted-action`, `stake-distribution`, `epoch`, `voting-summary`, `drep-state-crosscheck`, `plutus-script-evaluation` (light mode with Koios: the provider evaluates the Plutus scripts of a transaction), `ada-handle` and `poll-question`, the provider that supplies it (and its endpoint), or under **Not available** the reason and the remedy, for example "offline mode has no transaction submitter; queue to a transfer file instead" or "no chain provider is configured: spo provider set koios".
* **Hosts**: every host that commands can contact under this configuration, what for, and the setting that names it; a default you did not choose is marked. The full list is in [Hosts](./hosts.md) (SPO-Xhosts-OUT-001).
* **Local**: clock, genesis, key generation (`kes-keygen`, `vrf-keygen`, `cold-keygen`, `payment-keygen`, `stake-keygen`), `mnemonic-generation`, `wallet-derivation`, `address-building`, address inspection, minimum output, fee estimation, transaction body and assembly, `certificate-building` and `certificate-decoding`, and for the Calidus and Catalyst commands `calidus-keygen`, `voting-keygen`, `voting-key-qr` and `registration-signing` (always) and `calidus-registrations` (light mode: Koios; absent offline), and for the governance commands `drep-keygen`, `committee-cold-keygen`, `committee-hot-keygen`, `governance-derivation`, `vote-file`, `action-file` (always), `anchor-verification` (always), `anchor-fetch` (light), and for the pool commands `pool-certificate-building`, `pool-certificate-decoding`, `metadata-hash`, `tx-id` and `tx-view` (always), for the extra parameters and native assets `metadata-file`, `message-encryption` and `policy-id` (always), for the workspace commands `verification-key-derivation` (always) and `key-encryption` (upstream's gpg envelope: only where the binary has a toolchain manifest with `gpg`; needed only for upstream's encrypted keys), `transfer-file` (always: the bundle at `--transfer-file`) and `extract-sink` (always), `era` (offline with a transfer file; light, from the Koios tip), `transfer-attach` (offline, with a transfer file), `metadata-fetch` (light) and `ticker-protection` (never: see [Pool registration](#pool-registration-and-retirement)), `bls-keygen` (always) and `hardware-wallet` (only where the binary has a toolchain manifest that provides `cardano-hw-cli`, a network with a magic, and a workspace; whether a device is connected is not probed: `capabilities` never starts the tool, see [Hardware wallets](#hardware-wallets)). `ada-handle` is present in light mode and absent offline with the reason; for the token registry and the pool import, `registry-signing`, `logo-file`, `verification-key-envelope` and `vrf-verification-key` (always) and `token-registry` (light mode with a registry server: the public one on mainnet, `[registry] url` elsewhere), `pool-info` and `pool-updates` (light mode: Koios); `poll-question` is present in light mode (Koios) only.
* **Signers**: each signer with its profile (role, then the operations it can do).

Offline mode lists `utxo`, `protocol-parameters`, `tx-queue`, `reward-account` and `drep-state` only when the transfer file (`offlineTransfer.json` in the workspace directory) exists. Light mode takes the protocol parameters from the network's hosted light-mode parameters file, as upstream does (`[koios] parameters_url` replaces it), and everything else from Koios. Online mode lists the node socket as the provider of every read it implements, and under **Not available** the reads it cannot answer with the remedy (see [Online mode](#online-mode-and-the-node-provider)); with no `[node]` section it says no node address is configured. The Koios adapter reads the committee (`GET /committee_info`), the open governance actions with their votes (`/proposal_list`, `/proposal_votes`), the epoch and era (`/tip`) and the voting summary of an action (`/proposal_voting_summary`); the constitution and the last enacted action ids come from the hosted light-mode parameters document, as upstream's light mode takes them. Every field follows the three-valued rule: an empty, failed or uninterpretable answer is unknown, never none. No adapter reads the DRep and pool stake distribution (upstream's light mode does not; `stake-distribution` is absent in every mode, with the reason) or a second DRep source without a second provider (`drep-state-crosscheck`). Offline mode has none of the governance readers. Readers are picked up by type assertion when an adapter gains the interface.

### `pool keys generate POOL`

Generates the pool's cold key pair and its operational certificate issue counter (at 0). Prints the pool id as hex and bech32. The signing key is stored in the workspace and never printed. Needs: `cold-keygen`. Refused when any cold artefact of the pool exists. `--hardware [--index N]` makes the key on a hardware wallet instead (see [Hardware wallets](#hardware-wallets)); it needs `hardware-wallet` and not `cold-keygen`.

### `pool vrf generate POOL`

Generates the pool's VRF key pair. Prints the verification key; the signing key is stored and never printed. Needs: `vrf-keygen`. Refused when a VRF key of the pool exists.

### `pool kes generate POOL`

Generates the KES key pair for the next operational certificate. Prints the verification key. The signing key is stored in the workspace and never printed.

### `pool opcert new-counter POOL [--value N]`

Creates the issue counter of a pool that has none, at `N` (default 0).

### `pool opcert issue POOL`

```
spo pool opcert issue POOL [--counter N] [--offline]
     [--shelley-genesis FILE] [--byron-genesis FILE] [--byron-to-shelley-epochs N]
```

Issues the operational certificate for the waiting KES key. Needs: signers, clock, genesis, tip, opcert-counter. The environment follows the mode in `config.toml`:

| Mode | Chain check |
| --- | --- |
| `offline` | None. The current slot comes from the clock and the Shelley genesis; the report says the counter was not checked. |
| `light` | Koios supplies the tip and the counter the chain has seen. A counter the chain would refuse is refused with the required value. A failed or unreadable answer stops the command; it is never read as "no blocks". A provider that is behind the chain is refused, because its counter may be old. The API token is loaded from the store when one is stored. |
| `online` | The node supplies the tip, the sync check, the counter it enforces and, from its genesis values unless a genesis file is given, the KES parameters. Never run against a real node. With Koios named in the order too, the counter is cross-checked (see above). |

| Option | Meaning |
| --- | --- |
| `--counter N` | Issue with `N` instead of the stored counter. |
| `--single-source` | Needed with one provider (the certificate would rest on one unchecked counter); with two providers (the node and Koios, see [Online mode](#online-mode-and-the-node-provider)) it goes on when the second does not answer. A disagreement, including readings one apart, is never overridden. The acknowledgement is recorded in the audit log and the summary warns. Also on `check` and `counter`, where it applies only to a configured second provider that does not answer. |
| `--offline` | Override the mode for this invocation: no chain check. Required when the directory has no `config.toml`. |
| `--shelley-genesis FILE` | A genesis file to use in place of the built-in values of the network, for a private network. Values that differ from the network's own are reported. |
| `--byron-genesis FILE` | The same for the Byron genesis. Needed beside a `--shelley-genesis` of a private network that has Byron epochs. |
| `--byron-to-shelley-epochs N` | Override the network preset (mainnet 208, preprod 4, preview 0). |

### `pool opcert check [POOL] [--next] [--opcert-file FILE] [--number N]`

```
spo pool opcert check [POOL] [--next] [--opcert-file FILE] [--number N]
     [--offline] [--shelley-genesis FILE] [--byron-genesis FILE] [--byron-to-shelley-epochs N]
```

Upstream `04e`. Checks the counter and the KES period of an operational certificate: the newest stored one of `POOL` (`--number N` picks another), or the file given with `--opcert-file` (no pool name then). Without `--next` the counter in the certificate must equal the counter of the pool's last block on the chain (0 and no block yet passes); with `--next` it must be that counter plus one. The KES period of the tip must lie inside the certificate's validity. Needs: tip, genesis, opcert-counter.

The output lists the pool, the counter in the certificate, the counter on the chain with its source, the counter the next certificate needs, the KES window, and a verdict line:

| Verdict | Meaning |
| --- | --- |
| `VERDICT: OK` | Both checks passed. |
| `VERDICT: FALSE` | A check failed; each reason is listed. |
| `VERDICT: UNKNOWN` | The chain's counter is not known and no check failed: no connection, a pool the provider does not know (an unregistered pool and a wrong network look alike), two providers that disagree about the counter or a second one that did not answer (without `--single-source`), or offline mode. The reason is printed. |

**Exit status: `0` only for OK. FALSE and UNKNOWN both exit `1`.** Upstream `04e` exits `0` after a FALSE verdict. This is a deliberate change: a script that tests the status must not read a FALSE or UNKNOWN verdict as success. An unknown counter together with a KES period out of range is FALSE.

### `pool opcert counter POOL|POOL-ID`

Shows the counter of the pool's last block on the chain (with its source), the number the next certificate must carry, and the registered ticker and name when the provider states them. `POOL` is a stored pool name (its `.pool.id-bech`), or a pool id in bech32 or hex. Needs: opcert-counter. The exit status is `1` when the chain's answer is not known.

### `wallet new`

```
spo wallet new NAME [--stake] [--mnemonic | --mnemonic-in-fd N] [--account N] [--index N]
               [--hardware [--multisig] [--hybrid]]
```

Creates a wallet in the workspace. Signing keys and any mnemonic are never printed.

| Form | Creates | Needs |
|---|---|---|
| `NAME` | a random payment key and its enterprise address | `payment-keygen`, `address-building` |
| `NAME --stake` | random payment and stake keys, the base address and the stake address | adds `stake-keygen` |
| `NAME --mnemonic` | the same, derived (CIP-1852) from a freshly generated 24-word phrase | `mnemonic-generation`, `wallet-derivation`, `address-building` |
| `NAME --mnemonic-in-fd N` | the same, derived from the phrase read from file descriptor N (a trailing newline is dropped; case and spacing are normalised) | `wallet-derivation`, `address-building` |
| `NAME --hardware` | the payment key on a hardware wallet (a hardware signing file is stored, never a private key); with `--stake` the stake key too, or with `--hybrid` a stake key from the workspace | `hardware-wallet`, `address-building` (`stake-keygen` with `--hybrid`) |

`--mnemonic` and `--mnemonic-in-fd` imply `--stake` and are mutually exclusive. `--account` and `--index` (0 to 2147483647) select the derivation path `1852H/1815H/ACCOUNTH/{0,2}/INDEX` and are refused without one of them. The phrase is never read from the command line or the environment. A generated phrase is stored sealed in the workspace and is not shown; the command that displays it does not exist yet (the audited export use case is not built), so for now such a wallet is recoverable only from a workspace backup. All flag combinations are checked, and the needs stated, before the workspace is opened. An existing wallet of that name is not overwritten. The network is the workspace's (`mainnet` gives `addr1...`, others `addr_test1...`).

### `wallet send`

```
spo wallet send FROM TO AMOUNT [--message TEXT]... [--yes] [--transfer-file PATH]
     [--offline] [--shelley-genesis FILE] [--byron-genesis FILE] [--byron-to-shelley-epochs N]
```

Builds, signs and sends a payment (upstream `01_sendLovelaces`). `FROM` names a stored wallet (address and signing key in the workspace). `TO` is a stored address name or a payment address. `AMOUNT` is a number of lovelace, `ALL` or `ALLFUNDS` (everything), or `MIN` (the least the destination can take). Every UTxO of the source is spent, every asset moves with it, and the change returns to the source. Requires `config.toml`.

Needs: signers, genesis, tip, protocol-parameters, utxo, the ledger capabilities, and one of `tx-submit` or `tx-queue`. A missing need is reported, all at once, before the passphrase is asked.

The summary (source, destination, outputs with assets, fee, valid-until slot, change, message, size, tx id, route) is shown and `Sign and queue/submit this transaction? [y/N]` asked; the default is No, and a decline signs, submits and queues nothing. With no terminal and no `--yes` the command refuses. `--yes` skips the question; the summary is then printed after signing, because the use case produces it only for the question. Nothing printed contains key material.

Checks on what was built, for every transaction command:

* **Protocol parameters no network has are refused** before anything is built, from any source (a provider, the light-mode document, `--parameters FILE`, the transfer file): a fee per byte above 10 000 lovelace, a fixed fee above 10 ADA, a UTxO byte price above 20 000 lovelace (about 4.6 times mainnet's 4310: a token sent to somebody else carries the minimum this price sets, so a price beyond it needs a release that raises the bound), a reference-script byte price above 10 000 lovelace, or a maximum transaction size outside 1 000 bytes to 1 MiB. The error names the parameter, its value, the bound and the source (SPO-Xchain-PRE-990).
* **A fee above 2 ADA** is shown with a `WARNING` line under the fee when the transaction carries no Plutus script, because no such transaction costs that much at the real prices. With `--yes` a fee above 2 ADA is refused, Plutus script or not, and nothing is signed: run the command without `--yes`, read the summary and decide (SPO-Xchain-PR-991, PRE-992).
* **A UTxO that holds a reference script is not spent**: spending it would destroy the script, and the fee is computed without it, so the ledger would refuse the transaction. The summary says in a `WARNING` line how many were left out. When the paying address has nothing else, the command refuses: move the script's UTxO with a tool that handles reference scripts, or pay from another address (SPO-Xledger-PRE-996, OUT-997). This holds offline too: the snapshot of `offline add` lists such UTxOs in the port's own field `spoReferenceScripts`, next to `utxoJSON`. A transfer file written by the upstream scripts or by an older `spo` does not say, and its UTxOs are taken as holding none; `offline execute` then warns of each one that holds a reference script on the chain (SPO-Xledger-INV-981).
* **A hardware wallet's canonical body** (from `cardano-hw-cli transaction transform`) must be the transaction that was built, field by field; otherwise the command refuses, names the field, and nothing is signed (SPO-Xcustody-SEC-993).

| Mode | What happens |
| --- | --- |
| `offline` | UTxOs and protocol parameters come from the transfer file; the signed transaction is appended to it for an online machine to submit. The output names the tx id and the file. |
| `light` | The transaction is submitted through Koios; the output names the tx id. |
| `online` | The transaction is submitted through the node; the output names the tx id and the node. Never run against a real node. |

| Option | Meaning |
| --- | --- |
| `--message TEXT` | CIP-20 message line, at most 64 bytes. Repeatable. |
| `--yes` | Approve without asking. |
| `--transfer-file PATH` | The offline transfer file. Default: `offlineTransfer.json` in the workspace directory. It must exist (made by `01_workOffline.sh new` on the online machine). |
| `--wait`, `--wait-confirmations N`, `--wait-timeout D`, `--no-wait` | After a submission, wait for it to be in a block: see [`tx status`](#tx-status-and---wait-after-a-submission). The wait is the default here, and `--no-wait` skips it (a pending record update, see [Pending records](#pending-records-and-spo-tx-settle)). |
| `--offline`, genesis options | As for `pool opcert issue`. The offline slot needs a Shelley genesis. |
| extra parameters | `--metadata-file`, `--encrypt-messages`, `--message-passphrase-fd`, `--utxo-limit`, `--only-utxo-with-asset`, `--skip-utxo-with-asset`, `--input`: see [Extra parameters](#extra-parameters). |

### `tx status`, and `--wait` after a submission

```
spo tx status TXID [--confirmations N] [--offline ...chain options]
```

Asks every configured provider (Koios, Ogmios, the node socket; in online mode the web providers named in `[provider] order`) once where the transaction is, prints one line per provider, then a verdict. Needs: `tx-status`. Spec: [Xconfirm](../../spec/extensions/Xconfirm.md).

| Provider | How it knows | What it can say |
| --- | --- | --- |
| Koios | `POST /tx_status` | in a block with `num_confirmations`; a `null` is "has not seen it". No mempool view. |
| Ogmios | `queryLedgerState/utxo` on the transaction's outputs and inputs | in a block, depth not stated, when an output of it is unspent; "has not seen it" only when an input of it is still unspent, never for a bare id; otherwise unknown. No mempool view. One look states no depth, so `--confirmations` above 1 is refused while Ogmios is among the providers; a wait follows the chain over a WebSocket and states the block and the depth. |
| node socket | the transaction's own outputs by reference, then the mempool (local tx monitor) | an unspent output: in a block; with `--confirmations` above 1 the blocks since the node's immutable tip are read (at most 4320) and the block, its slot and the exact depth are stated, or "at least N+1" when it is older than the N blocks read; held in the mempool: in the mempool; an input of the transaction still unspent, and not in the mempool: "has not seen it". Anything else is unknown. |

The node cannot prove that a transaction is absent from its outputs: an output that was spent after inclusion is not in the UTxO set, so "no unspent output" looks the same as "never included". It reports "has not seen it" only from an unspent **input** (a transaction in a block has spent all its inputs); `spo tx status TXID` has no inputs to give, so for a bare id the node answers "in a block", "in the mempool" or unknown, never "has not seen it". A transaction with collateral is not judged by its inputs, because one that failed phase 2 is in a block with its inputs unspent.

A provider that fails, answers something unreadable, is a web provider whose tip is more than ten minutes behind this machine's clock (checked on every call, not once per command), or is a node that is not synced, is **unknown**, never "has not seen it". The line says why.

Verdict and exit status:

| Verdict | Exit |
| --- | --- |
| confirmed: every provider has it in a block at `--confirmations` (default 1) | `0` |
| pending: seen, but in a mempool only (whether or not another provider has it in a block) or not yet that deep | `10` |
| not seen: every provider answered and none has seen it | `11` |
| unknown: no provider answered, one answered "has not seen it" while another did not answer, or one saw it and the rest gave no answer (partial) | `12` |
| the providers disagree: one has it in a block, another has not seen it; both answers are printed | `13` |
| any other failure (a bad id, no provider configured, offline mode) | `1` |

"Confirmed" is never "final": a rollback is possible while the block is shallow. A depth is the number of blocks from the one that holds the transaction to the provider's tip, that block counting as one; a provider that says "in a block" and not how deep counts as depth 1 and satisfies `--confirmations 1` only. Who states a depth: Koios, from its answer; the node socket, from the blocks themselves, on one look as in a wait; Ogmios only while `--wait` follows the chain, which needs an endpoint that takes a WebSocket. A depth above 1 is refused where a provider that would be asked cannot state it: `tx status --confirmations` and `tx settle --confirmations` with Ogmios, and `--wait-confirmations` with an endpoint that cannot be followed, which is tried before anything is built. The message names the providers that cannot and that can. After a rollback a transaction may be gone: a cardano-node does not put the transactions of a block it left back into its mempool. The status is then "has not seen it" or unknown, and the payment has to be made again (`tx status` first). Whether Koios' `num_confirmations` counts the holding block is not stated by its documentation; the number is used as given.

Every command that submits a transaction in light or online mode (`wallet send`, `send-assets`, `claim-rewards`, the stake commands, `pool register`, `pool retire`, `offline execute`, `poll submit`, `asset mint` and `burn`, and the governance commands that put a transaction on the chain) takes:

| Option | Meaning |
| --- | --- |
| `--wait` | After the command has finished its own work, wait until each transaction it submitted is in a block on every configured provider. Never resubmits and never rebuilds. Ctrl-C stops the wait, not the transaction. |
| `--wait-confirmations N` | Confirmations to wait for. Default 1. Above 1 only when every provider asked can state a depth (Koios, the node socket, and an Ogmios that takes a WebSocket); refused before anything is built otherwise. |
| `--wait-timeout DURATION` | How long to wait. Default 5 minutes, at most 24 hours. |

The wait polls with a pause of 5 seconds that grows by half each time to 30 seconds. The requests of every poll end by the time left of `--wait-timeout` plus 5 seconds, so a wait ends within 5 seconds of its timeout. The transaction id waited for is computed from the submitted bytes; a provider answer with another id is an error (exit `1`) and is not waited for. When a command submitted several transactions, every outcome is printed and the exit status is the worst: `0` confirmed, `21` expired, `20` timed out, `22` unknown, `23` disagreement, `1` an id that does not match, `130` cancelled (which also ends the wait; the rest are named). Local state the command changes on an accepted submission (the offline queue entry, the audit log, a pending update) is changed before the wait and is not undone by what the wait finds; the one thing a wait applies is a pending update, and only when it ends confirmed (see [Pending records](#pending-records-and-spo-tx-settle)). `--wait` is refused before any prompt, naming `tx-status`, in offline mode (no provider; a queued transaction is submitted later by `offline execute`, where `--wait` applies). A wait ends with one of:

| Outcome | Exit | What it says |
| --- | --- | --- |
| confirmed | `0` | in a block on every provider, with the least depth stated; "this is not final", a rollback can remove it at low depth |
| timed out | `20` | not confirmed in time; it **may still be included** and must not be built again from the same inputs until it has expired |
| expired | `21` | for every provider, on two polls in a row, a tip read before its answer is at least 900 slots (the 10 minute freshness window plus 5 minutes, at 1 s per slot) past the validity bound, and that provider then says it has not seen it: it can no longer be included, and **only this outcome says it is safe to build it again**. Needs the transaction's validity bound, which is read from the signed transaction |
| unknown | `22` | no provider gave a usable answer for the whole wait; nothing is said about the chain |
| disagreement | `23` | one provider has seen it and another has not when the time ran out |
| cancelled | `130` | the wait was stopped; the transaction was submitted and may still be included |

With the node or Ogmios among the providers, "expired" needs each to say "has not seen it", which it can from the transaction's unspent inputs; with Koios it needs its positive "not seen". A silent or stale provider, or one without a tip, keeps a wait from ever reaching "expired". "Expired" rests on the providers' answers. Koios and hosted Ogmios addresses can be load-balanced, and the freshness check is a separate request from the status read, so the verdict assumes every server behind the address is within the margin above (15 minutes) of the chain; `spo` cannot check that. A rollback deeper than the margin could also overturn it. With a node you run among the providers this assumption does not apply to the node's answer.

When a submission ends with an unknown outcome (the request may have reached the provider and no answer came back) the error names `spo tx status <id>`, with the id computed from the transaction, and says not to build it again from the same inputs first. A submission is unknown, and a pending record update is kept, after the request may have been sent and: a transport failure, a cancellation or a deadline, an answer that is not a transaction id, a provider status that is not a definite refusal (a 5xx, 408, 425, 429 or anything unexpected; a 4xx other than those is a definite refusal), and a provider that accepted the transaction but answered another transaction id than the one computed from the bytes sent (the message names `spo tx status` with the computed id). The record is removed only on an error that proves the transaction did not leave: a definite refusal, or a failure before it was sent.

### Pending records, and `spo tx settle`

Upstream writes some records when a transaction is *accepted*: the asset record of a mint or burn, the registration record (`regEpoch`, `regSubmitted`) and the retirement record (`deregSubmitted`) of a pool descriptor. An accepted transaction can still never land. `spo` writes them when the transaction is *confirmed* in a block (hazard H9; [Xconfirm](../../spec/extensions/Xconfirm.md)). On an accepted submit, or a queueing, `asset mint`, `asset burn`, `pool register` and `pool retire` write a **pending update** under the transaction id (`<txid>.pending`, in the encrypted store, holding no secret): the transaction id, its validity bound, the date and the update to apply. Nothing else in the record changes. A pool registration also consumes the certificate file and the witness collection at once, and a retirement the retirement certificate, as before. A definite refusal, or a failure before the transaction was sent, removes the pending update; one whose outcome is unknown (including an accepted transaction answered under a different id) keeps it.

These four commands **wait by default** in light and online mode: they behave as with `--wait` at the default depth and timeout and apply the update when the wait ends confirmed. `--no-wait` skips the wait (it cannot be combined with `--wait-confirmations` or `--wait-timeout`); `--wait` is accepted and redundant. A wait that ends in anything but confirmed leaves the update pending, exits with the wait's code (`20` to `23`, `130`) and prints the settle command. Where no provider can say where a transaction is, the command does not wait and says so: it names each pending record, its transaction id and the command `spo tx settle`, and its exit status 0 then means "submitted or queued, the record is pending", not "confirmed". Offline, nothing is submitted, so nothing is waited for. Every other submitting command keeps `--wait` opt-in.

```
spo tx settle [--dry-run] [--confirmations N] [--transfer-file PATH] [--offline ...chain options]
```

Asks every configured provider, as `tx status` does, about each pending update of the workspace. In a block at the depth on every provider: the update is applied, once, and the pending record removed in the same commit (a crash between the two cannot apply it twice). Expired by the strict rule of `--wait` (it needs the validity bound stored with the pending update): the update is discarded with a notice and never applied. Anything else (a mempool, too shallow, not seen but not expired, no usable answer, a disagreement): kept, and reported as waiting, unknown or disagree. It is idempotent. `--dry-run` decides and changes nothing. Exit status: `0` nothing left waiting, `21` an update was discarded as expired, `20` waiting, `22` no usable answer, `23` disagreement (the worst), `1` an update that could not be applied or discarded (the others are still settled and their outcomes still recorded) or a carried record of the transfer file that was refused. It needs `tx-status` and is refused before any prompt, naming it, offline. Where a transfer file is present it also records, in the file's history, the outcome of each transaction `offline execute` submitted that has none (see `offline execute`). `spo tx status` is unchanged.

`pool descriptor show` and `pool witness status` print a `PENDING:` line for a pool with a pending registration or retirement: the descriptor does not record it yet, so the pool is not shown as registered or retired. A workspace written by the previous version, with `<txid>.asset-pending` files, still settles. A pool registration that went through a multi-party witness collection is the same command; the coordinator's "collection closed because it was submitted" notice also takes a pending registration for that body as proof that it was sent.

### `wallet claim-rewards`

```
spo wallet claim-rewards STAKE DESTINATION [--payer NAME] [--message TEXT]... [--metadata-file FILE]...
     [--metadata-record NAME]... [--encrypt-messages] [--yes] [--transfer-file PATH]
     [--offline] [--shelley-genesis FILE] [--byron-genesis FILE] [--byron-to-shelley-epochs N]
```

Withdraws the whole reward balance of a stored stake account to `DESTINATION` (a stored address name or an address), upstream `01_claimRewards`. The fee is paid by `--payer`; when it is not given the destination pays, if it is a stored address. The stake key and the payment key sign. The balance is read once at the start; a stale one only makes the ledger reject the transaction, so one source is enough and there are no policy flags. Needs: the `wallet send` needs and `reward-account`. Confirmation, `--yes`, `--message`, `--transfer-file` and the output are as for `wallet send`; the summary adds the account and the withdrawal. The message and metadata extras (`--metadata-file`, `--metadata-record`, `--encrypt-messages`, `--message-passphrase-fd`) are taken as by the other certificate commands, and the UTxO filters (`--utxo-limit`, `--only-utxo-with-asset`, `--skip-utxo-with-asset`, `--input`) narrow what the fee payer spends, as in `wallet send`. `--collect NAME`: see [Signatures from other computers](#signatures-from-other-computers---collect-and-tx-witness).

Offline, the balance comes from the transfer file, which must hold the stake address (`01_workOffline.sh add`); an address it does not hold is an unknown answer and the command stops.

### Signatures from other computers: `--collect` and `tx witness`

`--collect NAME` is a flag of `pool retire`, `vote submit`, `action submit`, `drep register`, `drep retire`, `committee authorize`, `committee resign`, `stake register`, `stake delegate`, `stake vote-delegate`, `stake deregister`, `wallet send`, `wallet send-assets`, `wallet claim-rewards`, `asset mint`, `asset burn` and the `wallet shared` commands. The command builds its transaction, asks, signs with the keys that are here, and keeps it as `NAME` instead of sending it. Without the flag a missing key is an error that names the flag. The transaction is valid for a limited time (`tx witness status` shows it); after that it is built again. A pool registration has its own commands, `pool witness`.

```
spo tx witness list
spo tx witness status NAME
spo tx witness export NAME SLOT FILE [--overwrite]
spo tx witness show FILE
spo tx witness sign FILE --key KEY
spo tx witness import NAME FILE [--overwrite]
spo tx witness assign NAME SLOT PARTY|external
spo tx witness tell NAME PARTY...
spo tx witness send NAME
spo tx witness clear NAME [--yes]
```

| Command | What it does |
| --- | --- |
| `list`, `status` | What waits, what it does, which signatures are in, and the next step. |
| `export`, `sign`, `import` | One signature by file. `export` writes the file, `sign` runs on the computer with the key and begins with `BEFORE YOU SIGN`; with a chain provider it says whose money is spent, and offline that this was not resolved; `import` takes the signed file. A signature that does not fit the transaction is refused. |
| `show` | What the transaction in a witness file does, without signing. |
| `assign` | Asks an enrolled party for the signature of a **stake key**, or of a **member of the shared wallet** that pays, delegates, withdraws its rewards or deregisters; then `spo party request queue NAME`. `external` goes back to a file. |
| `tell` | Sends peers a message that says what the transaction does, worked out from it. It asks for no signature. |
| `send` | Shows the finished transaction, asks, and submits it, or queues it offline. Nothing is built again. There is no `--yes`. |
| `clear` | Gives the transaction up. Certificates and vote files stay. |

**Only a stake key, and the payment key of a member of the [shared wallet](#wallet-export-key-wallet-shared-new-show-send-delegate-claim-rewards-deregister) that pays or acts with its stake, is asked over a session. Every other key signs by file:** a payment key for its holder's own money, pool cold, DRep, committee cold and hot, policy. Its slot cannot be assigned, and `party request queue` skips it and says so. The files can travel in the offline transfer file: `spo offline witness add NAME`. Except for a payment key, the signature is made only when you name the key with its ending:

| Key | `--key` |
| --- | --- |
| stake | `NAME` or `NAME.staking` |
| payment | `NAME` |
| pool cold | `POOL.node` |
| DRep | `NAME.drep` |
| committee cold, hot | `NAME.cc-cold`, `NAME.cc-hot` |
| policy | `POLICY.policy` |

A DRep, committee or policy key signs only a transaction with a certificate, a vote or a mint that needs exactly that key.

**Read the `BEFORE YOU SIGN` block, not what the sender wrote.** It is worked out from the transaction: tokens made or burnt, proposals and who gets treasury money, certificates and their deposits, withdrawals, votes, every output with whose address it is, and the fee. A file with a part that cannot be shown is refused.

The computer that builds needs the public half of each key that is elsewhere: see `export-key` and `import-key` below.

`party request queue` and `party request export` take the name of a pool or of such a transaction. SPO-Xparty-PRE-301 to SEC-301, PRE-600 to SEC-603.

### `drep`, `policy`, `wallet`, `committee keys`: `export-key`, `import-key`

```
spo drep export-key NAME FILE [--overwrite]
spo drep import-key NAME FILE
spo committee keys export-key-cold|export-key-hot NAME FILE [--overwrite]
spo committee keys import-key-cold|import-key-hot NAME FILE
spo policy export-key NAME FILE [--overwrite]
spo policy import-key NAME FILE [--valid-until SLOT]
spo wallet import-key NAME FILE [--address ADDRESS]
```

`export-key` writes the **public** key on the computer that signs; `import-key` stores it on the one that builds. Both print the same id: compare them. A file with a signing key is refused, and nothing that is stored is replaced. A policy with a time limit needs `--valid-until`, the slot that `policy new --lifetime` printed; without it the policy id is another one. A wallet whose address has a stake part needs `--address`. For a pool's cold key and for a stake key, see `pool export-key` and `stake export-key`. Needs: nothing. SPO-Xparty-IF-600.

### `wallet export-key`, `wallet shared new`, `show`, `send`, `delegate`, `claim-rewards`, `deregister`

```
spo wallet export-key NAME FILE [--overwrite]
spo wallet shared new NAME --required M --member NAME[=FILE]... [--stake]
spo wallet shared show NAME [--script FILE]
spo wallet shared send NAME TO [AMOUNT] [--asset ID=AMOUNT]... [--signer MEMBER]... [--collect NAME] [--message TEXT]...
spo wallet shared delegate NAME [--pool POOL] [--drep DREP] [--signer MEMBER]... [--collect NAME] [--single-source]
spo wallet shared claim-rewards NAME [--signer MEMBER]... [--collect NAME]
spo wallet shared deregister NAME [--signer MEMBER]... [--collect NAME] [--single-source]
```

A shared wallet is an address from which M of N payment keys must sign. Each member writes the public key with `export-key` and gives it to the others; each makes the wallet with `new` from the same keys, in any order. **Compare the whole address over the phone before money goes there.** `--member NAME` is a wallet that is here, `--member NAME=FILE` a public key file.

Anybody pays to it as to any address. `send` pays lovelace or tokens out: name exactly M signers (all sign when M is N). With `--asset` the amount may be left out; the least lovelace that the ledger asks for goes along. If a signer's key is elsewhere, pass `--collect`. `--signer` then names whom you ask, at least M members, or all without it, and the first M signatures are enough; no other is taken after that. The same holds for `delegate`, `claim-rewards` and `deregister`.

**Over a session:** `spo tx witness assign NAME MEMBER PARTY`, then `spo party request queue NAME`. The party's device signs when its own workspace has the same shared wallet, its key is a member, and the transaction is one of four things with that wallet and nothing else: a payment out of it; a delegation of its stake to a pool, a DRep or both (with the registration and its deposit first when the stake address is not registered); a withdrawal of its rewards into its own address; or the end of its stake registration, the deposit back into its own address. For the last three every input is the wallet's, every output goes back to its address, there is at least one output, and the fee is at most 2 ada; to pay rewards out, withdraw them and then `send`. The party must let you ask for that wallet: `spo party scope YOU --key-role payment --shared-wallet ITS-NAME-FOR-IT`, there (SPO-Xparty-SEC-866); the grant covers its payments and its stake actions. When the device refuses by itself you are not told: its session and its `spo party events` say why. It names the wallet as its owner calls it, says in words what the transaction does with it (the pool, the DRep, the deposit, the rewards), what leaves it and where each part goes, and shows every certificate and withdrawal whole. A payment of the party's own money is refused over a session. A transaction of a shared wallet that the device would refuse is not sent: `tx witness assign` and `party request queue` say that it signs by witness file, and why. **By file:** the others sign witness files, whose review says which shared wallet of theirs it is, how many must sign, what goes where and the fee. A signature does not cover the script in the file, so the review warns when the script is not of a shared wallet on that computer: **do not sign then** unless you made the wallet elsewhere and compared the address. `show --script` writes the native script, so that another tool can spend too.

**Decide about `--stake` when you make the wallet.** With it the address has a stake part that the same members decide over with the same keys; without it what the wallet holds is delegated to nobody, and the address cannot be changed later. Every member must make the same choice. `delegate` registers the stake address when needed, and delegates to a pool, a DRep or both in one transaction. `claim-rewards` and `deregister` pay to the wallet itself and nowhere else; rewards need a vote delegation first.

SPO-Xparty-PRE-302, OUT-302, SEC-302, SEC-303, SEC-604, INV-605, SEC-606 to INV-609, SEC-862, PRE-603, OUT-601, OUT-602.

### Extra parameters

Upstream's transaction scripts take free-form words after their arguments (`msg:`, `enc:`, `pass:`, a metadata file name, `utxolimit:`, `onlyutxowithasset:`, `skiputxowithasset:`, a `txhash#ix` list). Here they are flags, one surface for every command that takes them. Each flag is turned into the equivalent upstream word and read by the same grammar (`txparam.Parse`, with the acceptance row of the command), so a refusal is the grammar's: a metadata file that is not `.json` or `.cbor`, an `--input` that is not `TXHASH#INDEX`, a `--utxo-limit` that is not a whole number above zero, an asset filter that is not a policy id (with or without a hex asset name), a message line over 64 bytes. These are refused before the workspace is opened and before any prompt.

| Flag | Meaning | Where |
| --- | --- | --- |
| `--message TEXT` | One CIP-20 line, at most 64 bytes, kept as typed (a `|` is part of the line). Repeatable. | every transaction command |
| `--metadata-file FILE` | Attach a `.json` or `.cbor` metadata file as further labels of the transaction's metadata, in command-line order. Read in place, never changed. Repeatable. Needs `metadata-file`. | every transaction command |
| `--metadata-record NAME` | Attach a registration record of the workspace as metadata, by the name `pool calidus register-metadata` or `catalyst register` printed (`NAME.calidus-registration.json` or `NAME.vote-registration.cbor`; the extension gives the format). The record is read through the workspace and no file is written. Repeatable. Needs `metadata-file`. | every transaction command |
| `--encrypt-messages` | CIP-83 `basic` encryption of the `--message` lines. Without a message it has no effect. Needs `message-encryption`. | every transaction command |
| `--message-passphrase-fd N` | The encryption passphrase, read from this inherited descriptor. Without it the passphrase is asked for without echo, twice; an empty entry means the CIP-83 default `cardano`. There is no flag, argument or variable that carries the passphrase, and it is never printed or stored. | with `--encrypt-messages` |
| `--utxo-limit N` | Spend at most `N` UTxOs of the source. | `wallet send`, `wallet send-assets`, `wallet claim-rewards` |
| `--only-utxo-with-asset ID` | Spend only UTxOs that hold the asset (a policy id, or a policy id followed by the asset name in hex). Repeatable. | `wallet send`, `wallet send-assets`, `wallet claim-rewards` |
| `--skip-utxo-with-asset ID` | Never spend UTxOs that hold the asset. Repeatable. | `wallet send`, `wallet send-assets`, `wallet claim-rewards` |
| `--input TXHASH#IX` | Spend exactly these UTxOs. Repeatable. | `wallet send`, `wallet send-assets`, `wallet claim-rewards`, `asset mint`, `asset burn` |

"Every transaction command" is `wallet send`, `wallet send-assets`, `asset mint`, `asset burn`, `stake register`, `stake delegate`, `stake vote-delegate`, `stake deregister`, `pool register`, `pool retire`, `drep register` (also an update), `drep retire`, `committee authorize`, `committee resign`, `wallet claim-rewards`, `vote submit` and `action submit`. The certificate commands do not take the UTxO flags (upstream ignores them there). A pool registration whose witness collection is already open refuses any extra, as it refuses `--message`.

### `wallet send-assets`

```
spo wallet send-assets FROM TO ASSET[=AMOUNT]... [--lovelace N] [--keep-policy POLICY-ID]... [--sum-duplicates]
     [--message TEXT]... [--yes] [--transfer-file PATH] [--offline] [genesis options] [extra parameters]
```

Sends native assets with the lovelace they need (upstream `01_sendAssets`). Each `ASSET[=AMOUNT]` is one selection: `POLICY.NAME=100`, `POLICYHEX+NAMEHEX=100`, `asset1...=100` (fingerprint), `POLICY.PREFIX*=ALL` or `POLICYHEX+PREFIX*=ALL` (a bulk selection needs `ALL`), `NAME.asset=100` (the record of `asset mint`), or the keywords `ALLASSETS` and `FORCEADA`. An amount is a positive number or `ALL`. The words are read by the domain's selection grammar (`assets.ParseSelections`), so its refusals apply. An asset named twice is refused unless `--sum-duplicates`. `--lovelace N` sends at least that much with the assets (raised to the destination's minimum); `--keep-policy` is for `ALLASSETS`. Needs, confirmation, modes and output are those of `wallet send`; the summary shows each asset of each output, and the output lists what was sent.

### Tokens in a confirmation

A token is its policy id and asset name, and what moves is the raw quantity: every confirmation that lists a token prints both. When a [token registry](./config-toml.md) is in use (light or online mode; mainnet's public one, or `[registry] url`), a further line under the token gives its ticker, the quantity scaled by the registered decimals and its name, beginning `says the registry:`. It is a third party's claim, not a check of the token:

```
  mints        +1500 7e6c...c9fe.746f6b
               says the registry: 1.500 "TOK" (3 decimals), name "Token"
```

A ticker or name that reads like ADA or lovelace is marked `!! NOT ADA`; control, bidirectional and invisible characters are removed, and characters outside ASCII are written as `\u{hex}`. Decimals outside 0 to 19, and an entry that does not verify, are not used. With the registry `"off"`, in offline mode, on a test network without a `url`, or when the server is down or slow (5 seconds for all tokens of one confirmation, at most 32 tokens), the command goes on with raw units and says why. This holds for `wallet send`, `send-assets`, `asset mint` and `burn`, the other payment summaries, pool registration and retirement, `pool witness sign`, `tx witness show`, `status` and `send`, `offline execute`, and `party review` and `party approve`. Asking tells the registry which tokens you are looking at. See [Xtokens](../../spec/extensions/Xtokens.md).

### Stake commands: shared rules

Every transaction command of this group shares: `--message TEXT` (repeatable), `--yes`, `--transfer-file PATH`, `--offline`, the genesis options, and the confirmation of `wallet send` (default No; no terminal and no `--yes` refuses). Needs, checked before the passphrase is asked: the `wallet send` needs, plus those named under each command. The summary names the account, the stake address, the payer, the certificates or withdrawal, the deposit paid and refunded, the fee, the sources the checks rest on, a `WARNING` line when a read rested on one source, and a `NOT CHECKED` line for each check skipped. With `--yes` the summary is printed after signing and lacks the stake address and the certificate lines. After success the output names the tx id and the file (queued) or the provider (submitted), then each artefact stored (`NAME.staking.cert`, `NAME.deleg.cert`, `NAME.vote-deleg.cert`, `NAME.staking.dereg-cert`). Key material is never printed.

Two policy flags exist, never on by default, and a mode never implies them. A refusal that one of them would lift names it and what it gives up.

| Flag | Gives up |
| --- | --- |
| `--allow-unverified` | The chain checks that cannot be made: the registration state of the stake address (in offline mode an address the transfer file does not hold is an unknown answer), the pool registration (light mode reads it from Koios; offline has no reader unless the transfer file holds pool state), the DRep registration. A wrong answer only makes the ledger reject the transaction. The summary lists each skipped check. |
| `--single-source` | The corroboration of a read that rests on one source: the reward balance and deposit before a deregistration, the pool registration. A false answer from one provider can cost the deposit or the rewards. The summary says the read rested on one source. |

The second sources (`reward-account-crosscheck`, `pool-state-crosscheck`, `drep-state-crosscheck`) exist in light mode when two providers are configured (see [Two providers](#two-providers-and-the-cross-check)). With one provider, or in offline mode, `stake deregister` always needs `--single-source`, and so do `stake delegate` and `pool register` whenever a pool reader exists and says that the pool is registered.

A new pool checked only by Koios and Ogmios, with no node, can read Unknown: the two must both state the registration and agree, and a pool that one of them does not yet know (or states differently) gives no agreement. `pool register` goes on without a flag when one of the two reads "never registered" from the ledger's state (Ogmios, a node), and needs `--first-registration` when neither can say it (Koios alone). A delegation to such a pool needs `--allow-unverified`.

### `stake register`

```
spo stake register STAKE PAYER [--allow-unverified] [common options]
```

Registers the stake address of wallet `STAKE`; `PAYER` names the stored address that pays the fee and the key deposit of the protocol parameters (upstream `03b`). Needs also: `certificate-building`. `reward-account` is used when present. The certificate is stored as `STAKE.staking.cert` only after the transaction was queued or submitted, so a declined or refused run stores nothing.

### `stake export-key`, `stake import-key`

```
spo stake export-key NAME FILE [--overwrite]
spo stake import-key NAME FILE|CARD
```

For a pool owner whose stake key is on another operator's device. `export-key` writes the **public** key of stake account `NAME` as a key envelope and prints its stake address with four groups of it. `import-key` stores it under `NAME` on the other side, after you typed those four groups, which the owner reads to you over the phone; it shows only the end of the address before that. There is no flag for the groups, and it needs a terminal. It refuses a file with a signing key (treat that key as no longer secret), any other kind of key, and a name that has stake records already. `FILE` may also be the [link card](#identities-and-enrollment) of an enrolled party that shares the key (`party card export --stake-key`, which prints the four groups too): the signature and the maker are checked, the key is the one called `NAME` in the card, or its only one, and the groups are typed all the same. Afterwards `NAME` can be an owner in `pool descriptor` (`--owner NAME:PARTY`) and a delegator in `stake delegation-cert`, and it can sign nothing here.

### `stake delegation-cert`, `stake delegate`

```
spo stake delegation-cert POOL DELEGATOR
spo stake delegate DELEGATOR POOL [--payer NAME] [--allow-unverified] [--single-source] [common options]
spo stake delegate DELEGATOR --stored-cert [--payer NAME] [...]
```

`delegation-cert` (upstream `05b`) stores `DELEGATOR.deleg.cert` for a pool id (hex or `pool1...`) or a stored pool name; it needs only `certificate-building` and sends nothing. `delegate` makes that certificate and registers it (upstream `06`, no deposit); `--stored-cert` skips the first step and uses the stored file, because the registration reads the certificate from the store. `--payer` defaults to `DELEGATOR.payment`, the address `wallet new --stake` makes. Needs also: `certificate-building` (not with `--stored-cert`), `certificate-decoding`, `address-building`. The pool registration is a read where a false answer is costly: it needs a second provider that agrees (`pool-state-crosscheck`) or `--single-source`, or `--allow-unverified` when no pool reader exists.

### `stake vote-delegation-cert`, `stake vote-delegate`

```
spo stake vote-delegation-cert TARGET DELEGATOR
spo stake vote-delegate DELEGATOR TARGET [--payer NAME] [--allow-unverified] [common options]
spo stake vote-delegate DELEGATOR --stored-cert [...]
```

As above for the vote delegation (upstream `22a`, `22b`). `TARGET` is a DRep id, a stored DRep name, `always-abstain` or `always-no-confidence`; the last two need no DRep check. A DRep target needs a DRep reader (offline: the transfer file's `drep` entries) or `--allow-unverified`.

### `stake deregister`

```
spo stake deregister STAKE PAYER [--single-source] [common options]
```

Makes the deregistration certificate carrying the deposit the chain holds (upstream `08a`) and registers it (`08b`); the deposit is refunded to `PAYER`. The account must be registered, hold no rewards and have no open governance deposit. Needs also: `certificate-building`, `certificate-decoding`, `reward-account`. Stores `STAKE.staking.dereg-cert`; a later decline leaves that file in the workspace.

### `stake status`

```
spo stake status STAKE|STAKE-ADDRESS [--transfer-file PATH] [--offline] [genesis options]
```

Prints the state of a stake address (upstream `03c`): registered, deposit, rewards, pool (with name and ticker when a pool reader exists), vote delegation, governance deposits, each followed by `[source]`. An unknown answer is an error, never "not registered". An address that is not registered is printed and the command then exits unsuccessfully, as `03c` does. Needs: `address-inspection`, `reward-account`.

### `toolchain check`

Locates each external tool in the manifest and applies the version gates. Exit status is non-zero if any fails. Without a manifest (`SPO_TOOLCHAIN` is not set) it lists the programs that `spo` can use and what for, and succeeds.

### `version`

Prints the version, the release set, the commit, the Go version with the platform, and the build tags the binary was built with. It opens nothing and uses no network.

## Pool registration and retirement

The pool commands are upstream `05a`, `05c`, `05d` (the importing side), `05e`, `07a` and `07b`. They work on the descriptor `POOL.pool.json` kept in the workspace. The descriptor holds a pool's operator fields (the ones you edit) and what the commands record (ids, metadata hash, certificate and registration records, the open witness collection, the registration protection key).

### `pool descriptor new`, `show`, `set`

```
spo pool descriptor new POOL [--owner NAME[:WITNESS]]... [--reward NAME] [--pledge LOVELACE] [--cost LOVELACE]
    [--margin 0.05] [--relay TYPE:ENTRY:PORT]... [--meta-name S] [--meta-description S] [--meta-ticker S]
    [--meta-homepage URL] [--meta-url URL] [--extended-meta-url URL]
spo pool descriptor show POOL
spo pool descriptor set POOL KEY=VALUE...
```

`new` writes the template of upstream `05a` (SPO-05a-IF-003), in the upstream field order, with the operator fields from the flags. A field you do not give keeps a `CHANGE-ME` placeholder (owner, reward account, relay, metadata) or the template default (pledge `100000000000`, cost `10000000000`, margin `0.10`); the output lists both. It refuses to overwrite a descriptor. `--owner` is `NAME` or `NAME:WITNESS`; the witness is `local` (this workspace signs) unless you give another word, conventionally `external`, which makes that owner's stake key sign elsewhere. `--relay` is `IP:ADDRESS:PORT`, `IP6:ADDRESS:PORT`, `DNS:NAME:PORT` or `SRV:NAME` (no port).

`show` prints the descriptor without `regProtectionKey` (it says on stderr that the key is set). `set` changes the operator fields `poolOwner` (`NAME[:WITNESS],...`), `poolRewards`, `poolPledge`, `poolCost`, `poolMargin`, `poolRelays` (`TYPE:ENTRY:PORT,...`), `poolMetaName`, `poolMetaDescription`, `poolMetaTicker`, `poolMetaHomepage`, `poolMetaUrl`, `poolExtendedMetaUrl`. Each value is validated as certificate generation validates it, and once no placeholder is left the whole descriptor is checked. Fields the commands write are refused, and so is any change while a witness collection is open. A change after the certificate was generated is reported: generate the certificate again.

### `pool cert generate`

```
spo pool cert generate POOL [--raise-cost] [--accept-ticker] [--protection-key-fd N] [--transfer-file PATH] [--offline] [genesis options]
spo pool metadata show POOL [--extended]
```

Checks the descriptor, then in one store transaction writes the metadata, the pool id files and `POOL.pool.cert`; a refusal writes nothing. The descriptor must hold no `CHANGE-ME` placeholder. The two prompts of `05a` are flags, both off: `--raise-cost` raises `poolCost` to the protocol minimum, `--accept-ticker` accepts the ticker with disallowed characters replaced by `_`. The refusal names the flag and the figures. `--protection-key-fd N` reads the registration protection key from an inherited descriptor (never from argv or the environment); it is recorded in the descriptor for the offline entry, never sent anywhere and never printed. `metadata show` prints the public `POOL.metadata.json` (or the extended one) so you can publish it at `poolMetaUrl`. Needs: `protocol-parameters`, `clock`, `pool-certificate-building`, `metadata-hash`.

### `pool register`

```
spo pool register POOL PAYER [--first-registration] [--type REG|REREG] [--allow-unverified] [--single-source] [--allow-pending]
    [--valid-for TIME] [--message TEXT]... [--transfer-file PATH] [--offline] [genesis options]
```

Builds one transaction with the pool certificate and the owners' delegation certificates, collects one witness per signer (the cold key, `PAYER`, every owner), and sends it (light) or queues it (offline). `PAYER` names the stored address that pays the fee and, for a first registration, the pool deposit. Needs: the `wallet send` needs, `pool-certificate-decoding`, `certificate-decoding`, `tx-id`, `metadata-hash`, `clock`.

**There is no `--yes`.** The flag exists only to be refused, with the reason, before anything is read. You are asked twice: before the body is built and the witnesses collected (a decline stores nothing), and again before the transaction goes out. The default is No. Both summaries show the registration type (first registration, which pays the deposit, or re-registration), the pool id, pledge, cost, margin, reward account, owners, relays, metadata URL and hash, the deposit, the fee, the TTL, who holds each signature (this workspace, hardware wallet, signs elsewhere with the party, missing or signed), the sources the checks rest on and each check not made. No key and no protection key is printed.

The type is decided from the chain when a pool reader exists (light mode) and from the descriptor otherwise; `--type` forces it. **`--first-registration`** is your word that the pool was never registered. It answers that one question, which Koios cannot, is refused when a source or the descriptor says otherwise, and is not needed with Ogmios or a node. Any other chain check that cannot be made refuses unless `--allow-unverified`; a registration state that rests on one source (no `pool-state-crosscheck`) refuses unless `--single-source`. In light mode the published metadata at `poolMetaUrl` is downloaded and its hash compared with `poolMetaHash` (https only, or http to the loopback; at most 3 redirects, all https; 20 seconds in all; at most 512 bytes; no credentials, cookies or proxy; the User-Agent is `spo`); offline it is not, and the summary says so. The ticker-protection lookup is not built (hazard H6: upstream sends the ticker and the protection key to a third-party URL): `ticker-protection` is absent in every mode with the reason "ticker protection lookup is not built; it will be opt-in and will never send the protection key", and the use case runs without it. After a queued registration the metadata files are attached to the transfer file.

Before the body is built the stake address of every owner is read (needs `reward-account`; not with a hardware key, when the owners' delegations are not in the transaction). One that is definitely not registered refuses, with the command that registers it; one that could not be read is listed under `NOT CHECKED`.

The registration record in the descriptor (`regEpoch`, `regSubmitted`) is written when the transaction is **confirmed**, not when it is accepted or queued: `pool register` waits for the confirmation by default in light and online mode (`--wait-confirmations`, `--wait-timeout`, `--no-wait`; see [Pending records](#pending-records-and-spo-tx-settle)). The certificate file and the witness collection are consumed when the transaction is sent. Until it is confirmed `pool descriptor show` and `pool witness status` say the registration is pending; `spo tx settle` records it later.

`--allow-pending` leaves the slots whose signer is not in this workspace empty. The collection stays open, a witness transfer file `POOL_SLOT_ID.witness` is written to the workspace for each open slot, the output lists each open slot with its role and holder, and the command exits 0 saying `waiting for N signature(s)`. Without the flag a registration that cannot be assembled yet is an error. Import each signed file with `pool witness import`, then run `pool register` again: the stored collection is final, so `--type`, `--message` and `--valid-for` are refused while it is open, and one confirmation remains.

After a registration with a hardware key the output lists the owners whose delegation is not in the transaction, with the command for each: the pledge counts only when they have delegated.

When the **cold key** is on another computer, take in its public half (`pool import-key`) and register with `--allow-pending`: the cold key's slot stays open and is signed by file (`pool witness export POOL POOL.node FILE`, there `pool witness sign FILE --key POOL.node`, back here `pool witness import`), while peers answer over a session. Nothing for a cold key is ever queued for a session.

`--valid-for TIME` (`36h`, `3d`, `1d12h`; 10 minutes to 7 days) is how long the signatures may be collected and the transaction sent. Without it the validity is upstream's 100 000 slots, about 27 hours. The end is shown as slot, UTC time and what is left in both summaries, in `pool witness status` and `info`, in the signer's review, and in `inbox` and `outbox` on both sides. Do not pay from `PAYER` while you wait: the transaction spends every output of that address.

### `pool witness export`, `pool witness import`, `pool witness status`, `info`, `sign`, `assign`, `clear`

```
spo pool witness export POOL SLOT FILE [--overwrite]
spo pool witness import POOL FILE [--overwrite] [--offline] [genesis options]
spo pool witness status POOL [--offline] [genesis options]
spo pool witness info POOL [--offline] [genesis options]
spo pool witness sign FILE --key NAME [--offline] [genesis options]
spo pool witness assign POOL OWNER PARTY|external
spo pool witness clear POOL [--yes]
```

To carry the files in `offlineTransfer.json`, see `offline witness`. `export` writes the witness transfer file of an open slot to `FILE`: `SLOT` is an owner (`NAME`), the payer, or `POOL.node` for the cold key. It is made from the stored collection, so it can be written again. It holds the whole unsigned transaction and no secret. Needs: `tx-id`, `clock`.

`import` verifies the signed witness in `FILE` against the stored body hash and the key hash of its slot, and stores it. The file carries no authenticated sender, and the output says so. A slot that already holds a witness is replaced only with `--overwrite`. `status` prints the lifecycle (`Draft`, `CertificateIssued`, `CollectingWitnesses`, `Registered`, `RetirementScheduled`) and, for an open collection, its id, body hash, payer, TTL, the state at the current slot (`OpenIncomplete`, `OpenComplete`, `Expired`) and each slot with its holder and whether it is signed. Needs: `tx-id` (import also `tip`, `genesis`); `status` shows the current slot when it can.

`info` (upstream `05d info`) reports the collection of a pool: id, type, ticker, payer, valid-until slot, the state at the current slot and each slot signed or open (with the witness file it waits for). An expired collection is reported in full and the command fails. Needs: `genesis`, `tip`, `tx-id`.

`sign` (upstream `05d sign`) runs on the signer's machine with the transfer file and the signer's keys only. It checks the file (valid JSON, window open at the current slot, not signed yet, `NAME.staking` is the key the witness was requested for), **decodes the transaction body and prints it in full** (inputs, outputs, fee, validity, every certificate with its fields, withdrawals, mint, votes, required signers), and signs only after you answer yes at the terminal (default No). No flag answers that question and without a terminal the command refuses: a transaction is never signed unseen. A body with parts that cannot be shown in full (proposals, a mint, scripts, datums, collateral, reference inputs) or for another network is refused. On success the file is rewritten in place with the witness and the date; send it back and import it. The question comes after the `!!` lines that say what the signature gives away. The **cold key** signs only a file that asks for it, and only when you name it: `--key POOL.node`; the paying key signs the payer's file with `--key PAYER`. A key on a hardware wallet signs through the device. Needs: `signers`, `genesis`, `tip`, `clock`, `tx-view`, `tx-id`.

`assign` changes who is asked for the open signature of an owner: an enrolled party by the name you gave it, or `external` (the signature comes back as a witness file). The owner's key makes the signature whoever is asked, so the transaction, the collection and the signatures in place stay; no new certificate and no cold key. The descriptor's word for the owner changes too. A party that was sent the request is told that it is withdrawn (it reads `was withdrawn: somebody else is asked for that signature`), and an answer of it that is under way has no effect. Then ask: `spo party request queue POOL`. Refused for a slot that is signed, for the cold key and for the payer. Needs an identity (`spo party init`), `genesis`, `tip`, `tx-id`, `clock`.

`clear` (upstream `05d clear`) discards the open collection after asking (default No; `--yes` answers yes). Witness files on disk are not touched.

### `pool status`

```
spo pool status POOL|POOL-ID [--transfer-file PATH] [--offline] [genesis options]
```

Reads the registration of a pool (upstream `05e`) and prints each fact with its `[source]`: status (`registered`, `retiring`, `retired`, `not registered`), name, ticker, retirement epoch, pledge, cost, margin, reward address, metadata URL and hash, as far as the provider reports them. An answer the provider did not give is `unknown` and fails the command; it is never `not registered`. Needs: `pool-state` (light mode: Koios; offline: only a transfer file that holds pool state).

### `pool import NAME POOL-ID|INFO.json`, `pool export-info POOL-ID FILE`

```
spo pool import NAME POOL-ID|INFO.json [--cold FILE] [--vrf FILE] [--account NAME:PAYMENT_SKEY[:STAKE_SKEY]]...
     [--dry-run] [--continue] [--accept-metadata-mismatch] [--yes] [--single-source] [--transfer-file PATH] [--offline] [genesis options]
spo pool export-info POOL-ID FILE [--attach] [--transfer-file PATH]
```

`import` brings a pool that was set up with other tools into the workspace (upstream `0x_importHelper`; `workspace import` copies a whole upstream directory instead). The second argument is a pool id (56 hex digits or `pool1...`), read from the chain provider, or the path of an info file; an existing regular file is an info file. From the chain (light mode) the registration (`pool_info`), the latest update (`pool_updates`) and the metadata the pool publishes are read; an info file needs no network and works in every mode, which is how an offline machine imports. `NAME` is made plain: a trailing `.json` and `.pool` are dropped and everything but letters and digits removed.

What is written, in one commit (a refusal leaves nothing): the descriptor `NAME.pool.json`; for `--cold FILE` the cold signing key, its verification key and the counter file (the chain's counter plus one; zero when the pool minted no block; an unknown chain counter is refused, never guessed); for `--vrf FILE` the VRF key and its verification key; for each `--account NAME:PAYMENT_SKEY[:STAKE_SKEY]` the payment key (with its address) and, with a stake key, the stake key, the staking address, the registration certificate (deposit from the protocol parameters, so `protocol-parameters` is needed) and, when the cold key is imported, the delegation certificate. An account whose staking address is one of the pool's owners, or its reward account, is recorded in the descriptor; any other is imported and left out of it. A key must belong to the pool: the cold key must hash to the pool id and the VRF key to the registered `vrf_key_hash`, which upstream never checks. A key that upstream encrypted is refused: decrypt it first.

The key files are read in place, never copied elsewhere, never printed and never changed: opened without following a symbolic link, regular files of at most 16 KB, read into guarded memory and sealed; a file others can read is read all the same and a warning is printed. A leading `~` is the home directory. The account name is a file-name prefix and must be a plain name.

Questions, each default shown. With no `--cold`, `--vrf` or `--account` and a terminal, the paths are asked for: `Path of the pool's cold signing key, node.skey (blank to skip)` and the VRF key (a path that fails is reported and asked again), then account names (`blank to end`), each with `payment.skey (blank to give the account up)` and `stake.skey (blank to import the payment key only)`. Upstream pre-fills `node.skey`, `vrf.skey` and `owner`; there is no readline here, so a blank answer skips and nothing is pre-filled. After the accounts, when none is the pool's rewards account: `Currently there is no rewards account included, do you wanna go back and add a payment/staking keypair for the rewards account? [Y/n]`, **default Yes** (it asks for another account); No imports without one and says so. If the published metadata does not hash to the registered `meta_hash`, both hashes are shown and `Import the pool with the published metadata anyway? [y/N]` is asked, **default No** (the metadata text goes into the descriptor); `--accept-metadata-mismatch` answers yes. With no terminal, a question that has no flag is not asked: the key prompts are skipped, the rewards question is skipped, and the mismatch is refused naming the flag.

From the chain, the reward address, owners, margin, cost, pledge, relays and the opcert counter come from one provider unless a second pool-info reader exists (the node and Koios; Ogmios has none): the fields both state are compared and a difference is refused naming both, whatever `--single-source` says. Without a second reader, or when it does not answer, the import refuses unless `--single-source` is given (recorded in the audit log, warned in the output). In every case the registration data is shown, strings from the chain escaped, and `Import the pool with this registration data? [y/N]` is asked, **default No**; `--yes` answers yes. An info file is not corroborated but is shown and confirmed the same way.

`--dry-run` plans and checks everything, prints what would be imported and the descriptor, and writes nothing (it opens the workspace to read it). `--continue` answers upstream's "the directory exists, go on?" (default No): other artefacts of the pool may exist; the descriptor itself is never replaced. Needs: `verification-key-envelope`, `vrf-verification-key`, `address-building`, `certificate-building`; for a pool id `pool-info`, `pool-updates`, `metadata-fetch`, `metadata-hash` (light mode); `protocol-parameters` when an account has a stake key. Output lists each artefact written (names, never contents), the counter, each account's role and the descriptor.

`export-info` writes the public registration data of a pool (the same three reads, the metadata checked against its registered hash) to a new file, for `import` on an offline machine. The file holds public chain data only and is never written over an existing one. `--attach` would also add it to the offline transfer file, but that needs `transfer-attach`, which only offline mode has, and offline mode cannot read the chain: the refusal lists both reasons. Needs: `pool-info`, `pool-updates`, `metadata-fetch`, `metadata-hash`, `extract-sink`.

### `pool export-key POOL FILE`, `pool import-key POOL FILE`

```
spo pool export-key POOL FILE [--overwrite]
spo pool import-key POOL FILE
```

For a pool whose cold key is on a computer without a network. `export-key` writes the **public** cold key and prints the pool id. `import-key` stores it under `POOL` on the computer that builds the registration and prints the pool id, computed from the key: compare the two. That workspace can then make the certificates and collect the signatures, and can never sign for the pool. A file with a signing key is refused, and nothing that is stored is replaced. Needs: nothing.

### `pool retire-cert`, `pool retire`

```
spo pool retire-cert POOL [--epoch N] [--transfer-file PATH] [--offline] [genesis options]
spo pool retire POOL PAYER [--collect NAME] [--message TEXT]... [--transfer-file PATH] [--offline] [genesis options]
```

`retire-cert` (upstream `07a`) stores `POOL.pool.dereg-cert` for `--epoch` (default: the next epoch); an epoch outside the window the ledger accepts is moved to the nearest edge and the output says so. `retire` (upstream `07b`) sends it in one transaction signed by `PAYER` and the cold key; no deposit moves. As for `pool register`, `--yes` is refused and the question is always asked, `deregSubmitted` is written when the transaction is confirmed (it waits by default, `--no-wait`; `spo tx settle` records it later, see [Pending records](#pending-records-and-spo-tx-settle)) and the retirement certificate is consumed when the transaction is sent. The epoch is checked again before a fee is spent. With the cold key on another computer, pass `--collect NAME`: see [Signatures from other computers](#signatures-from-other-computers---collect-and-tx-witness). Needs: the `wallet send` needs, `pool-certificate-decoding`, `clock`.

## Governance: DReps, committee, votes, actions

Governance commands follow the stake commands: the same transaction options (`--message TEXT`, `--yes`, `--transfer-file PATH`, `--offline`, the genesis options), the same confirmation (default No; no terminal and no `--yes` refuses) and the same `wallet send` needs, checked before the passphrase is asked. Each command adds the needs named below; a refusal lists every missing capability with its reason. Key material and mnemonics are never printed. The summary names the account, the payer, the certificate, votes or proposals, the deposit paid or refunded, the fee, the valid-until slot, the sources and the checks not made. A **Details** block adds what the public files hold: the DRep id, the anchor URL and hash, each vote as voter role, action id (hex and `gov_action1...`) and decision, each proposal as kind, deposit, return address and anchor. With `--yes` the same summary is printed after signing, attachments, deposit and refund included: the use case returns the summary it prepared.

Five policy flags exist, never on by default and never implied by a mode. A refusal that one of them would lift names it and what it gives up.

| Flag | Where | Gives up |
| --- | --- | --- |
| `--anchor-unverified` | `vote create`, `action create`, `drep register`, `committee resign` | Knowing who wrote the anchor document: its author signatures (CIP-100) do not verify, do not cover all of it, or could not be checked. The output says why. |
| `--single-source` | `drep retire` | The corroboration of the DRep deposit the refund rests on. A second DRep source (capability `drep-state-crosscheck`, the second provider of a light workspace with two) corroborates it; with one provider the command needs the flag. A false answer from one provider can cost the deposit. The summary says the read rested on one source. |
| `--allow-unverified` | `action submit` | The check that the deposit-return stake address is registered, when no reader answers. A wrong answer only makes the ledger reject the transaction. The summary lists the skipped check. |
| `--allow-anchor-clear` | `drep register` | Lets an update without an anchor replace the anchor the DRep has on chain with none. |
| `--first-registration` | `drep register` | A chain source saying that the DRep was never registered, when none can (Koios cannot). |
| `--allow-unrestricted` | `drep register`, `drep retire`, `vote submit` | Starts the question that allows a hardware wallet's unrestricted signing mode; see [Hardware wallets](#hardware-wallets). The flag allows nothing by itself. |

An anchor is `--anchor-url URL` (https or ipfs, at most 128 characters) with `--anchor-hash HEX`. Where the mode downloads documents (light) the document is hashed and its own hash replaces `--anchor-hash`. Where it does not (offline) both are required together and the hash is recorded as given. Anchor documents and pool metadata are fetched over https only: an `http://` URL is refused before any request, also to this machine; only the `[ipfs] gateway` you configure may be plain http to the loopback (a local IPFS node). They are fetched from public addresses only: an https URL whose host is, resolves to or redirects to a loopback, private, shared (100.64.0.0/10), link-local, unique-local, unspecified or multicast address is refused before anything is sent, and the error names the host and the kind of address; the `[ipfs] gateway` may be on any address. The path of an `ipfs://` URL must be a CID of letters and digits followed by plain path segments (letters, digits, `-._~`), so it cannot leave the gateway's `/ipfs/` root. A server that answers with an error is reported by its status code alone, never by the text it sent (SPO-Xhosts-SEC-994 to SEC-997).

The author signatures in an anchor document (CIP-100, and CIP-108, CIP-119, CIP-136 and CIP-169 that extend it) are checked in the program, with no request to anybody. The output, and the summary of a transaction, show:

| Line | Meaning |
| --- | --- |
| `VERIFIED` | Every author's signature verifies and covers the whole text |
| `UNSIGNED` | The document names no author |
| `NOT VERIFIED: REASON` | A signature does not verify, a part of the text is not signed, or the document could not be read or downloaded |
| `signature valid`, `signature INVALID` | One author: the whole public key, the algorithm (`ed25519`, or `CIP-0008` for a wallet's signature) and the name that the document claims |
| `not signed: PLACE` | A part of the text that the document's context does not define, so that no signature covers it |

A signature proves the key. The name is not signed: compare the key with one you have from the author. The JSON-LD context decides what is signed; a context that is a link is taken from the program's own copies of the CIP contexts, and a document that links to another is `NOT VERIFIED` ([Xanchor](../../spec/extensions/Xanchor.md)).

An anchor that you give is refused when its document is not `VERIFIED`, unless `--anchor-unverified` is given; the result then holds `Decision: the anchor document was not verified (acknowledged)` with the reason. This includes offline mode, which downloads nothing. `drep register` accepts an `UNSIGNED` document, because CIP-119 has no authors.

### `drep keys generate`, `committee keys generate-cold`, `committee keys generate-hot`

```
spo drep keys generate NAME [--mnemonic | --mnemonic-in-fd N] [--account N] [--index N] [--hardware]
spo committee keys generate-cold NAME [same options]
spo committee keys generate-hot NAME [--replace] [same options]
```

`--hardware` makes the key on a hardware wallet (`--account` and `--index` then select the device path, and the mnemonic options are refused); it needs `hardware-wallet` instead of the key generator. See [Hardware wallets](#hardware-wallets).

Upstream `21a`, `23a`, `23b`. Stores `NAME.drep.{vkey,skey,id}` or `NAME.cc-cold.*` / `NAME.cc-hot.*` (`vkey`, `skey`, `hash`); prints the id or hash in every spelling, never the signing key. `--mnemonic` derives the key (CIP-1852, role 3, 4 or 5) from a fresh 24-word phrase stored sealed and not shown; `--mnemonic-in-fd N` derives it from a phrase read from descriptor N; `--account` and `--index` select the path and need one of them. An existing key is refused; `--replace` (hot key only) deletes the old key, its signing key and its files first. Needs: `drep-keygen`, `committee-cold-keygen` or `committee-hot-keygen` (`governance-derivation` with a mnemonic, plus `mnemonic-generation` for a fresh phrase). The era is checked when parameters are available.

### `drep register`

```
spo drep register NAME PAYER [--anchor-url URL --anchor-hash HEX] [--anchor-unverified] [--allow-anchor-clear] [--first-registration] [common options]
```

Upstream `21b`. There is no separate update command: the use case reads the DRep state and makes a registration (pays the `dRepDeposit`) or an update (no deposit); an unknown answer is refused. **`--first-registration`** is your word that the DRep was never registered. It answers that one question, which Koios cannot, is refused when a source says that the DRep is registered, and is not needed with Ogmios or a node (also as the second provider). The summary lists it under `NOT CHECKED`; were it wrong, the network refuses the transaction and nothing is paid. The payment key and the DRep key sign (two witnesses). Needs also: `certificate-building`, `drep-state` (offline: the DRep must be in the transfer file, `offline add-drep`). Stores `NAME.drep-reg.cert` after the transaction was sent or queued.

### `drep retire`

```
spo drep retire NAME PAYER [--single-source] [common options]
```

Upstream `21d`. Refunds the deposit of the on-chain DRep state. "Not registered" and an unknown answer are errors. Needs `--single-source` unless a second DRep source answers and agrees (`drep-state-crosscheck`; two sources that disagree are refused, and `--single-source` does not override that). Needs also: `certificate-building`, `drep-state`. Stores `NAME.drep-ret.cert`.

### `drep status`

```
spo drep status NAME|DREP-ID [--transfer-file PATH] [--offline] [genesis options]
```

Upstream `21c`. Prints registered, registered but expired, or not registered, with the ids, epoch, deposit, expiry, delegated stake, anchor, the check of its hash and author signatures (shown, never a refusal), and the source. Needs: `drep-state`. The `epoch` reader is optional: without one (or when it fails) registration, deposit and anchor are still reported, the standing is `registered (expiry not assessed)` and the epoch line says `unknown` with the reason. An expiry or stake the provider does not state is printed as `unknown: <reason>`, never as zero; a DRep the provider has never seen (Koios answers `[]`) is an error, not "not registered".

### `committee authorize`, `committee resign`, `committee status`

```
spo committee authorize COLD HOT PAYER [common options]
spo committee resign COLD PAYER [--anchor-url URL --anchor-hash HEX] [--anchor-unverified] [common options]
spo committee status NAME|HASH|ID
```

Upstream `23c`, `23e`, `23d`. `authorize` and `resign` sign with the payment key and the cold key; the hot key never signs. They read the committee state from the chain and are refused when the transaction would be queued (offline). A resigned cold key cannot be authorised; a key that is not on chain cannot resign; a key that already resigned resigns again and the output says so. Stores `HOT.cc-hot.cert` and `COLD.cc-cold-ret.cert` after sending. `status` tries the hash as a key and as a script credential, as cold key and then as authorised hot key; "not a member" is an answer. The Koios committee list states the authorisation and the expiration epoch but neither a member status (`Active`, `Expired`) nor a pending change: those lines are omitted, not invented. Needs also: `certificate-building` (not `status`), `committee-state`.

### `vote create`, `vote submit`, `vote tally`

```
spo vote create VOTER ACTION-ID yes|no|abstain [--anchor-url URL --anchor-hash HEX] [--anchor-unverified]
spo vote create VOTER all [--anchor-unverified]
spo vote submit PAYER VOTE-FILE... [--voter NAME] [common options]
spo vote tally [all | ACTION-ID | VOTER | STAKE-ACCOUNT | ACTION-KIND]...
```

Upstream `24a`, `24b`, `24c`. `create` writes `NAME_yymmddHHMMSS.drep.vote`, `.cc-hot.vote` or `.pool.vote`; with an action id and a decision nothing is asked, with `all` you are asked per open action (default cancel). The anchor document of the action is downloaded and checked: with an action id, one that is not `VERIFIED` or does not hash to the anchor on chain refuses the vote unless `--anchor-unverified` is given; with `all` the result is shown before the question. The action must be open and the voter's role must be allowed to vote on its kind. Needs: `governance-actions`, `protocol-parameters`, `epoch`, `clock`, `vote-file`; it is refused offline. `submit` puts the votes in one transaction signed by the payment key and the voter's key; no chain state is consulted. The voter's key is derived from the vote files: the stored key of the files' role whose hash is the voter in them, looked up under the part of each file name before its time stamp; `--voter NAME` overrides it, and a refusal that no stored key matches says to pass it. Needs: `vote-file`. `tally` is a read model: percentages, thresholds and verdict per DRep, pool and committee body for each matching open action, with the source of each input. Nothing is decided or gated by it. A list that is only of the start of the epoch (Ogmios; a node whose live governance state cannot be read) is said to be one, by `tally` and by `create`. Needs: `governance-actions`, `protocol-parameters`, `epoch` and one of `stake-distribution` (percentages computed here from the DRep and pool stake and the committee) or `voting-summary` (light mode: the percentages are the provider's own, Koios `proposal_voting_summary`, as upstream's light mode takes them; only the thresholds, from the protocol parameters and the committee quorum, are computed here). No adapter reads the stake distribution: in light mode `voting-summary` serves.

### `action create`, `action submit`

```
spo action create KIND RETURN --anchor-url URL [--anchor-hash HEX] [--anchor-unverified] [kind options]
spo action submit PAYER ACTION-FILE... [--allow-unverified] [common options]
```

Upstream `25a`, `25b`. `KIND` is `info`, `no-confidence`, `update-committee`, `new-constitution`, `hard-fork`, `treasury-withdrawal` or `parameter-change`. `RETURN` is a stored stake account or a stake address. Kind options: `--amount` and `--to` (treasury), `--version MAJOR[.MINOR]` (hard fork), `--threshold`, `--add-key`, `--add-script`, `--remove-key`, `--remove-script`, `--term-epoch` (committee), `--constitution-url`, `--constitution-hash`, `--param NAME=VALUE` (repeatable) and `--cost-model-file FILE` (parameter change); an option of another kind is refused by name. `create` needs `protocol-parameters`, `clock` and `action-file`, and each kind adds only what it reads: `last-enacted-action` for the kinds that name a previous action (`no-confidence`, `update-committee`, `new-constitution`, `hard-fork`, `parameter-change`), `constitution` for `treasury-withdrawal` and `parameter-change`, `epoch` for `update-committee`, `metadata-file` for `--cost-model-file`. An `info` action therefore needs no chain reader and also runs offline from the transfer file's parameters.

`parameter-change` takes the 41 parameters of upstream's 25a (`spo action create --help` lists them) and three that cardano-cli offers and upstream does not: `cost-models` (from `--cost-model-file`, a JSON file `{"PlutusV1": [...], "PlutusV2": [...], "PlutusV3": [...]}` of the languages to set), `max-tx-execution-units` and `max-block-execution-units` (`(steps,memory)`, as cardano-cli takes them). Names are case-insensitive and may be given once. Integers are checked by the width of the ledger's type (a WORD32 is at most 4294967295, a WORD16 at most 65535; the five NATURAL parameters, which upstream does not allow to be zero, are not zero); rationals may be an integer, a decimal (`0.0577`) or a fraction (`2/3`) and are at most 1, except `ref-script-cost-per-byte`, which has no bound (upstream's script applies the bound of 1 to it too, so it cannot set the mainnet value 15; and it refuses a bare integer, which this build accepts). The five `pool-voting-threshold-*` parameters, the ten `drep-voting-threshold-*` and the two `price-execution-*` are given all together or none. The action file is byte-equal to cardano-cli's. The summary of `create` and of `submit` lists every changed parameter with the value it has now, when the parameters document of the provider (the hosted light-mode file or a Koios row) gives it, and the value it will have; a parameter whose current value the document lacks is listed with the reason, never left out, and a cost-model change says how many values of each array differ from the current model.

`parameter-change` refuses a cost model that has another number of values than the current model of that language in the provider's parameters, unless `--allow-cost-model-length-change` is given (`create` and `submit`). It also refuses when the current model cannot be read as an array (a provider that serves the models keyed by name, or no parameters document), because the length cannot then be compared; with the flag it goes on and the summary says "cost model length not checked"; the summary of a cost-model change says how many values differ and lists the differing indices as `[i] old -> new` (at most 12, then a count of the rest). `min-committee-size` is a 16-bit value, like the other `uint .size 2` parameters; the widths of all integer parameters follow the Conway CDDL.

An action file is displayed only when it is the file the builder writes for what it says: a non-minimal integer, a duplicate cost-model language or treasury account, an unsorted set, a text string where the action tag belongs, or an indefinite-length array anywhere but in the cost models (cardano-cli's form) is refused, so what is shown is what is carried.

`submit` puts the proposals in one transaction paid by `PAYER` and signed by the payment key, valid for 25000 slots; the return address must be registered (checked when a `reward-account` reader answers). After success it prints the id each proposal will have.

A treasury withdrawal or parameter change must carry the constitution's guardrails script when the constitution names one (`--guardrails-script FILE`, default `./guardrails-script.plutus`, a `PlutusScriptV3` `.plutus` file). Then `submit`:

* reads the constitution's script hash from the chain and refuses unless the file's hash, the hash in each action file and the constitution's agree (an action file written before the constitution had a script is written again with `action create`);
* sets one of the payer's UTxOs aside as collateral, the smallest with no tokens and 5 to 10 ADA (upstream takes the first), and does not spend it: it stays at the address. The body always carries the total collateral (body key 17, `ceil(fee × collateralPercentage / 100)`) and a collateral return (key 16) of the rest to the payer's address, so the ledger takes at most the total collateral if the script fails on chain and a provider that misreports the UTxO cannot enlarge the loss. The summary says `collateral at risk: at most N lovelace`, read back from the encoded body. That amount is `ceil(fee × collateralPercentage / 100)` and the fee includes the script fee computed from the execution units the evaluating provider reported, which this program does not check; a provider that reports low units lowers the fee and with it the collateral at risk shown, so the figure is only as good as the evaluator's units. None qualifying is refused with the request to send 5 to 10 ADA to the address; a collateral below `collateralPercentage` of the fee is refused; a remainder below the minimum value of an output is refused with a message (send a larger pure-ADA UTxO), never dropped into the fee;
* attaches the script as a witness with a `proposing` redeemer (data `{}`) per proposal, the execution units and the script-data hash, and pays the units in the fee;
* takes the execution units from a provider that evaluates the transaction (`plutus-script-evaluation`: Koios' Ogmios-compatible endpoint, or the Ogmios provider): this build runs no Plutus. The body that is signed is the body that was evaluated; a provider that cannot say, or reports that the script failed, ends the command before anything is signed. The summary lists the script hash, the units of each redeemer, the script fee, the collateral and the provider, and says that the units were not evaluated by this program. Offline mode cannot evaluate: the command is refused before any prompt naming `plutus-script-evaluation` (by the kind in the file name, and again once the file is read). Upstream computes the units in every mode, so no `--ex-units` option exists;
* needs `constitution` and `metadata-file` besides `action-file`; action files that need the script must come before those that do not (see [the concerns table](../development/go-reference-implementation-concerns.md), G1);
* is refused for a hardware wallet payer (upstream's rule, SPO-25b-PRE-002). Multi-party signing has no path to `action submit`, and a remote signer is never shown a body with proposals, a script-data hash or collateral.

## Address queries

### `address NAME|ADDRESS`

```
spo address NAME|ADDRESS [--offline] [--transfer-file PATH]
     [--shelley-genesis FILE] [--byron-genesis FILE] [--byron-to-shelley-epochs N]
```

Upstream `01_queryAddress`. `NAME` is a stored address (`NAME`, or `NAME.staking` for the stake address); an address is used as given. An ADA Handle (`$name`, `$sub@name`) is resolved (see [ADA Handles](#ada-handles)); the report shows the handle and the address it resolved to. Needs: address-inspection and one of utxo, reward-account.

For a payment address: the UTxOs (reference and lovelace; native assets with policy, name and CIP-14 fingerprint; datum hash), the total lovelace and the asset totals. When the [token registry](../../spec/extensions/Xtokens.md) is on, each asset also has the ticker and the scaled amount as what the registry says, under the raw quantity, as in the confirmations; with it off or not answering the report shows raw units and says why. For a stake address: the registration deposit, the rewards, the pool and vote delegation and the governance deposits that will be refunded to it. Every line names the source that stated it (`[koios preview]`, `[offline transfer file]`); a value the source did not state is printed as "not stated" with the reason, never as zero. An address with no funds and an unregistered stake address are errors.

In offline mode the answer is read from the offline transfer file: the output carries a `snapshot` line with the date of the snapshot and says it is not the chain as it is now. An address that is not in the file is refused with the remedy (`offline add` on the online machine).

## The transfer file: `offline`

The transfer file (`offlineTransfer.json`, in the workspace directory unless `--transfer-file PATH` says otherwise) carries a snapshot of the chain to the offline machine, the signed transactions queued there back to the online one, and small files in both directions. The format is upstream's and stays compatible with `01_workOffline.sh`. Every `offline` command takes `--transfer-file`. A transfer file is at most 64 MiB, with bounds on its entries and nesting (1000 queued transactions, 256 attached files); one over a bound is refused, with the bound named (SPO-Xparty-SEC-585).

`new`, `add`, `add-drep` and `execute` need the chain: they are refused in offline mode, before any prompt, with the missing capabilities and why (for example `sync-check: offline mode has no chain to check the sync of`). `info`, `attach`, `extract` and `clear` work in every mode and read only the transfer file: they do not open the workspace and do not ask for the passphrase (`extract` still uses the workspace directory to place `extracted/`).

### `offline new [--parameters FILE] [--yes]`

Writes a new transfer file: the protocol parameters, the era, the work mode, an empty queue. Needs: transfer-file, clock, protocol-parameters, sync-check. In light mode with Koios the parameters are the document that upstream uses, from **uptime.live**, not from Koios: upstream's `cardano-cli` reads it from the transfer file, and Koios has neither its form nor its governance part. `spo capabilities` names each source. An existing file is replaced; when it holds queued transactions or attached files you are asked first (default No; `--yes` approves).

When that host cannot be used, the command (and every other light-mode command that needs parameters) says so, names the URL and the ways out, and writes nothing. `--parameters FILE` takes a copy of the same document fetched elsewhere (`curl -o parameters.json https://uptime.live/data/cardano/parms/preview-parameters.json`, with your network in the name). It is checked as the fetched one is: network magic, its own `lastUpdate` at most six hours old, and the parameters the port reads ([Xparams](../../spec/extensions/Xparams.md)). `offline add` and `offline add-drep` take the same flag. Ogmios and the node name no era, and Ogmios gives no document the offline machine can read, so a workspace with one of them alone needs `--parameters` here.

### `offline add NAME [--address ADDR] [--parameters FILE]`, `offline add-drep NAME DREP-ID [--parameters FILE]`

`add` records the UTxOs of a stored payment address (`NAME`) or the reward account of a stored stake address (`NAME.staking`) and refreshes the protocol parameters. `--address ADDR` gives the address itself, when its keys were made on the offline machine and this workspace holds no record of them; use the name it has there. It must be on this workspace's network, and a stake address needs a name that ends in `.staking`. `add-drep` records the state of a DRep (`DREP-ID` in bech32). The output names the amounts, the source of the state and of the parameters, and the date. A stake address that is not registered, a DRep whose state is not known and a source that is not synced are refused and the file is left as it was. Needs: the `new` needs, plus address-inspection, utxo and reward-account (`add`), or drep-state (`add-drep`).

### `offline info`

Shows the general information (usable or not, era, versions, last action, history length), the addresses with their balances, the DReps, the queued transactions (position, type, era, date, names, and the fee and id computed from the signed transaction), and the attached files by name and size. Every other field of a queue entry is the file writer's claim and is not compared with the transaction; the output says so. A missing file is an error. When the history records submitted asset record updates (a mint or burn that `offline execute` submitted), a line says so and names `spo asset settle`; `info` itself writes nothing.

### `offline execute [N] [--yes]`

Submits the `N`th queued transaction (default 1) through the chain provider (light mode). It first checks that the UTxOs of the paying address, and the rewards for a withdrawal, are as in the snapshot. It then prints a summary (the entry, the tx id computed from the signed transaction, the fee read from the signed transaction, the provider, `WARNING` lines, `checked` lines and `NOT CHECKED` lines) and asks `Submit this transaction? [y/N]`; the default is No, and no terminal without `--yes` refuses. A declined run submits nothing and leaves the queue as it was (exit `1`). `--yes` is the explicit skip of the question: the summary is still printed (after the run, from what the checks found), the skip is reported, and the exit status is as for any other run. A fee above 2 ADA gets a `WARNING` line whoever built the transaction, and with `--yes` is refused; so is, with `--yes`, a transaction whose fee could not be read, which the summary lists under `NOT CHECKED` (SPO-Xchain-PRE-982). The entry is removed from the queue only after the submission. A queued transaction that has a pending record update (a mint, a burn, a pool registration or retirement) carries it in the queue entry (the port's own field `spoAssetPending`, which upstream's readers ignore; the name is from the first version and the field holds the update of any kind). After the submit the update is added to that entry's `tx submit` history line (`spoAssetSubmitted`), and nothing is applied on the accepted submit. For such an entry the command **waits for the confirmation by default** (`--no-wait` skips it, `--wait` waits for any entry, `--wait-confirmations`, `--wait-timeout`); on a confirmed wait it adds a history entry of its own, `spoConfirmed` with the depth and the providers, and applies the update where this workspace holds the pending record or, for an asset update, a copy of the asset record. A wait that does not end confirmed leaves the file recording the submit only. Entries submitted with `--no-wait` get their confirmation recorded later by `spo tx settle` on the online machine, which asks the providers and records `spoConfirmed`, or `spoExpired` for a transaction that can no longer be included, once per transaction. The history entry of the submit also holds the signed transaction (`spoTxCbor`): `tx settle` takes the transaction id and the validity bound from those bytes and refuses a carried record that disagrees, so an edited bound cannot make a transaction look expired. A wait of this command that ends expired records `spoExpired` as a confirmation is recorded. The update carried in the queue entry is applied to a copy of the asset record only when it matches the confirmed transaction (its id, and the policy, name and amount of its mint field); otherwise it is refused. See `asset mint` and `asset settle`. Pool registrations also check the published metadata hash. Needs: transfer-file, clock, tx-submit, utxo, reward-account, tx-id.

### `offline attach FILE [--name NAME]`, `offline extract [--dir DIR] [--overwrite]`

`attach` stores a file of at most 1 MiB under `NAME` (default: the file's own name, which must be a plain file name). The transfer file travels in clear, so a secret is refused with the reason named: a name ending `.skey`, `.hwsfile` or `.mnemonics`, a cardano-cli text envelope of a signing key type, a hardware signing file, upstream's encrypted-key envelope, a bech32 private key (CIP-5 names such as `ed25519_sk`, `xprv`, `root_xsk`, `kes_sk`, `drep_xsk`, `cc_hot_sk`), a file that is only 64 or 128 hex characters, a JSON array or nested object holding a signing-key envelope, or a list of 12, 15, 18, 21 or 24 words in either case, numbered or not, separated by spaces, commas or line breaks; a leading byte order mark does not hide any of these ([Xcustody](../../spec/extensions/Xcustody.md) PRE-004; a guard against a slip, not a proof that a file is harmless). `extract` writes every attached file that was not extracted yet into `DIR`, by default the new subdirectory `extracted/` of the workspace. It never writes into the workspace directory itself (`--dir` naming it is refused), and writes only plain file names inside `DIR`: an entry whose name is a path (`../x`, an absolute path) is refused and listed, and makes the command fail. An existing file is kept (`skipped`) unless `--overwrite` is given. An extracted file is removed from the transfer file and the history records it.

### `offline witness add NAME [SLOT...]`, `list`, `sign [REQUEST] --key NAME`, `import [NAME...] [--overwrite]`

Carry missing signatures in the transfer file, in place of one witness file each. `NAME` is a pool whose registration waits for signatures (`pool register --allow-pending`) or a transaction built with `--collect NAME`.

`add` runs where the transaction is stored. It attaches a request for each open signature that no enrolled party is asked for, or for the `SLOT`s you name (an owner, the payer, `POOL.node`), to an existing transfer file (`offline new`). A request holds the whole unsigned transaction and no secret. Adding it again changes nothing. Needs: `transfer-file`, `clock`, `tx-id`, `genesis`, `tip`.

`list` shows each request with the key it asks for, the transaction id and a summary, both computed from the transaction, and its state: `open`, `signed` (the witness verifies with the key that is asked for) or `REFUSED` with the reason. It does not open the workspace and asks for no passphrase. Needs: `transfer-file`, `tx-view`, `tx-id`, `clock`.

`sign` is `pool witness sign` on a request in the transfer file: it prints the whole transaction with `BEFORE YOU SIGN`, asks (default No, no flag answers), and puts the witness in the place of the request. `REQUEST` can be left out when only one is open. The cold key signs only as `--key POOL.node`. Needs: those of `pool witness sign`, `transfer-file`.

`import` runs where the transaction is stored. Each signed request must be for the stored transaction, byte for byte, and its witness must verify with the key of the slot. What is taken in leaves the transfer file; what is refused stays, is listed with the reason, and makes the command fail after the others were taken in. A slot with another signature is replaced only with `--overwrite`. Needs: `transfer-file`, `clock`, `tx-id`, `tx-view`, `genesis`, `tip`.

The requests are attached files named `*.witness`, so `offline info` lists them, `offline extract` and upstream's `01_workOffline.sh extract` write them out, and `offline clear files` removes them. Two limits: preview and preprod have the same network id, so `sign` cannot tell a request of one from the other (`import` can); and which wallet the transaction spends from is not worked out. SPO-Xparty-IF-580 to INV-583.

### `offline clear transactions|history|files [--yes]`

Removes the queue, the history or the attached files and records that in the history. Clearing the queue or the files discards work that is stored nowhere else, so you are asked first (default No; `--yes` approves). Clearing the history is not asked.

## Native assets

### `policy new NAME [--lifetime SLOTS] [--hardware]`

`--hardware` makes the policy key on a hardware wallet (path `1855H/1815H/0H`) and asks the device for the policy id, which must equal the id computed from the script; see [Hardware wallets](#hardware-wallets).

Creates the minting policy `NAME` (upstream `10_genPolicy`, software keys): a payment-type key (signing key sealed in the workspace, never printed), the native script that requires its signature, and the policy id. `--lifetime SLOTS` makes the script expire that many slots after the current slot, which needs `genesis` and `tip` (offline: the clock); without it the policy never expires. The four artefacts are written together or not at all; an existing policy is refused. The output names the policy id, the key hash and the expiry. Needs: payment-keygen, policy-id.

### `asset mint POLICY.ASSET AMOUNT PAYER`, `asset burn POLICY.ASSET AMOUNT PAYER`

```
spo asset mint|burn POLICY.ASSET AMOUNT PAYER [--yes] [--message TEXT]... [--transfer-file PATH]
     [--offline] [genesis options] [--metadata-file FILE]... [--encrypt-messages] [--input TXHASH#IX]...
```

Mints or burns `AMOUNT` (a positive number) of the asset `ASSET` (letters and digits, or `{hex}`) under the stored policy `POLICY` (upstream `11a`, `11b`). `PAYER` names the stored address that pays the fee and receives the asset. The policy key and the payer's key sign. The use case refuses an expired policy, a policy id that does not match its script, and a burn of more than the inputs hold. Needs: those of `wallet send`, plus policy-id and clock. Confirmation, `--yes`, modes and output are those of `wallet send`.

The asset record `POLICY.ASSET` keeps the `minted` total. It is updated when the transaction is **confirmed in a block**, not when it is accepted (hazard H9): the update waits as a pending update under the transaction id (see [Pending records](#pending-records-and-spo-tx-settle)). In light and online mode the command waits for the confirmation by default and applies the update; `--no-wait`, a timeout or Ctrl-C leave it pending and `spo tx settle` applies it later. A mint or burn that is only queued (offline mode) changes no record either; the same update travels inside the queue entry of the transfer file. When `offline execute` submits the entry (on the online machine, which usually holds neither the policy key nor the record) it waits for the confirmation and records it in the file's history; carry the file back and run `asset settle` on the machine that holds the record. This is the air-gap flow of a mint:

1. offline: `policy new p`, then `asset mint p.tok 100 PAYER` (the transaction is queued);
2. carry the transfer file to the online machine and run `offline execute` (it waits for the confirmation and records it; with `--no-wait`, run `spo tx settle` there later);
3. carry the file back and run `asset settle`: the record shows the minted amount, once.

Upstream writes the record when it queues or sends the transaction; the port writes it when the transaction is confirmed. The final record is the same. Show the record with `asset show`.

### `asset settle`

```
spo asset settle [--dry-run] [--discard-unmatched] [--accept-submitted] [--transfer-file PATH]
```

Reads the history of the transfer file that came back from the online machine and applies, to the records of this workspace (asset records and pool descriptors: the one code path serves every kind of pending update; the name is from the first version), each pending update of a queued transaction that the history records as **confirmed** in a block. Each is applied exactly once: the pending update is removed in the same commit, so a second run changes nothing and says so. A transaction recorded as submitted but not as confirmed is reported as waiting, and its update is kept: an accepted submit is not a transaction in a block. `--accept-submitted` applies it anyway, on the submit alone (use it only when you know the transaction landed; the output says each such update was applied on the submit alone). A transaction the history records as expired has its update discarded with a notice, never applied, and only when the validity bound stored with the local pending update is set and equals the bound the queued entry carried; the notice says the discard rests on the online machine's report, which this machine cannot check. **What this machine trusts:** the transfer file is not authenticated (SPO-Ptransfer-SEC-002; concern E7), so a confirmation or expiry entry in it is a claim. It can cause only the locally stored update of a transaction this workspace queued to be applied or discarded, never a different amount and never an unknown transaction. An outcome for a transaction that is still in the queue or that the file does not record as submitted, and an expiry whose bound does not match, is reported as inconsistent, kept, and exits `1`. An update whose transaction is still queued is reported as waiting. An update the file knows nothing about (neither queued nor submitted) is reported as unmatched and kept, because the file may simply be the wrong one; if its transaction was removed with `offline clear transactions`, `--discard-unmatched` drops the update, which is never applied. `--dry-run` prints what would be applied or discarded and changes nothing. The output names each transaction id. Needs: transfer-file, clock. Opens the workspace; needs no chain and no provider.

### `asset show POLICY.ASSET`

Prints the asset record (a JSON document: `minted`, the identifying fields, `lastAction`, the `meta*` keys an operator edits). It holds no secret. Before anything was submitted it says there is no record yet. Opens the workspace; needs no chain.

### `asset meta generate POLICY.ASSET`, `asset meta check POLICY.ASSET|SUBJECT`

```
spo asset meta generate POLICY.ASSET [--set FIELD=VALUE]... [--out FILE]
spo asset meta check POLICY.ASSET|SUBJECT
```

The token registry (CIP-26) lists a token's name, description, ticker, decimals, URL and logo, each signed by the minting policy's key. `generate` is upstream `12a_genAssetMeta` with the external `token-metadata-creator` replaced by a native signer (`domain/tokenmeta`, signed through `RegistrySigner`); `check` is `12b_checkAssetMetaServer`.

**`generate`.** The first run only creates the asset record `POLICY.ASSET` and lists the fields to fill in: `metaName`, `metaDescription`, `metaDecimals`, `metaTicker`, `metaUrl` and `metaLogoPNG` (the path of a PNG of at most 64 KB, relative to the workspace directory unless absolute). A sealed workspace has no editor, so `--set FIELD=VALUE` (repeatable; only those six fields) sets them: it creates the record first when there is none, sets the fields, then signs in the same run. The second run signs with the policy key held in the workspace, stores `<subject>.json` (public data) and prints the subject, the sequence number (the record's plus one) and where the entry is. The entry is built and signed before anything is written; a field the use case rejects (a description of 0 characters, a logo over the limit or not a PNG) leaves the record as it was. `--out FILE` also writes the public entry to a new file (never over an existing one, checked before anything is signed) for the pull request to the registry; without it, running again signs the next sequence number, so keep the file. A policy whose key is on a hardware wallet is refused by the signing plan before the store is read or written: no device signs registry entries. Needs: `signers`, `registry-signing`, `clock`, `logo-file` (all local, so any mode). No chain.

**`check`.** Asks the registry for the entry of the subject and compares it with the record. The output names the registry host, the subject and the record's sequence, then `Status`: `published` (the registry serves the record's sequence number), `behind` (it serves an older one: the pull request is not merged), `ahead`, `not compared` (a subject was given, or the record has no entry yet) or `not found`. `not found` is a normal result and exits 0. Then `Verify`: `OK` when every property has a valid signature and the entry's policy hashes to the subject's policy id and is satisfied by the signers; `FAILED` (with the properties and the reason) is an error and exits 1. Then each property with the registry's value and `record matches`, `record differs: VALUE` or `record not compared`; the logo is compared byte for byte with the file the record names, and shown as its size. Text from the registry is not trusted: control characters are replaced and long values cut. A registry that cannot be reached, or answers something that is not an entry, is an error and never "not found". The registry's logo is not written anywhere. Needs: `token-registry` (light mode with a server: mainnet has the public one; set `[registry] url` for a test network; offline it is absent with the reason).

## Calidus pool key and Catalyst registration

Both register a key by a signed metadata record and neither submits anything: the registration is stored in the workspace (as `NAME_yymmddHHMMSS.calidus-registration.json` or `NAME_yymmddHHMMSS.vote-registration.cbor`) and put on the chain by an ordinary payment that carries it, `spo wallet send PAYER PAYER MIN --metadata-record NAME.…`, upstream's `01_sendLovelaces <wallet> <wallet> min <file>`. No command writes the record to a file. Signing goes through the signing plan (ADR 0008): the vault signer signs CIP-88 and CIP-36 registrations (capability `registration-signing`), and a pool cold key (Ledger or Keystone) or a stake key (Ledger) held on a hardware wallet signs on the device when the profile of the device says so, and is otherwise refused before anything is built (see each command). No command prints a signing key or a recovery phrase except as stated for `catalyst key qrcode`, whose output is as secret as the key.

### `pool calidus new NAME [--mnemonic-in-fd N] [--account N] [--index N]`

Derives the Calidus key (CIP-151) along `1852H/1815H/ACCOUNTH/0/INDEX` (default `0/0`) from a 24-word phrase and stores `NAME.calidus.vkey`, `.skey`, `.mnemonics` and `.id` together or not at all; existing ones are refused. `--mnemonic-in-fd N` reads the phrase from descriptor `N`; without it a fresh phrase is generated and stored sealed, never shown (there is no random-seed path, as upstream has none). Prints the Calidus id and the public key. Needs: `calidus-keygen`, and `mnemonic-generation` without `--mnemonic-in-fd`.

### `pool calidus register-metadata CALIDUS POOL [--nonce N] [--yes]`

Builds the CIP-88 version 2 registration of the Calidus key `CALIDUS` for `POOL` and signs it with the pool's cold key (upstream `15 genmeta`). Prints the Calidus id, the pool id, the nonce and the stored record's name, and the exact follow-up `spo wallet send <payer> <payer> MIN --metadata-record NAME`. `--nonce` defaults to the current slot of the work mode; where the mode has none (offline without genesis) on a testnet the command asks for `--nonce`. The command has no `--submit-with`: the follow-up is printed, not run. Needs: signers, `registration-signing`, clock.

A pool cold key on a hardware wallet (a `.node.hwsfile` beside or instead of the `.node.skey`; the hardware file wins, as upstream) signs on the device: on a Ledger or a Keystone only, a Trezor is refused before the tool is called. The device signs a CIP-8 message over the blake2b-256 of the payload (`cardano-hw-cli message sign --message-hex HASH --signing-path-hwsfile FILE --out-file FILE`, no `--hashed`). Before it is asked the command prints the pool id, the Calidus id, the nonce and the blake2b-224 hash the device displays, and asks whether to continue; `--yes` answers it, and without a terminal or `--yes` the command stops before the device is contacted (upstream's default for this question is yes; here it is no, because there is no device-side default to lean on). The device's answer is checked before anything is stored: the signed payload must be exactly this hash, the protected header must name the pool id, the COSE key must be the cold key of the signing file and hash to the pool id, and the signature must verify. A failed check stores nothing and fails the command (upstream exits 0 on some of them). The device path has run only against the stand-in tool: checklist items 14 and 15 in [the device checklist](../development/hardware-device-checklist.md).

### `pool calidus status CALIDUS-ID|KEY|POOL|NAME|all`

Lists the Calidus keys registered on chain for a pool, a Calidus id or key (upstream `15 query`), oldest first, each with the pool id, Calidus id, public key, registration time, nonce, epoch and transaction. The subject is classified in upstream's order: a Calidus id, a stored `NAME.calidus.id`, 64 hex digits, a stored `NAME.calidus.vkey`, a pool id, a stored `NAME.pool.id`, a stored `NAME.node.vkey`, or the word `all`. Light mode only: Koios `GET /pool_calidus_keys?pool_status=eq.registered&order=block_time.asc` plus one equality filter (`calidus_id_bech32`, `calidus_pub_key` or `pool_id_bech32`); a retired pool's key is not listed. No entry is an empty answer, not an error. **The shape of the Koios answer is taken from its documentation, not from a recorded response**: the adapter's test data is written by hand (`spo/internal/adapters/koios/testdata/pool_calidus_keys_documented.json`) and a live answer has not been compared with it. A full page of 1000 rows is refused as possibly truncated: name a subject. Offline the capability `calidus-registrations` is absent and the command says so.

### `pool calidus sign CALIDUS TEXT`

Signs `TEXT` with the Calidus signing key `CALIDUS` from the workspace and prints the Calidus id, the public key and the signature in hex (upstream `15 sign`). The signature is a plain Ed25519 signature over the bytes of the text, not a CIP-8 message. Nothing is written. A failed signature is an error (upstream exits 0). There is no hardware variant. `TEXT` must be valid UTF-8, and must not be, or start like, the signing input of a relay statement (a COSE `Sig_structure`, or text that starts with `spo-` or `spo/`): a Calidus key made from a mnemonic is also that mnemonic's payment key 0/0, so a raw signature over such bytes could be passed off as a relay binding. The command refuses these before it unlocks the workspace (`SPO-Xidentity-SEC-008`). Needs: signers, `registration-signing`.

`pool calidus new` takes `--hardware` only to say no: a Calidus key cannot be made on a device, because upstream suspends it until CIP-151 has a dedicated derivation path (`SPO-15-PRE-002`). The command refuses before anything is read; no table row grants a Calidus key on any device.

### `catalyst key new NAME [--mnemonic-in-fd N] [--account N] [--index N]`

Derives the voting key (CIP-36) along `1694H/1815H/ACCOUNTH/0/INDEX` and stores `NAME.voting.vkey`, `.skey`, `.pkey` and `.mnemonics`. The phrase is read or generated as for `pool calidus new`. Prints the public key (`cvote_vk`). Needs: `voting-keygen`, and `mnemonic-generation` without `--mnemonic-in-fd`.

`--hardware` makes the key on a Ledger at the same path (`cardano-hw-cli address key-gen`) and stores only `NAME.voting.vkey` and `NAME.voting.hwsfile`: no signing key, no `.pkey`, no phrase (`SPO-09a-OUT-004`, `SPO-09a-OUT-009`), and no QR code. Keystone and Trezor are refused before the device is contacted: the specs name only the Ledger for it. Needs: `hardware-wallet`.

### `catalyst key qrcode NAME [--pin-fd N] [--yes]`

Shows the QR code of the voting signing key `NAME` for the Catalyst mobile app (upstream `09a qrcode`), natively: no `catalyst-toolbox`. The key's 64-byte extended secret is encrypted with a four-digit PIN (the digits as the bytes 0 to 9, PBKDF2-HMAC-SHA512 with 12983 iterations, ChaCha20-Poly1305; version byte, 16-byte salt, 12-byte nonce, ciphertext, 16-byte tag, written as 218 lower-case hex characters) and drawn at error-correction level H.

**The code is drawn on the terminal and written to no file.** The release has no PNG writer: four digits are 10,000 guesses, so a file holding the payload is a key at rest that is effectively unencrypted, which the owner's rule does not allow ([Xcustody](../../spec/extensions/Xcustody.md) INV-001, IF-004). There is no `--out` and no `--show`; the terminal display is the only mode, and a script that passed `--out FILE` or `--show` now fails with an unknown flag. Standard output must be a terminal: a pipe or a redirect is refused before anything is asked, and so is `--yes` there. The command then states that anyone who photographs, records or shares the screen can recover the key with at most 10,000 guesses, and asks for confirmation (default no; `--yes` answers it, on a terminal only). The PIN comes from a prompt or from descriptor `N`; it is never an argument and never printed. A missing key, a hardware voting key and a PIN that is not four digits are refused before anything is drawn. The display is recorded in the workspace audit log (operation `catalyst-qr-display`, the key's name, no key material) before the payload is built, and is not made when the record cannot be written. The code is drawn on the terminal's alternate screen, and the screen is cleared when you press Enter, so it is not left in the scrollback; a terminal log, a recording or a shared screen can still hold it. The TUI wipes a command's output when its run view is left. Needs: `voting-key-qr`.

The format is implemented from the public source of the Catalyst toolbox (`cardano-foundation/catalyst-toolbox` at commit `b9910d772186dddd3593dd8b315ed38e6d7f4d15`, `src/kedqr/payload.rs`, `src/bin/cli/kedqr/mod.rs`, `doc/private-key-and-qr-code.md`; `input-output-hk/chain-wallet-libs` at `b46e4740823719c83af688e6e7c031a792978c03`, `symmetric-cipher/src/lib.rs`). **A QR code made here has not been scanned by the mobile app.** The toolbox publishes no known-answer vector (its tests use random salts), so the tests check the key derivation and the encryption against values computed independently with Python's `hashlib.pbkdf2_hmac` and PyCryptodome's ChaCha20-Poly1305, and the encoding by a round trip. Scan a code for a throw-away key before relying on the command. Four digits give no protection against an offline guess: the drawing is exactly as sensitive as the key.

### `catalyst register STAKE REWARDS --vote-key NAME[:WEIGHT]... [--nonce N] [--purpose N]`

Delegates the voting power of the stake account `STAKE` to the voting keys and signs the CIP-36 registration with its stake key (upstream `09a genmeta`). A `--vote-key` is the name of a stored voting key, a public key in hex or a `cvote_vk` text; `WEIGHT` defaults to 1; repeat the flag for several. `REWARDS` is a stored address name, a payment address of the network or an [ADA Handle](#ada-handles). A handle is resolved once, now: the registration keeps the address if the handle moves later, and the output says so. `--nonce` defaults to the current slot as above; `--purpose` to 0 (Catalyst). Prints the nonce, the keys with their weights, the rewards address, the stored record's name and the follow-up send command. Needs: signers, `registration-signing`, clock.

A stake key on a Ledger (`.staking.hwsfile`) signs on the device with `cardano-hw-cli vote registration-metadata`; Keystone and Trezor are refused before the tool is called. When `REWARDS` names the payment key of the same wallet (`WALLET.payment`) and its hardware signing file exists, that file is passed as `--payment-address-signing-key-hwsfile` after the adapter has checked that it is the payment credential of the rewards address (`SPO-09a-INV-004`); with any other rewards address it is not passed. The voting keys are public keys and never decide the signer. The device's metadata is checked against the registration asked for (every field, the stake key's signature) before it is stored. The Ledger app must meet the session minimum; the 6.0.3 minimum the upstream script sets for this call is not applied (the session minimum, `[hardware] min_ledger`, always is), see checklist item 17.

## Moving between the upstream layout and the sealed workspace

### `workspace import [DIR]...`

```
spo workspace import [DIR]... [--depth N] [--only KIND:NAME[@DIR]]... [--rename KIND:NAME[@DIR]=NEW]... [--all]
                     [--dry-run] [--format table|json] [--manifest FILE | --print-manifest | --manifest-out FILE]
                     [--owner NAME]... [--password-fd N] [--defer-encrypted] [--overwrite]
```

Reads the folders (upstream-layout directories; they are opened read-only and never changed, and a symbolic link is never followed) and stores what they hold in the sealed workspace, owner by owner. Each signing key is checked against its verification key, and each address against its keys (`verification-key-derivation`, `address-inspection`). In the plain form an owner is imported whole or not at all, in one atomic update of the workspace of its own (per owner); the selective form stores every planned owner in one update, all or none, and refuses the whole run if the write fails or the workspace changed after the run read it. Files that are not artefacts of the catalogue are listed as `ignored`. The folders are only read; an `.spo-workspace-audit.json` that an earlier version left in one is listed as ignored. The behaviour beyond a single folder is specified in [Xmulti](../../spec/extensions/Xmulti.md).

The folders are your own. **The public stake key of a co-owner does not belong in them**: an import does not ask whose key it is. Take it in with [`stake import-key`](#stake-export-key-stake-import-key), which asks for four groups that the co-owner reads to you. A `<name>.staking.vkey` with neither a signing key nor a hardware signing file beside it is imported with a warning that names the file (SPO-Xmulti-SEC-005).

One folder with no option (the plain form; `--owner NAME` keeps it) imports everything in it, every artefact and every descriptor exactly as before: byte for byte, with no examination. A descriptor that a selective import would have refused or rewritten (a path that resolves to nothing, an open `regWitness` whose names differ, a `poolName` that is not the file's) is stored as it is and its row carries a note saying so. Several folders, or `--depth N` (sub-folders to N levels, at most 4; at most 200 directories and 20000 files in all), import only what is selected: `--only KIND:NAME` (KIND is `pool`, `wallet` or `other`; add `@DIR` when two folders hold the same name; `--owner NAME` is the old spelling) or `--all`. A selector that matches nothing, or owners in several folders, is refused. `--rename KIND:NAME[@DIR]=NEW` stores a selected owner and all its artefacts under another name. Two selected owners that would get one name are refused before anything is written, naming both and their folders; names that differ only by case (`Owner`, `owner`) are one name, within a run and against the workspace. A rename to the name of an owner that was found and is not selected is refused before anything is written (a pool that names that owner would be bound to the renamed owner's keys); a rename to a name another selected owner gives up in the same run (a swap, a chain) is fine. A rename to a name the workspace already holds as an owner of any kind is refused unless `--overwrite`. An owner with an artefact the workspace already holds under its stored name is refused as before unless `--overwrite`; when its stored name is an owner the workspace already holds (any artefact of any kind under that name), the owner that results is the workspace's artefacts together with the incoming ones (nothing is deleted; with `--overwrite` the incoming one replaces an artefact of the same reference), and that result is checked as a whole whether or not `--overwrite` is given: the same owner kind, every key pair, every address and certificate against the keys of the result, every operational certificate naming the result's cold key and the KES key of its number, the issue and KES counters, and a payment key with a stake key only when a base address ties them or they came together. Anything that cannot be shown (a key kept encrypted, a hardware signing file without a stored verification key, an unknown kind) refuses the owner. **A merge into an existing workspace owner is accepted only when the result is provably one owner; otherwise import under a new name.** The merge also needs an identity anchor: a verification key (or hardware public key) that both sides have and that is the same, or an artefact of one side that names a key of the other (an issue counter or operational certificate for the cold key, a certificate or address for the stake or payment key); an unrelated source owner of the same name is refused ("nothing shows that the source owner and the workspace owner of this name are the same"). Every pool record that carries the pool id (`poolID`, `poolIDbech`, the id files, the operator in a registration or retirement certificate) must be the id of the result's cold key. A coherent addition (the next KES key and operational certificate of the same cold key, the same owner again) succeeds and its row lists what was verified and added. With `--overwrite` the artefact rows say which existing artefacts are replaced (would be, in a dry run). A pool is imported only if every wallet it names (`ownerName`, `poolOwner`, `poolRewards`, the names inside `regWitness`) is imported in the same run or is already in the workspace with the same keys: a wallet the run refuses, for any reason, refuses the pools that name it (the pool row names the wallet and its reason), wallets are written before the pools that name them, all in one update (the whole run is stored, or nothing is: a failed write, or a workspace that changed after the run read it, refuses every planned owner with the plan rows still shown). A descriptor name that no source owner has is not satisfied by another owner renamed to it. After the plan and before any write every stored pool is checked again against the planned end state, by keys: each name its descriptor carries (`ownerName`, `poolOwner`, `poolRewards`, the names inside `regWitness`) must be a wallet with a stake verification key, and the very keys of the source owner the layout names (stake, and payment where both have one); a name with no source owner must be the workspace's own wallet and carries the note. The names are read from the final descriptor with the accessors the pool commands use, and the check covers every pool that will be in the workspace and names an owner this run stores: a run that would change the stake or payment key of a workspace wallet that a workspace pool (not in the run) names is refused for that wallet, naming the pools. A descriptor with a key that occurs twice in one object, or twice apart from case, is refused in the selective form, naming the keys. A name that matches an owner of the sources or of the workspace only apart from case is refused as ambiguous, naming both spellings. A pool whose witness transfer files (`<pool>_<owner>_<id>.witness`) name an owner that this run stores under another name is refused. In the plain form `--overwrite` also prints the "replaces" notes and a note when an incoming cold key replaces those of a pool with another cold key; it refuses nothing new. The workspace is read once before the first write; the dry run and the real run share one plan, so the dry run says what the real run does.

**Limits of the selective import.** Owners beyond the given folders and depth are treated as workspace-only (with a note). Pool records and role keys are tied to an owner only through the checks above (key bytes, the cold key a counter or operational certificate names, the key hash in a certificate or address, the pool id, the names in the descriptor); a record that carries none of these is tied only by its file name. The recheck at the write covers what the run read, wrote or probed.

**Pool descriptors.** A descriptor kept apart from its wallets names them by a relative path (`"ownerName": "../wallets/owner"`). Each reference is resolved against the descriptor's own folder, lexically and among the owners found (`\` is a separator; an absolute path, a drive letter or a `..` that leaves every given folder is refused). The stored descriptor carries the flat stored name of the owner when it is selected. A bare name (`"ownerName": "owner"`) is looked up in the descriptor's own folder first; upstream resolves it against the directory the script ran in, which an import does not know, so when it is not there and exactly one owner of that name was found in the other folders of the run, it resolves to that owner (which must be selected; a rename reaches the descriptor; a note says where it was found), and several such owners refuse the pool as ambiguous, naming the folders (write the reference as a relative path, or leave the other folders out). An owner that was found and not selected is accepted only when the workspace holds a wallet of that name whose stake verification key (and payment verification key, where either has one) is byte-equal to the source owner's; with other keys the pool is refused, naming both. A name found in no source that the workspace holds as a wallet is accepted, and the descriptor row notes which workspace wallet it was bound to, with its stake key hash. The note says that no wallet of that name was found within the given folders and depth; a wallet below `--depth` cannot be known. Anything else that is not selected, or nothing, refuses the pool; the message names what to add. A leading UTF-8 byte order mark on a descriptor is kept. Every field of `<pool>.pool.json` that holds a path or a derived name is examined:

| Field | Decision |
| --- | --- |
| `poolName` | rewritten to the stored pool name when it differs (path prefix, another name, a rename) |
| `poolOwner[].ownerName`, legacy string `poolOwner`, `poolRewards` | resolved; rewritten to the owner's stored name; pool refused when unresolvable, absolute, escaping or naming an unselected owner |
| `regCertFile`, `deregCertFile` | must name `<pool>.pool.cert` / `<pool>.pool.dereg-cert` (with or without a folder); rewritten to the stored pool name, the certificate artefact is stored under it; any other value refuses the pool; a certificate named and absent is not imported and the table says so |
| `regWitness` (open multi-witness registration) | carried untouched only when no name in it (pool, owners, paying wallet) changes, each name resolved like a bare name above; otherwise the pool is refused |
| `regProtectionKey` | not a path; left alone, with the existing warning |
| `poolMeta*`, `poolExtendedMetaUrl`, `poolRelays`, pool id, hash and registration state fields | not paths; left alone |
| any other top-level string with `/` or `\` and no `://` | left alone, noted |

A descriptor that needs no rewrite is stored byte for byte; one that does has only the changed string values replaced, so field order, spacing and every other value stay as they were. Every rewrite (pool, field, old value, new value) is listed in the result.

`--dry-run` reads and checks everything, writes nothing, prints the plan and exits `1` when any selected owner would not be imported (`--format json` prints the plan for a program: owners with kind, folder, stored name, status, reason, artefacts and rewrites; it is what the TUI reads). `--manifest FILE` takes folders, depth and selection from a TOML file instead of flags (`sources`, `depth`, `all`, `only`, `rename`; the last two hold the strings the flags take; a relative folder is relative to the manifest; any other key, or two strings of an array with no comma between them, is refused; `#` comments may stand after a value or inside an array) and is refused together with folders, `--depth`, `--only`, `--rename`, `--all` or `--owner`. `--print-manifest` prints the manifest the flags stand for and `--manifest-out FILE` writes it to a new file (never replacing one); neither imports. A manifest read back and printed is the same text.

A key that upstream encrypted needs its password: `--password-fd N`, else a prompt without echo when a selected owner holds such a key. That needs `key-encryption` (gpg); without it the command names the missing tool and says gpg is needed only for upstream's encrypted keys. `--defer-encrypted` imports no such key file: each is listed as left in the source, its owner is not imported, and no password or gpg is needed. `--keep-encrypted` was removed and is refused with a message that names `--defer-encrypted`; no import creates a record in upstream's encrypted form any more. Existing artefacts are kept and their owner refused unless `--overwrite`.

The result is a table; the folder and stored-name columns and the rewrite list are part of it:

```
OWNER   KIND   FOLDER        STORED AS  ARTEFACT          STATUS  REASON
mypool  pool   /src/pool     q          mypool.pool.json  done
owner   wallet /src/wallets  boss       owner.addr.skey   done

descriptor rewrites (pool, field, old -> new):
  q: poolOwner[0].ownerName: "../wallets/owner" -> "boss"
```

It holds owners, folders, artefact names, statuses and reasons, never key material; names and paths taken from a source are printed through the text-safe writer. The exit status is `1` when any owner was not imported.

### `workspace export DIR`

```
spo workspace export DIR (--password-fd N | --generate-password [--password-out-fd N]) [--owner NAME]... [--overwrite] [--reason TEXT]
```

Writes the pools and wallets of the sealed workspace into `DIR` in the upstream layout, with the same names and modes the upstream scripts expect. `DIR` must be new or empty (`--overwrite` allows a directory that is not). Every signing key is encrypted in upstream's gpg form (needs `key-encryption`) and is checked to decrypt again before it is written. The gpg parameters are pinned: `--cipher-algo AES256 --s2k-mode 3 --s2k-digest-algo SHA512 --s2k-count 65011712 --force-mdc`, so the message is a symmetric session key packet with an iterated-and-salted S2K and an integrity-protected data packet, and the destination refuses an envelope whose OpenPGP packets are anything else. The password is read from `--password-fd N`, and must be strong in upstream's sense and **at least 20 characters** long; or `--generate-password` draws 160 random bits and writes them as eight hyphen-separated base32 groups (for example `abcd-EFGH-...`, 39 characters), uses them, and shows the password once on the terminal (standard output must be a terminal) or writes it to a pipe or socket on `--password-out-fd N` (any other descriptor is refused before a key is read or a file written; see [Xcustody](../../spec/extensions/Xcustody.md) OUT-005). The password is delivered **before** any file is written, so a failed delivery leaves no encrypted file whose password is lost. `--password-fd` and `--generate-password` are mutually exclusive; the password is not stored anywhere. There is no option to write a key in clear. Mnemonics, the Catalyst QR code, keys kept in upstream's encrypted form and this program's own records are never written; the table lists each skipped artefact with the reason, and a kept key names `key convert`.

The audit record is written to the workspace (operation, owners, count of keys written, `--reason`) **before** any key is written; if it cannot be made, nothing is exported. `store verify` covers it like any other change. The output is the table of `import`, with `encrypted` for each signing key, and the exit status is `1` when any owner was not exported. A refused or failed export leaves no empty directory behind. The destination refuses any secret that is not an encrypted signing key envelope ([Xcustody](../../spec/extensions/Xcustody.md) INV-001, OUT-003).

**An export is a transport form.** gpg's iterated-and-salted S2K is not memory-hard, so the export is weaker against offline guessing than the sealed workspace, whose passphrase goes through Argon2id. That is why the password must be long, why `--generate-password` exists, and why the directory and the password are to be deleted once the keys have been used. Keep the files only as long as the move takes. To give a block producer its hot keys, see [Deliver keys to a block producer](../how-to/deliver-keys-to-a-block-producer.md).

### `key convert KEY`

```
spo key convert KEY [--password-fd N]
```

Turns a key that an import of an older release (`--keep-encrypted`, removed) stored in upstream's password-encrypted form into an ordinary sealed signing key. `KEY` is the key file's stem with or without `.skey` (`mypool.node`, `mywallet.payment.skey`). The upstream password is read from `--password-fd N`, else asked for without echo. The key is decrypted in protected memory only, checked against the verification key in the workspace (import the `.vkey` file too; a key with no verification key here is refused), and stored sealed while the kept record is removed, in one transaction: both happen or neither. The key is never written in clear. A wrong password changes nothing and is not retried. A KES or VRF key is checked in its exact form (the Sum6 root verification key of the KES key, the public half of the VRF seed) against the verification key of its number; a BLS key has no verification key this program can derive and is refused, so a kept-encrypted one cannot be converted: import it again from its directory with `workspace import --password-fd N` (without `--keep-encrypted`), which decrypts and seals it. There is no in-place `key protect` or `key unprotect` on a plain directory any more: a plain directory is not a workspace. To encrypt or decrypt a key file that lives in an upstream-layout directory, use the upstream script `01_protectKey.sh`, which does that job. Needs: key-encryption (gpg), verification-key-derivation.

### `node export`

```
spo node export POOL --recipient FILE --out DIR [--kes N] [--no-tpm-identity] [--reason TEXT]
```

Reads the pool's KES signing key, VRF signing key and operational certificate from the sealed workspace and writes only `age` ciphertext into `DIR` (new or empty): `kes.skey.age`, `vrf.skey.age` and `node.cert.age`, each sealed to the one X25519 public key in `FILE` (one `age1...` line, comments allowed; a secret key, several recipients or none are refused before the workspace is opened), mode 0600, created exclusively. No plaintext leaves the command (SPO-Xcustody-OUT-006).

Before anything is sealed (SPO-Xcustody-PRE-007 to PRE-010): the role history of the KES key and of the VRF key must contain `kes` and `vrf` respectively and no cold role, and a missing or unreadable history is refused; the certificate of the KES number must name that KES key, be signed by the pool's own cold key and be the newest the issue counter has made (PRE-016), and the Ed25519 identities of the VRF public key and the KES leaf must carry no other role (PRE-017); the verification key derived from each signing key (the Sum6 root key for KES, the public half of the seed for VRF) must be the stored one; and each file must be of its exact form (envelope type and members, a `cborHex` of exactly 608 or 64 bytes, a certificate of the exact structure). `--kes N` names the KES key; by default it is the newest one that has a certificate. The delivery is recorded in the audit log (operation `node-export`, the pool, the KES number, an identifier of the recipient, the file names and the TPM statement) before any file is given its name (written under temporary names, recorded, renamed). `--no-tpm-identity` records that the producer's identity is not a TPM-bound credential; without it the report says the command cannot see the host. A refusal creates no directory, no file and no audit event. Needs the sealed workspace and the capabilities of a normal session; no `--upstream-layout`.

### `node-keys deliver`

```
spo node-keys deliver --from DIR --to DIR
```

The block producer's start-up helper, and the only writer of a signing key in clear. It cannot open a workspace: its package imports no sealed store, slot code or factor source (SPO-Xcustody-INV-007). It stands apart from the commands of `spo`: `node-keys` must be the **first** argument, `spo` then runs the helper before it reads any configuration and nothing else (SPO-Xcustody-INV-621), and no global flag (`-C`, `--store`, ...) applies. Of the environment it uses `CREDENTIALS_DIRECTORY` and drops the rest (SPO-Xcustody-SEC-622). It reads the producer's age identity from the systemd credential `spo-node-age-identity` in `$CREDENTIALS_DIRECTORY`, decrypts the three files of `--from`, checks each by its kind and the KES key against the certificate, and writes `kes.skey`, `vrf.skey` and `node.cert` into `--to`: an existing directory on `ramfs` owned by the user it runs as (never root), mode 0400, created with `openat(O_CREAT|O_EXCL|O_NOFOLLOW)` relative to the checked directory descriptor, never replacing a file (SPO-Xcustody-PRE-012 to PRE-014, MODE-001, MODE-002, PR-002). A disk file system is refused, and so is a `tmpfs` whose mount has no `noswap` (checked in `/proc/self/mountinfo`); the same rule applies to the credentials directory. Each file carries a header (pool id, KES number, certificate counter); a mixed set is refused (SPO-Xcustody-PRE-015, OUT-008). It prints the three paths and asks nothing. How to set it up: [Deliver keys to a block producer](../how-to/deliver-keys-to-a-block-producer.md).

## Multi-party signing

Several people sign one transaction, a pool registration with more than one owner being the reference case, without passing unauthenticated files around. The design is [ADR 0005](../explanation/adr/0005-party-envelope-and-signing-policy.md); the requirement ids (`SPO-Xparty-*`) are in [spec/extensions/Xparty.md](../../spec/extensions/Xparty.md). Everything here needs a **sealed workspace** (a plain directory is not one) and the capability `multi-party-signing`.

**Terms.** A *party* is one enrolled machine with its own sealed workspace. The *coordinator* builds the transaction and collects the signatures; a *signer* is asked for one; one machine can be both. Every message between two machines is an *envelope*: encrypted to its recipient with `age` and signed by its sender with Ed25519, so a carried file and a message over tailcat go through the same checks. A party's identity is two key pairs in the sealed store; its *fingerprint* is eight groups of four base32 characters (160 bits).

### Mail: session, inbox, outbox, messages

Two devices that enrolled each other and exchanged link cards talk directly, with no server between them. The requirements are in [Xmail](../../spec/extensions/Xmail.md); the steps are in [Collaborate with a peer](../how-to/collaborate-with-a-peer.md).

| Command | What it does |
| --- | --- |
| `session [--own-snapshot FILE]` | Connects to your peers and stays until Ctrl-C: shows who is online, delivers the outbox, receives into the inbox, prints messages as they arrive. It never approves or signs. `--own-snapshot` is this signer's own view of the chain, as for `party review`; without one, and outside light mode, a signing request that arrives is refused. |
| `serve [--own-snapshot FILE]` | The same with nobody at the keyboard ([Run as a service](../how-to/run-as-a-service.md)). Prints no text of a message. There is no unattended unlock. |
| `message NAME [TEXT]... [--file FILE] [--days N]` | Queues a text message, up to 4096 bytes, signed and sealed to `NAME`. It waits at most `N` days (1 to 30, default 30). |
| `inbox`, `inbox list [--unread]` | What waits for your decision, each with its command, then what arrived; `*` marks what is unread. |
| `inbox read ID [--keep-unread]` | One entry in full. A peer's text is shown behind a bar, with anything a terminal would act on as an escape. `ID` is at least 4 of its digits. |
| `inbox delete ID...` | Removes entries. What they are about stays. |
| `inbox import FILE\|DIR... [--as coordinator\|signer]` | Reads envelopes from files. |
| `outbox`, `outbox list [--waiting]` | Every item you sent with its status, and the remaining time of what waits. Done items stay listed for 30 days. |
| `outbox retry [ID]` | With `ID`: an item that was written to a file, or sent without an acknowledgement, waits again. Without: offers again what a transport refused. |
| `outbox remove ID [--yes]` | Takes an item out, after it says what the peer may have already. What waits is not sent any more; a signing request ends for the signer too, with a notice if it may have arrived; an answer of yours can be taken back only before it leaves, and its request waits for you again. A done item only loses its line. Notices that a request ended and identity announcements stay. |
| `outbox export DIR [--yes] [--resend-rotation]` | Writes what waits as files. |

`session` and `serve` need an identity with a tailcat node key and are not available in offline mode. One of them runs per workspace. Every other command works beside it, and what it queues goes out within seconds. With a workspace in a bucket that holds for every computer, and one session runs over all of them; before it takes its place, a session tries whether the bucket honours conditional writes, and refuses one that does not or a credential that may not write there. A peer that sends more than its share (256 envelopes at once, 32 that change nothing) is declined for a while; its device keeps them, and the session says so once.

**What the status says.** `delivered to bob's device at T` appears only after bob's device acknowledged the item. `waiting: bob has not been online since T` and the other sentences are listed in SPO-Xmail-OUT-001. `waiting: held by hank's device for bob since T; no word yet that bob has it` means that a holder peer has a copy (see [Holder peers](#holder-peers)); it is not delivered. A signing request waits at most 7 days and never past its transaction's own end. An expired item is not sent and stays listed as expired.

### Holder peers

A third party of the group can keep the sealed mail between two others and hand it over when the one who was away comes online. It is off until all three operators agree, each on their own device and in any order. The design is [ADR 0017](../explanation/adr/0017-holder-peers.md), the requirements SPO-Xmail-IF-040 to IF-044 and IF-064.

| Command | What it does |
| --- | --- |
| `party hold allow HOLDER --for NAME [--yes]` | One of the two: `HOLDER` may keep the mail between you and `NAME`, in both directions. Says what `HOLDER` learns, then asks. |
| `party hold allow HOLDER --for-all [--yes]` | The same for every party enrolled now. Lists each pair that `HOLDER` will learn of, then asks. A party enrolled later is not included. |
| `party hold deny HOLDER --for NAME` or `--for-all` | Takes that back. Your device gives `HOLDER` nothing and takes nothing from it for that pair any more. Its device is asked to delete what it has; that it does cannot be checked. |
| `party hold offer NAME NAME` | The holder: this device keeps the mail between the two. |
| `party hold withdraw NAME NAME` | Ends that, and deletes what is held between them. |
| `party hold list` | The holders you allowed and whether each has said that it holds; the pairs you hold for and who has not allowed it yet; each envelope held now. |

The work is done by `session` and `serve`. An item goes to a holder once its recipient has not been connected for 15 seconds. It stays in the sender's outbox too, and still goes directly when the two meet; the recipient has it once in any case. A holder keeps at most 32 envelopes (1 MiB) of one sender, shared out equally among the parties it holds that sender's mail for, 64 for one recipient and 128 (4 MiB) in all, each up to 256 KiB, until the item expires. The padded sizes count: 8, 32, 128 or 255 KiB and a little. A new identity of any of the three ends the grants that name it; `party rotation accept` and `party rotate` print the commands that give them again.

**What a holder learns:** who of the two writes to whom, when, which of four sizes each envelope was filled up to (its own size with `[mail] hold_padding = false`), how long it may wait, and that it was taken. It cannot read, change or invent anything. It can lose or delay what it holds. It has the encrypted envelope: if the recipient's identity key ever leaks, a holder that kept copies can read them.

**Never held:** anything for a pool cold key, a new identity, a link card, an invitation.

### Identities and enrollment

| Command | What it does |
| --- | --- |
| `party init [--label TEXT] [--tailcat[=false]]` | Creates this workspace's identity and prints the fingerprint. In light and online mode it also makes the tailcat node key and publishes its public half in the signed identity document, which sessions need; `--tailcat=false` leaves it out, and in offline mode `--tailcat` asks for it. It can be added later only with a new identity: `party rotate --tailcat`. The label is shown to peers and not trusted by them. |
| `party show [NAME] [--handles]` | Without `NAME`: this workspace's own label, fingerprint and tailcat node key. With `NAME`: the party and what is known of its wallet, see [Wallet proof](#wallet-proof). |
| `party export FILE [--binding BFILE] [--overwrite]` | Writes the public identity document (no secret, no address). Give it to the other operator, and read them the **first four groups** of the fingerprint over a separate channel. `--binding BFILE` also writes this device's wallet binding (made by `party bind`) to `BFILE`, the companion file they enroll with; the document is the same with or without it, and with no binding the command refuses before writing anything. `FILE` and `BFILE` that name one file are refused before anything is written. A binding that has ended is refused (a peer's check would refuse it on its clock); one that ends within 14 days is written with a warning. |
| `party enroll FILE --as NAME --role ROLE... [--key-role R]... [--pool P]... [--shared-wallet W]... [--unscoped] [--binding BFILE]` | Records another party. `FILE` is an identity document or a link card; a card is verified before anything is asked, its address is imported in the same step, its wallet proof is shown as with `--binding`, and a stake key in it is taken in only by `stake import-key`. Every role lets the party connect, message you and announce a new identity; no role gives it a right over your keys except `coordinator`, which may ask you to sign within the scope. With `--binding BFILE` (the party's companion file) the binding is checked before anything is shown (see [Wallet proof](#wallet-proof)) and shown next to the groups as evidence: the wallet key in hex, the address form the wallet signed for, the dates in UTC, and the enrolled parties that share the key. It never replaces the typed groups. The signature of the document is checked, then you see its label, the roles you give it and the **last four groups** of its fingerprint, and you **type the first four groups** the other operator reads out. They are never on the screen, there is no flag for them, and with no terminal nothing is enrolled. Roles: `coordinator` (may send you requests), `signer` (you may send it requests), `machine` (your own other machine). `--unscoped` explains what it permits and asks (default No). Enrollment is not mutual by itself: the other operator enrolls you the same way. |
| `party list [--handles]` | Name, state, roles, label (quoted), fingerprint, scope, node key, and the wallet with its proofs as `party show NAME` prints them. ADA Handles are looked up only with `--handles`. A binding whose stored evidence no longer verifies is listed with a warning on standard error: it proves nothing, and the stored bytes are kept as they are. |
| `party revoke NAME [--yes]` | From the commit on, its envelopes are refused, including ones created before; unfilled slots assigned to it become unassigned, filled slots keep their verified witnesses. A tailcat server running in this process stops serving its node key and closes its connections at once; a server in another process follows the registry within seconds. |
| `party scope NAME --key-role R... [--pool P]... [--shared-wallet W]... [--unscoped]` | Replaces the scope of a coordinator with exactly what you give. Narrowing applies at once; widening asks, and widening to `--unscoped` says what it permits. A scope takes the rules of enrollment (known key roles and pool ids, each once), and if it changed while you decided, nothing is changed. A request you have not approved yet is checked against the scope as it is when you approve it. |
| `party rotate [--label TEXT] [--tailcat] [--link] [--yes]` | `--tailcat` gives the device a new tailcat node key: its first one, so that it can open sessions (every command that fails for lack of it names this), or **one in place of a key that may be in other hands**, together with the shared key and the address of its tunnel. The announcement carries the new address to each peer whose link card is here, so no new cards are needed; the peers without one are named. The old key opens nothing at this device from then on, and nothing at a peer once it has accepted. It is refused beside a running session, and invitations of `party serve` are void after it. Without the network the keys are replaced all the same and every peer needs a new card. `--link` first hands the announcement to each peer that comes online within a minute, because the link cannot carry it once the identity changed (SPO-Xmail-IF-005); no session may run meanwhile. Replaces this workspace's own party identity: a new signing and encryption key (the tailcat node key stays unless `--tailcat` is given), the old private keys **replaced** in the store with the commit (a backup made earlier still holds them), and one announcement, signed by the old and the new key, sealed for each enrolled party and queued in the outbox. It asks first (default No). It also drops everything that waited in the outbox (it was sealed by the old identity), closes the requests waiting for your decision (outcome `rotated`) and voids the outstanding requests of the collections you coordinate: **in-flight requests must be made again**. **If the old key is lost there is no rotation**: the statement must be signed by it, the command says so, and the way forward is a new identity that every peer enrolls from scratch (`party enroll`). Read the first four groups of the new fingerprint to each peer over a separate channel. **It is refused while the announcements of an earlier rotation are undelivered** (still waiting in the outbox and not expired; nothing changes, and there is no override), and the message says how to deliver them (`outbox export`, `serve`). After the commit the store is asked to fold its write-ahead log so the replaced keys are not left in it; **earlier backups of the workspace still contain the old keys**. When this device holds a wallet binding, it named the old device and is dropped: bind again (`party bind`) and give the new binding to your peers. |
| `party rotation list` | The announcements that wait for your confirmation: the local name, the old fingerprint, the new label (quoted, not trusted) and the **last four groups** of the new fingerprint. |
| `party rotation accept NAME [--binding BFILE]` | Without `--binding` the new identity has no wallet binding; with it, the binding of the NEW fingerprint is checked and shown as at enrollment and recorded in the same transaction. Replaces NAME's enrollment by the announced identity, after you **type the first four groups** of the new fingerprint (never on the screen, no flag, no terminal means nothing changes) and answer whether NAME's scope carries over (default No: the new identity then has a scope that allows nothing; set one with `party scope`). In one store transaction the old identity is revoked and kept under a name that cannot be an enrollment name, the new one is enrolled under NAME with the same roles, the slot requests sent to the old identity are voided and the envelopes queued for it dropped (**request again**), and requests the old identity sent that wait for you are closed. A statement naming an identity that was never enrolled, one already revoked (which is what a replay of an accepted statement is), one whose new identity is already enrolled, an expired one, or one whose node key is another party's is refused. When NAME replaced its tailcat node key, the command says so before you type; the old key and address reach nothing here afterwards, and it says whether the new address came with the announcement or a new link card is needed. |
| `party rotation reject NAME` | Drops the announcement; the enrollment is unchanged. |
| `party events [--noise] [--limit N]` | The audit log. What a party causes has a share of its own (at most 256 entries), so it never pushes an entry of yours out; `(xN)` is the same N times. `--noise` is the small ring of refusals that failed before the signature step, which can never push a security event out. |

### Wallet proof

A party's fingerprint says which **device** it is. A **binding** says which **wallet** vouches for that device: a payment or stake key (never a cold key) signs one line, "this device is mine from T1 until T2" (at most 180 days, 90 by default), as a CIP-8 message. You make it with `party bind`, give it to a peer with `party export FILE --binding BFILE`, and the peer checks the signature when it enrolls you or accepts your rotation (`--binding BFILE`), sees the wallet key, and keeps the proof. The binding is optional and grants no authority: the typed groups of the fingerprint are still what enrolls you, and a witness is still checked against the key of its own slot. The requirement ids are `SPO-Xwalletproof-*` (the statement and its checks, this device's binding), `SPO-Xparty-OUT-007`, `PRE-008`, `PR-007`, `INV-042` and `IF-009`. The signed line starts with `spo-relay-binding-v1`: the format is from the relay that [ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md) removed, and is unchanged.

| Command | What it does |
| --- | --- |
| `party bind --key NAME [--role payment\|stake] [--lifetime-days N]` | Signs the binding with the payment (default) or stake key `NAME` of this workspace, in the vault or on a Ledger or Keystone, and stores it. A key whose role history holds anything but payment and stake, or that the workspace has no history of, is refused, and so is a pool id this workspace knows. It ends with the binding's dates; bind again before it ends. |
| `party bind --print --wallet HEX [--lifetime-days N]` | For an external wallet: prints the exact one-line payload to sign with CIP-30 `signData` (not hashed), its hex, the address to sign for, the device (its fingerprint and last bytes, to compare with what the wallet shows) and the dates, and keeps the request for ten minutes. A key this workspace has no record of is asked for its role on the terminal first. |
| `party bind --import --sign1 HEX --cose-key HEX` | Checks the wallet's answer against the stored request (payload byte for byte, key, device, dates, strict encoding) and stores the binding. A forged answer, one for another device or an expired request stores nothing. |

Renewing and withdrawing a proof (SPO-Xmail-IF-010, IF-011, IF-061, IF-062). `party list` says from 14 days ahead when a proof ends:

| Command | What it does |
| --- | --- |
| `party proof send [NAME]...` | Queues the binding you made last for the named parties, or all. Nothing changes at a peer until its operator accepts it. |
| `party proof ask [NAME]...` | Asks the named parties for a newer proof; with no name, every one whose proof has ended or ends within 14 days. It shows in their inbox, and nothing answers it by itself. |
| `party proof accept NAME [--binding BFILE]` | Shows the newer binding of `NAME` beside the recorded one, says when it is ANOTHER wallet, and records it after you type the first four groups of the fingerprint. |
| `party proof reject NAME` | Drops it, and the question of `NAME` for a newer proof of yours. Nothing is sent. |
| `party proof revoke (--key NAME [--role payment\|stake] \| --print --wallet HEX \| --import --sign1 HEX --cose-key HEX) [--of NAME \| --all-devices] [--to NAME]... [--yes]` | Signs with the wallet key that a device is not yours any more, and queues that for the peers. Their devices check the wallet's signature and mark the proof revoked on arrival. It does not shut the device out: for that a peer runs `party revoke`. |
| `party proof revoke --by-device [--to NAME]... [--yes]` | Without the wallet key: withdraws every wallet proof of THIS device with the device's own key. Peers show it as revoked by the device itself. It cannot speak for another device. |

A key on a Trezor cannot sign a wallet proof: use `--print` and `--import`. Signing on a Ledger or a Keystone has been tried only against a stand-in for `cardano-hw-cli`. An address with a script payment credential (a native or Plutus script, so a multi-signature wallet) has no single key that signs for it and cannot be bound; use a fresh proof. No command replaces the binding of a party that is already enrolled: a renewed binding is taken with a rotation or a new enrollment.

**A fresh proof.** A binding is signed in advance. To see that a peer holds its wallet key now, ask it: the peer signs a random number that you chose, together with both devices, the wallet and the end of the time allowed. An old or copied signature is refused. A proof only labels a peer; it gives it no right.

| Command | What it does |
| --- | --- |
| `party challenge NAME [--hours N]` | Asks `NAME` for a proof within `N` hours (1 to 24, default 1). The question goes to the outbox like every envelope. A party has one open question; asking again replaces it. |
| `party prove` | Lists the parties that wait for a proof from you. Nothing is signed by itself. |
| `party prove NAME --key K [--role payment\|stake] [--address ADDR]` | Answers with a key of this workspace, in the vault or on a Ledger or Keystone. `--address` also shows the peer an address of the wallet (bech32), which a handle lookup needs. You see what the peer will see first. |
| `party prove NAME --print --wallet HEX`, then `party prove NAME --import --sign1 HEX --cose-key HEX [--wallet-kind software\|hardware]` | For an external wallet: prints the text for CIP-30 `signData` (not hashed) and takes the answer. The kind is shown to the peer as your word. |
| `party prove NAME --script FILE [--key K]... [--import --sign1 HEX --cose-key HEX]...` | For a shared wallet: `FILE` is the native script (JSON) or a Plutus script file. Give the signatures of as many members as the script needs. `--script FILE --print` prints the text for the other members. An answer that does not prove the wallet asks before it is sent (`--yes` answers). |
| `party cosign PAYLOAD --script FILE --key K [--role payment\|stake]` | Another member of the shared wallet signs that text on their own machine, for their own copy of the script, after a typed yes, and hands back the two hex values. The question names both devices: this one, an enrolled party, or none you enrolled. A text for another network than this workspace's is refused. |

What `party show NAME` and `party list` say of the wallet:

| Wallet | Type | Standing |
| --- | --- | --- |
| Software key | `key wallet (a software key, by the peer's own word)` | `proven: the key signed this device's challenge` |
| Hardware key | `key wallet (a hardware wallet, by the peer's own word: a signature does not show it)` | as above |
| Key, nothing said (every binding) | `key wallet (software or hardware: not stated)` | as above |
| Shared wallet | `native script: multi-signature, 3 keys` | `proven: 2 of its 3 keys signed this device's challenge, enough for the script`, or `partly proven, 1 of 2: at least 1 more of its keys must sign` |
| Time-locked | `native script: time-locked, 1 key, from slot 50` | as a shared wallet; `not proven: ...` when the bounds are closed now or the current slot is not known here |
| Smart contract | `smart contract (Plutus V2)` | `not proven: nobody holds a key for a contract, so no signature can prove it; the peer only names it` |
| Script not supplied | `script, not identified` | `not proven: the peer did not give the script, so nobody can say which keys own it` |

A binding that was withdrawn is shown as `REVOKED: the wallet key withdrew it, as of T`, and one whose time ran out as `the binding has ended: it proves nothing now`. A newer one that waits is shown with the command that accepts it.

The time of a fresh proof is when it was checked; it says nothing about later. With an address, only the payment part is proven, never the staking part beside it.

**ADA Handle.** `ADA Handle: $name (chain lookup by koios preview, not a proof)`. It is read at your chain provider, which then sees the address, and only for the address of a proven wallet. With two providers configured both are asked; if they differ the line is `unknown:` with both answers. A provider that does not answer is `unknown:`, never `none at this address`. Offline mode, `party list` or `party show NAME` without `--handles` and a peer that gave no address show `not looked up` with the reason.

**What a binding must be to be recorded for a peer** (SPO-Xparty-PRE-008): the statement at most 512 bytes and the key at most 128; strict COSE; the signature and key hash verify; it names the device whose document you enroll (computed from its keys); it is valid now on your clock (5 minutes of skew), with a lifetime of one hour to 180 days; an address in it is on this workspace's network; the key is not a pool id named in any scope nor one of this workspace's own pool ids, and its role history in this store, if it has one, holds only payment and stake (a key this store has no record of is accepted: it lives in the other party's wallet); and at most 8 active parties share one key. The binding file is `{"v": 1, "statement": "<hex>", "cose_key": "<hex>"}`, at most 2048 bytes, read strictly.

A party record without a binding loads with none. A stored binding that says something its evidence does not, or a key this version does not know (written by a newer one), refuses the whole registry rather than being read with that key dropped; evidence that no longer verifies is kept, marked, and proves nothing. What the relay client left in a workspace (its list of relays, their sealed addresses, revokes it still owed) is ignored and does no harm (SPO-Xparty-INV-043).

A coordinator's **scope** says what it may ask of this machine: the key roles (`--key-role`: `stake`, `payment`, `pool-cold`, ...), the pools a body may name (`--pool`, pool id `pool1...` or 56 hexadecimal characters), the shared wallets it may ask a payment out of (`--shared-wallet`, your name for it or its script hash, with `--key-role payment`) and `--unscoped`. There is no default: a coordinator is enrolled with at least one key role and a pool, a shared wallet or `--unscoped`. The scope is checked per part of the body, at the signer, when the request arrives and again at approval. Parts that name no pool (a withdrawal, a stake registration, a vote delegation, a DRep or committee certificate, and by file every payment-key request for your own money) need `--unscoped`. Over a session a payment key signs only for a shared wallet of its holder's that the scope names: a payment out of it, or a delegation, a withdrawal of its rewards or a deregistration of its stake part; `--unscoped` does not stand for one, and a named wallet needs neither `--unscoped` nor `--pool` for its stake actions (SPO-Xparty-SEC-604, SEC-606, SEC-866).

### Requests, review and approval (signer)

| Command | What it does |
| --- | --- |
| `party requests` | The requests waiting for a decision, with how each arrived (`file` or `network`). Nothing from the body. One marked `not yet checked` arrived while your chain provider gave no answer: it is kept, looked at again each minute while a session runs and whenever you review it, and cannot be approved before that worked. At most 16 of these are kept for one coordinator. Requests that were **closed** before you decided (the coordinator's closing notice, or a rotation) are listed apart, as `closed (outcome)`, and are not waiting for you. |
| `party review ID [--full]` | Begins with `BEFORE YOU SIGN`: one `!!` line for each thing that leaves or redirects funds or control (`!! the rewards of ALL owners, yours too, go to an address that is not yours: ADDR`; for a pool that exists, each field that the registration changes, old and new). Then the request in full, decoded from its own bytes: how it arrived; **whose money moves**, worked out here from this workspace's own keys and its own view of the chain (own inputs, own outputs, withdrawals, refunds, deposits, the net that leaves you, the value that goes to others, the fee); the scope parts; every input, output and certificate; the metadata. When the inputs could not be resolved, the words `inputs not checked: ...` are printed as the domain states them. What the coordinator says the request is for is shown quoted and labelled a claim; nothing is derived from it. Long lists, the decoded body and the metadata are **folded** to their first entries (`... N more (use --full)`); `--full` shows everything. The review **ends with a summary block** that states what the witness authorises, with and without `--full`: the full request id and body hash (each on its own line, the hash in two halves when the terminal is narrower than 74 columns, never clipped), who asks and how it arrived, the key asked for, the **net** with its direction and the **net assets** (policy, name, amount) leaving or arriving, the outputs to others (addresses shortened to their first and last 12 characters; the full ones are in the body above), **one entry per certificate** (kind and target: the pool id in bech32 with the retirement epoch, the DRep id or `always-abstain` / `always-no-confidence`, the credential it acts on marked `(this key)`, `(another key of yours)` or `(not yours)`, deposit or refund, and the anchor of a certificate or a vote, its URL quoted and its hash in full; a pool registration is described in the next section), **one per vote** (voter, action id, decision), every **required signer**, every **withdrawal** (account, amount, yours or not), any mint or burn (a body with a mint is refused before it reaches a review), and a short fixed warning line for each of `inputs not checked` (it points to the verbatim text printed above, which stays in the review), the payment witness that must come from elsewhere, and deposits not stated in the body. `this key` is the key this witness is for; `another key of yours` is any other payment or stake key of this workspace's store (a pool's reward account and owners, DRep and withdrawal credentials are marked against all of them); everything else is `not yours`. The block also states the **fee**, the **TTL** (`ttl slot N`, or `ttl none`) and, when the body carries metadata, `metadata attached: N label(s) [labels]` (the first 8 label numbers: what a poll answer signed by the cold key is). Each category lists at most 6 certificates, 4 votes, 4 required signers, 4 withdrawals, 4 outputs to others, 4 net assets, 4 mint entries and, per pool registration, 4 owners and 3 relays. A category with more prints `!! N certificates: more than this summary shows ... run spo party review ID --full and read all of them`, and **`party approve` then refuses to ask unless `--full` is given**: every item of a category is in the summary, or the operator is sent through the full review and told so in the block. The block is laid out for the width of the terminal (80 columns when none is reported) and bounded in **screen rows**, not lines: `party approve` computes it before printing anything and refuses when it is longer than the terminal's rows minus the rows the question takes (the question as wrapped at the terminal's width, plus the answer line and one more: 4 when the question fits two rows; 24 rows when no size is reported), so the block is never printed with its top scrolled off. The refusal says the exact figure: `this request needs a terminal at least N rows tall; yours has M`, and to enlarge the terminal or to read `spo party review ID --full | less` and approve in a larger one. The terminal size is read **again immediately before the question** (after the block was printed): when it was made shorter, so the block no longer fits, or narrower, `approve` refuses with nothing asked and nothing signed. The yes/no line itself restates the net, the request id prefix and the first 8 hex characters of the body hash. In `spo tui` the terminal reports the output area it draws in; the question is wrapped whole and the pane above it has exactly the rows that leave (the same figure the command used), the last lines of the output stay visible above it, and page up and page down scroll the pane while the question is open. **The default review prints the certificates, votes, withdrawals, mint, required signers, treasury and donation first**, then the outputs, the fee and validity, the inputs and the metadata, so the fold of the long tail cannot hide them; `party approve` refuses to ask when the default review still folded or clipped any line of those first sections (`... N more (use --full)` inside them), and then needs `--full`. When the default review folded or clipped a line of the certificates, votes, withdrawals, mint, required signers, treasury or donation, `party review` says so on a line of its own **after the summary**, naming the sections that were folded and that `approve` will refuse to ask until `--full` is given. Reviewing is recorded in `party events` (`request-reviewed`). Nothing is signed. `ID` is the whole request id or a prefix of at least 6 characters that **no other request of this workspace shares**, pending or not (answered, refused and closed requests count). |
| `party approve [ID]... [--full]` | Several IDs, or none for every request that waits, go one after the other in one opening of the workspace, each with its own review, question and credential; one that cannot be reviewed is passed over and the exit status is then non-zero (SPO-Xparty-INV-204). Shows the same review again, ends it with the summary block (its first line carries the full request id and the body hash follows; it says `first time this body is shown here` when no earlier review of this body is in the log) and asks `NET ...; request ID body HASH8. Sign this transaction? [y/N]`. It refuses, before printing, when a category exceeds the summary's bound and `--full` is not given, or when the block does not fit the terminal's rows (see `party review`). `party connect --interactive` takes `--full` and follows the same rules. **There is no `--yes`** (it is refused), the default is No, and with no terminal the command refuses. Typed-ahead input is discarded before the question and before the passphrase. On yes, the workspace passphrase is asked again, for every key role (the prompt names the request id prefix and the net), and only then does the key sign. If the coordinator was revoked, its scope narrowed, or your own view of the inputs changed since you read it, nothing is signed and you are told to review again. |
| `party refuse ID [--reason TEXT]` | Declines. The coordinator is told only that you declined; the reason is kept in your own log and never sent. |

Everything a peer chose (labels, purposes, metadata, reasons, and in the review body the relay hosts, the pool metadata URL and the anchor URLs) is written quoted, with control characters, escape sequences, bidirectional overrides and line or paragraph separators as escapes. These commands take `--own-snapshot PATH`, `--inbox DIR`, `--outbox DIR` and the usual `--offline` and genesis options.

**The signer's chain view is its own.** A request is judged by resolving every input by reference through a resolver of this machine's own: in light mode, the provider the workspace is configured with; in any mode, `--own-snapshot PATH`, an offline snapshot (transfer file) that **you took on this machine**. The offline transfer file of the workspace is never used by itself: it is a snapshot only when you name it with `--own-snapshot`, and a file a coordinator sent is never a source. The file is opened once, without following a link, judged on the open descriptor and **read once**; the resolver is handed those bytes (a private copy that is removed when the command ends), never the path. `--own-snapshot` is refused for a path inside the sealed workspace (its head and lock files included), the party directory, the inbox or the outbox in effect **and the inbox or outbox that `config.toml` configures, even when another `--inbox` is given**, a symbolic link, a file that is not a regular file, one that is not owned by you, one writable by its group or others, **one with more than one hard link** (it may be the same file as one in an inbox under another name; copy it and name the copy), and one with an ancestor directory that others can replace (the inbox parent-directory rule below). A request for a non-payment key role that arrived by file can still be reviewed and approved when its inputs are unresolved, under the `inputs not checked` text; a payment-key request cannot. **What this cannot detect:** a file a peer's bundle wrote somewhere else on the disk (`offline extract` and a copy from a stick leave no record of where a file came from), a transfer file whose history was written by another party, or a snapshot taken on another machine. The path is your statement that this machine took it. Without a resolver, a request that arrived over a network is refused automatically and in silence for every key role, and a payment-key request is refused on every transport.

### Closing notices and rotation messages

**Closing notice** (SPO-Xparty-INV-035 to INV-037). When a collection ends, the coordinator seals a `CollectionClosed` to each party it sent a request of that collection to and queues it in the outbox, to be carried like anything else (`outbox export`, or `serve` over tailcat). A collection ends when it is submitted (`pool register` recorded a submission after the first request **and the id of the transaction it submitted, which is this collection's own body id**: a collection that was replaced and then discarded while the pool was registered with another body is announced as discarded; the notice names the transaction id), discarded (`pool witness clear`) or expired (its TTL slot passed; needs the chain time). The coordinator notices at its next `outbox export`, `request export`, `request queue` or, in `party serve`, at start and every minute. The notice is **advisory**: it marks the signer's requests of that collection closed (`party requests` lists them apart, `party review` and `party approve` refuse them naming the outcome, and the claim of an approval does too, before the passphrase is asked) and does nothing else; it cannot make a signer sign, approve or send anything. The first outcome stays. A notice from a party that did not ask this signer for that collection, about a collection nobody asked about, naming a transaction that is not the body hash of the requests, repeated, or from a party that is not a coordinator is dropped and recorded in `party events`.

**Rotation messages** (SPO-Xparty-INV-031). The announcement of `party rotate` is a `Rotation` message sealed by the old identity. Any enrolled, active party may send one. Receiving it, by file or over tailcat, only stores it as pending (one per sender, at most 16) and records `rotation-received`; the enrollment changes only through `party rotation accept`. Carry the announcements by file: a rotated party cannot open a tailcat connection to a peer that has not accepted yet (its first frame is sealed by the new identity), and a peer cannot reach it either, since its old encryption key is gone. The tailcat node key is not rotated: a statement whose new identity has another node key (or gains or loses one) is refused at receipt and at acceptance. A revoked record keeps its node key but does not hold it, so a party can rotate any number of times and the key can be enrolled again, under a new local name, after the party was revoked.

**Rotation operating conditions** (SPO-Xparty-IF-008). The announcement is sealed and signed once, by the old identity, and is valid for **7 days**. It stays in the outbox, sealed, for that time: `party outbox export DIR --resend-rotation` writes the ones already written again (a file lost on the way). After the 7 days it cannot be made again, because the old private key is gone, and a peer that never got it must enroll the new identity from scratch (`party enroll`). The tool does not know which peers accepted: rotate again only after every peer has, because a peer still holding the first identity does not know the second. After the commit the replaced keys may stay in a backup made earlier, and in the store's write-ahead log only if the checkpoint failed (the command then says so).

**What an approval re-checks at the end** (SPO-Xparty-INV-038). The operator may sit at the passphrase prompt for a long time. When the signature is stored, the signer reads again whether the request is closed, whether its sender is still an active enrolled party with the fingerprint the request came from, and whether this machine's identity is still the one loaded before the prompt. If not, the answer is dropped (nothing is queued, `approval-dropped` in `party events`) and the command says nothing was signed. The outbox is a second line: it lists and sends only items for an active enrolled party and sealed by this machine's current identity; anything else is dropped with `outbox-item-dropped`. **Operating conditions of revocation, scope and rotation.** An item already handed to the transport when a revocation or rotation commits in another `spo` process still leaves: the window is one flush (seconds under `serve`/`connect`). The scope is not re-checked after the approval's claim (SPO-Xparty-INV-025): narrowing a coordinator's scope while the operator is at the passphrase prompt does not undo that signature. A peer that never collects its announcement blocks `party rotate` until the announcement expires (up to 7 days), with no override. A checkpoint warning after `party rotate` means the write-ahead log was not folded: close every `spo` process on the workspace and open it once more. A collection whose registration was only queued offline is announced as `queued`, not `submitted`: the signer is told the transaction may never have reached the chain. **Terminal size** (SPO-Xparty-INV-039): `party approve` reads the size again after the answer and signs nothing when the terminal is narrower or shorter than at the question. A resize and a resize back during the question is not detected.

### File transport

| Command | What it does |
| --- | --- |
| `party request export POOL [--out DIR] [--purpose TEXT] [--renew]` | Coordinator. For the open witness collection of `POOL` (`spo pool register POOL PAYER --allow-pending`), seals one request per open slot that belongs to an enrolled signer and writes it as `SigningRequest-<collection>-<slot>.spo` in `DIR` (default: the outbox). **Only the requests of this pool's collection are written**; everything else waiting in the outbox (responses, invitations, other collections' requests, for other parties) stays queued. A request for the pool cold key may go by file. |
| `party inbox import FILE\|DIR... [--as coordinator\|signer]` | The older name of `spo inbox import`. Copies each file into the inbox and reads it. A signer's request becomes pending; a coordinator's response fills its slot, and when the collection is complete it says so: finish with `spo pool register POOL PAYER`, which asks the operator and submits or queues. `--as` is needed only when this machine is both. A file that fails a check is refused and recorded, and nothing goes back. |
| `party outbox export DIR [--yes] [--resend-rotation]` | First announces, to the signers that were asked, the collections of this machine that ended without a notice (see the closing notice below). Then writes **everything** waiting here (responses, refusals, invitations, closing notices, requests not yet carried) as files in `DIR`, and says so. Before it writes anything it lists what goes out per recipient (the local name of the party); when the envelopes are for more than one recipient it asks to confirm (default No; `--yes` answers for scripts), because one directory would carry another party's files. The names say what a file is (`<type>-<collection>-<slot>.spo`, or `envelope-<hash>.spo`), not who it is for, and no longer carry the recipient's fingerprint; carry each file to the party it is for. To write one pool's requests only, use `request export`. |
| `party outbox status` | The older name of `spo outbox`. Every envelope that waits: type, recipient (local name), expiry, and for one a transport refused, when, by which kind of transport and the transport's reason. A refused envelope is offered to that kind again after an hour; a file transport is offered it at once. |
| `party outbox retry` | The older name of `spo outbox retry`. Clears the refusal marks, so the next send offers those envelopes again. |

**Operating conditions of the file transport** (ADR 0005, obligation 5; SPO-Xparty-IF-004). The inbox is a local directory that only the operator can write to. It defaults to `party/inbox` in the workspace, created `0700`; `--inbox` or `[party] inbox` in [config.toml](./config-toml.md) names another. It is refused when it is a symbolic link, not a directory, not owned by the user running `spo`, writable by its group or by others, or, on Linux, on a network or FUSE file system (NFS, SMB/CIFS, 9p, Ceph, OpenAFS, kAFS, Coda, ncpfs, FUSE: checked against `golang.org/x/sys/unix` and `linux/magic.h`; GPFS: found only in another project's table; vboxsf, BeeGFS, Lustre and `0x6a656a63`: in the list but **not verified**, found in neither the kernel headers nor `x/sys/unix`, Lustre's value being from memory. An earlier table gave Lustre `0x19800202`, which is the POSIX message queue file system). **The parent-directory rule** is the one `sshd` applies under `StrictModes`: every directory above the inbox, up to the filesystem root, after links are resolved, must be owned by root or by you and must not be writable by group or others unless it has the sticky bit (`/tmp`); whoever can rename a parent can swap the inbox for another directory. The directory is judged through one descriptor (opened as a directory, not following a link) and the transport reads through that same directory (device and inode checked). `--own-snapshot` follows the same ancestor rule. In a user namespace (rootless container, sandbox) the root directory may be owned by an id with no mapping; that is accepted for `/` only. Any other directory above the inbox or snapshot must be owned by root or you: a bind mount owned by another host user is refused. **It must never be a synced folder** (Dropbox, Syncthing, a cloud drive's folder): whoever can write into it feeds envelopes to the signer as if delivered by the operator's own hand, and a file is the more trusted kind (a pool cold key request is allowed by file and refused over a network); `spo` cannot tell a local directory that a sync client copies. Files you name are read as regular files of at most one envelope (1 MiB), never through a link. An export target (`--out`, `outbox export DIR`) may be a mounted stick. Envelopes carried by file have **no forward secrecy**: someone who later obtains the recipient's X25519 key can read old files (witnesses and bodies become public on chain; the exposure is the request metadata). A file is not tied to the connection that carried it: the same checks run as over a network.

**What the summary lists for a pool registration** (one entry per registration certificate; the same in the review, with or without `--full`): the operator pool id (marked `(this key)` when it is the key asked for); the **VRF key hash in full** (64 hex characters on its own row: a re-registration that swaps it stops the pool producing blocks); pledge, cost and margin; the reward account and every owner, each marked `(this key)`, `(another key of yours)` or `(not yours)`; the relay count and the first 3 relays (`relay 1 of N dns "host":port`, host or address quoted); and the **metadata URL quoted in full** with the **metadata hash in full**, or `no metadata`. Text taken from the body is quoted with spaces, quotes and control characters escaped (`\u{20}`), so it is one word and cannot forge a row. More than 4 owners or 3 relays in one registration prints `!! N pool owners of certificate K: more than this summary shows (first 4 listed, and M more not shown)` and approve then needs `--full`.

**Minimum terminal size for `party approve`.** (One or two rows more when the block has a `!!` line for a redirected reward or a changed pool.) The block is laid out at the terminal's width, at least 44 columns (narrower is refused). The registration the workbench itself builds for a pool with two owners (the registration, and one stake delegation per owner, with the unchecked-inputs and deposit warnings) is **26 rows at 80 columns on a testnet** (about 24 at 100 and 23 at 120), so `party approve` needs a terminal **at least 30 rows tall** at 80 columns (the block, plus the question and the lines kept below it). A registration alone with two owners and one relay, no delegations, is 18 rows (22 tall). Each further owner (up to 4), relay (up to 3) or certificate adds rows, and a longer question (a net with assets, in a narrow terminal) adds rows to the reserve. A 24-row terminal, or a size that is not reported (24 is assumed), therefore refuses a real pool registration, saying `this request needs a terminal at least N rows tall; yours has M`: enlarge the window, or read the request with `spo party review ID --full | less` first and approve in a larger one. The block is never printed with its top scrolled off. In `spo tui` the same figure applies to the pane (the screen minus the header, help line and status rows), so the terminal must be 5 rows taller than the figure: **35 rows** for that registration at 80 columns.

**Do not run under a root directory owned by another unprivileged user.** The ancestor rule above accepts the filesystem root only when it is owned by root or by you, or, in a user namespace, an unmapped id. A workspace, inbox or snapshot under a directory tree whose root is owned by a different unprivileged user (a bind mount, a container root, a shared home) is not a supported operating condition: that user can rename the directory above the inbox and swap it. Run `spo` on a tree you own.

A request that arrived by file is answered again only by file: a duplicate of the same request id over another kind of transport gets no answer.

### tailcat transport

| Command | What it does |
| --- | --- |
| `party serve [--invite NAME]... [--outbox DIR]` | **Deprecated: use `spo session` or `spo serve`.** Kept for a peer that has an invitation and no link card. Coordinator. Listens on the tailcat port, admits only the node keys of active enrolled `signer` and `machine` parties (a party is admitted with the `signer` role) (an empty allow-list is refused: tailcat would admit everyone), sends each connected signer its open requests, takes responses in. Runs until stopped. `--invite NAME` writes the sealed invitation for that signer as a file in `--outbox`; do it while nothing else waits in the outbox. The address contains the pre-shared key: it is a sealed record, **never printed**, and given only inside an invitation sealed to that signer. A response that completes a collection submits nothing. Needs an identity made with `--tailcat`. Like every command that starts a tunnel (`party connect`), it refuses to start when a `TS_DEBUG_*` variable is set in the environment, naming it, and discards the tunnel library's own log lines (SPO-Xpeerlink-SEC-085). |
| `party request queue POOL [--purpose TEXT] [--renew]` | Like `request export`, but the requests stay in the outbox for a session to deliver. Refuses a pool cold key slot. Both print until when the transaction is valid, with a warning when that is less than 48 hours. |
| `party connect COORDINATOR [--interactive]` | **Deprecated: use `spo session`.** Signer. Dials the coordinator named in an invitation you imported, says Hello, sends queued responses and receives requests into the pending list. The server drops an idle connection after 30 seconds: it reconnects with a fresh Hello and a backoff (1 s doubling to 30 s). The backoff is reset only when a frame was received on a connection; after 5 connections in a row that close before any frame it prints the likely causes (revoked by the coordinator, clocks more than five minutes apart, wrong coordinator) and keeps backing off to the cap. Receiving never signs: approval is `party review` and `party approve` in another terminal, or `--interactive`, which runs the same review and the same prompts (default No, then the passphrase) in this process. At startup a signer with no chain view of its own says that every request that arrives over tailcat will be refused automatically and in silence (SPO-Xparty-PRE-007). |

| `party card export FILE [--for NAME] [--stake-key NAME]... [--no-proof] [--title TEXT] [--valid-for TIME] [--new-address] [--overwrite]` | Writes this device's link card: the identity document, the link address, the standing wallet proof unless `--no-proof`, and the public stake key of each `--stake-key`, whose four groups are printed for you to read out; signed. Without `--for` it is not encrypted, so one file meets a peer who has nothing of yours yet (whoever sees it learns the address, which admits nobody: SPO-Xpeerlink-OUT-205). With `--for NAME` the address and dial key are sealed to that enrolled party. Take it in within 7 days. The first card chooses the relay region; it then stays. `--new-address` chooses again and replaces the tunnel's shared key, for example after a revocation: every party then needs a new card, and until it has one it is reached only when this device calls it (SPO-Xpeerlink-IF-203). A FILE ending in `.svg` is drawn as a picture with a QR code, to hand out: your name, `--title`, no wallet address, no wallet proof and no fingerprint, taken for a year unless `--valid-for` says otherwise (SPO-Xpeerlink-OUT-212). |
| `party card access NAME FILE --valid-for TIME [--overwrite]` | An access card: gives an enrolled party access until then, and writes a card sealed to it, which ends at the same time on its device (SPO-Xpeerlink-OUT-211). Refused for a party that has access with no end. |
| `party card scan FILE [--camera DEVICE] [--overwrite]` | Shows what the camera sees and writes the card to FILE when its QR code is read. Enrolls nobody. Linux only; elsewhere give the picture to `party enroll` (SPO-Xpeerlink-IF-210). |
| `party access NAME (--valid-for TIME \| --always) [--yes]` | Until when an enrolled party is let in, at most 90 days, or with no end. When it is over the party is refused, and a running session drops its connection (SPO-Xparty-INV-404). |
| `party card import FILE` | Imports a card made for this device by an enrolled party. `party enroll FILE` takes a card file too and imports the card in the same step. A card not newer than the last one is refused. A card is untrusted input: it is at most 64 KiB, its signature is checked before anything in it is used, and what it says is cleaned before it is shown. FILE may also be a picture of the card: the SVG, or a PNG, JPEG or GIF of at most 32 MiB with the QR code in it. |
| `party card list` | Which enrolled parties' cards are here, and which have an old invitation only. |

Two devices connect only when both run a version of `spo` that speaks the same protocol (gRPC since [ADR 0018](../explanation/adr/0018-grpc-between-spo-processes.md)). When the peer's is another, the command says that both need the same version; mail waits in the outbox until then.

Link cards are the mutual form of the invitation: with one card each way, either device can open the connection (SPO-Xpeerlink-IF-202). Meeting is one card each way and a phone call: each runs `party card export`, each runs `party enroll` on the other's card and types the four groups read to them. Cards of the earlier format still import. `spo session` and `spo serve` run the link. The older `party serve` and `party connect` use invitations, which keep working. Only one of the four runs at a time for a workspace.

`serve`, `connect` and `card export` are not available in offline mode. [config.toml](./config-toml.md) has `[tailcat] port` and `derp_map_url`; the node key, the pre-shared key and the coordinator's address are sealed records, never settings, and there is no tailcat auth key in any argument, variable or file.

**Operating conditions of the tailcat transport** (ADR 0005; SPO-Xparty-IF-005, IF-006, INV-018, INV-019, INV-021):

* A tailcat node key proves possession of a WireGuard key, not who is acting. The envelope inside is checked again in full, whatever the tunnel said.
* **Clocks must agree to within five minutes** for tailcat: a `Hello` has a five-minute lifetime and one outside it is refused, and an envelope dated more than 10 minutes in the future is refused whatever the transport. A signer whose clock is off sees its connection closed before any frame.
* The first frame of every connection is a fresh `Hello` (new message id, five-minute expiry) from an active enrolled `signer` whose enrolled node key is the one tailcat authenticated for the connection, and not in the replay log; otherwise the connection is closed with no bytes written. A later frame on the connection is bound to nothing but its own signature. Two parties cannot share one node key.
* Limits per connection: 64 frames, 30 seconds idle, 16 concurrent connections, 6 connections per node key per minute, 2 live connections per node key, a connection lives at most 10 minutes.
* **One pre-shared key serves every signer of a coordinator** (it is in each invitation's address), and a revoked signer still knows it. What stops a revoked signer is the allow-list of node keys and the `Hello` check (an active enrolled `signer` whose enrolled node key is the one authenticated), not the secrecy of the key.
* A party revoked while the server runs is refused by the tunnel's admission hook, its connections are closed at our listener and the tunnel drops it as a peer.
* **A pool cold key is never requested or accepted over tailcat**: the coordinator does not send it and a signer refuses one that arrives (the refusal is sent). Use the file transport.
* A request that arrived over a network is refused in silence unless the signer's own resolver resolved every input and every input address could be read (see above). A resolver that gave no answer at all is not a refusal: the request is kept as `not yet checked`. A refusal that depends on what the signer holds, owns or trusts (no such key, out of scope, no input of it, inputs unresolved) is recorded in `party events` and never sent, so an enrolled coordinator cannot use the answers to probe the signer.
* The tailcat node key and the coordinator's address are held in ordinary memory by tailcat while it runs.
* Revocation takes effect for the envelope check the moment it commits; for the connection, within the sync interval of the serving process (seconds).

### A private relay: `relay`

A server that passes the encrypted packets of two devices that find no direct way to each other, run by your group with this binary. How to set one up, and what it learns: [Run a private relay](../how-to/run-a-private-relay.md).

On the machine of the relay, where `-C DIR` is a directory of its own and no workspace. None of these asks for a passphrase:

| Command | What it does |
| --- | --- |
| `relay init --host HOST [--port N] [--stun-port N]` | Makes the certificate and `relay.json`, and prints the address for the members. `HOST` is a DNS name or an IPv4 address. Ports: 443 (TCP) and 3478 (UDP) by default. Never replaces a relay. |
| `relay show` | The address, and the members with how many keys each has. |
| `relay allow PASS --as NAME` | Admits the keys of a pass. A new pass of `NAME` replaces the old one. |
| `relay deny NAME` | Takes them away. Every connection ends within seconds; those still admitted come back. |
| `relay serve [--listen ADDR] [--stun-listen ADDR]` | Runs it until Ctrl-C or SIGTERM. Changes by `allow` and `deny` are taken while it runs. The two flags name the ports to bind when they differ from those of the address, as behind a router. |

In a member's workspace, with `[tailcat] relay` in [`config.toml`](./config-toml.md):

| Command | What it does |
| --- | --- |
| `relay pass FILE [--overwrite]` | Writes the pass: the public tunnel keys under which this device listens and its peers call it. Make a new one after each enrolment or revocation. |
| `relay check` | Asks the relay for each of these keys whether it is admitted. Exit status 1 when one is not. The relay must run this version of `spo` or a newer one: an older one is named as such. It connects straight to the relay, also where the environment names an HTTP proxy. |

Limits: 128 members, 512 keys in a pass, 1024 connections, of which 128 from one network address. A device uses one connection for itself and one for each peer it calls.

### Walkthrough: a pool registration with two owners, by file

Alice's machine is the coordinator (cold key, payer, the first owner); Bob's machine holds the second owner's stake key. The descriptor names Bob's slot as `--owner second:bob`, where `bob` is the local name Alice's machine gave him.

1. Both: `spo party init --label "..."`, then `spo party export FILE`. Swap the files, read each other the first four groups of the fingerprint by phone.
2. Alice: `spo party enroll bob.id --as bob --role signer`, and type Bob's four groups. Bob: `spo party enroll alice.id --as alice --role coordinator --key-role stake --pool POOLID`, and type Alice's.
3. Alice: `spo pool register POOL PAYER --allow-pending` (the second slot stays open), then `spo party request export POOL --out DIR --purpose "register POOL"`. Carry `DIR/SigningRequest-*.spo` to Bob.
4. Bob: `spo party inbox import FILE`, `spo party requests`, `spo party review ID`, then `spo party approve ID`: answer `y`, type the passphrase. `spo party outbox export DIR2`. Carry `DIR2/SigningResponse-*.spo` back.
5. Alice: `spo party inbox import FILE` (it says the collection is complete), then `spo pool register POOL PAYER`: the transaction is assembled from the stored body and the stored witnesses and submitted or queued. Its id is the body hash Bob reviewed.

### Walkthrough: the same over the peer link

Both identities were made with `--tailcat`, both machines are in light or online mode, and link cards were exchanged ([Collaborate with a peer](../how-to/collaborate-with-a-peer.md), step 1).

3. Alice: `spo pool register POOL PAYER --allow-pending --offline`, then `spo party request queue POOL --purpose "..."`. The request waits in the outbox.
4. Alice: `spo session`. Bob: `spo session --own-snapshot SNAPSHOT`, or `spo serve` with it (light mode needs no `--own-snapshot`). The request arrives; nothing is signed.
5. Bob, in another terminal: `spo party review ID --own-snapshot SNAPSHOT`, `spo party approve ID --own-snapshot SNAPSHOT`. The answer goes back by itself.
6. Alice's session prints that the collection is complete. She runs `spo pool register POOL PAYER`.

### What is not built

* No command closes a collection to the signers (`CollectionClosed`) when `spo pool register` submits it: the signers' requests stay pending until they expire.
* Mail between two peers that are never online at the same time (a third peer that holds it for them): it waits and expires, or goes by file.
* Signatures of a shared wallet over a session for anything but a payment, a delegation, a withdrawal of its rewards into itself or a deregistration: a peer's device refuses every other body that spends a script, and such a body goes by file (SPO-Xparty-SEC-606). So does a stake action with a fee above 2 ada or with no output back to the wallet (SPO-Xparty-SEC-607).
* What each upstream task still lacks is in [task coverage](../development/task-coverage.md).
* A hardware-wallet signer holds keys but is untested on devices (see the device checklist).

## Hardware wallets

> **Untested on real devices.** The hardware path is built and tested against a stand-in for `cardano-hw-cli`, not against a Ledger, Trezor or Keystone. Before relying on it, work through the [device checklist](../development/hardware-device-checklist.md) with throw-away keys on a test network.

The device is driven by the release set's pinned `cardano-hw-cli` (a Node tool). It is wired only when the binary has a toolchain manifest that provides it (`nix run .#spo`); otherwise capability `hardware-wallet` is absent with that reason and every `--hardware` command refuses, listing it, before anything is asked. The device is not opened to describe the environment or to start a command: the first step that needs it (the signing plan) opens it, and a software-only command never touches it. While waiting for the device, `spo` prints on stderr `Connect and unlock your device and open the Cardano app` with the time left (default 60 seconds, `[hardware] wait_seconds` in [config.toml](./config-toml.md)).

What a device may hold is decided by its vendor and app version, before anything is built or shown ([ADR 0008](../explanation/adr/0008-capability-typed-ports.md)): for example a Trezor is refused for a pool cold key with one message and is never asked to generate one. Only the public key and the derivation path of a hardware key are stored (the hardware signing file); a private key never leaves the device.

**Which signer answers.** A key is named by its identity (the hash of its verification key) and its role, never by who holds it. A signing command takes no flag that says a key is on hardware: the directory of connected signers decides, from what the workspace stores for that key (a signing key for the vault, a hardware signing file for a device) and from what is connected now. A key with both a signing key and a hardware signing file is signed on the device (upstream's rule), except an operational certificate, which the software key signs; with no device connected the plan refuses rather than falling back to the signing key. An owner the pool descriptor leaves to another signer (`ownerWitness` not `local`) is never signed here, even when its key is also in this workspace. When a key answers through another name the confirmation says so and names the record that signs. A key that is on a device while no device is connected is refused by the plan with `no hardware signer is configured`. A key that was ever a pool cold or committee cold key is never asked for over a network transport, whatever role the request names. The `--hardware` flags below keep working, and mean only where a NEW key is generated; `spo pool calidus sign` and the other signing commands have none. The Calidus signing command no longer reports a suspended hardware path: a Calidus key has no hardware form, so a hardware signing file alone is "no signing key".

**Key generation** takes `--hardware` (the new key is made on the device) and the variants of the key:

| Command | Hardware flags |
| --- | --- |
| `wallet new NAME` | `--hardware`, `--account N`, `--index N`, `--multisig` (purpose 1854H for the payment key), `--hybrid` (with `--stake`: payment key on the device, stake key in the workspace). Not with `--mnemonic`. |
| `pool keys generate POOL` | `--hardware`, `--index N` (path `1853H/1815H/0H/NH`) |
| `drep keys generate`, `committee keys generate-cold`, `committee keys generate-hot` | `--hardware`, `--account N`, `--index N` |
| `policy new NAME` | `--hardware` |
| `catalyst key new NAME` | `--hardware`, `--account N`, `--index N` (path `1694H/1815H/NH/0/N`); Ledger only. Not with `--mnemonic-in-fd`. |
| `pool calidus new NAME` | `--hardware` is refused: a Calidus key has no hardware path (`SPO-15-PRE-002`). |

`--multisig`, `--hybrid` and the path numbers without `--hardware` are refused.

**Signed messages and registrations.** A pool cold key on a Ledger or Keystone signs the Calidus registration (`pool calidus register-metadata`), and a stake key on a Ledger signs a Catalyst registration (`catalyst register`); see their sections. The profile of each device is one table in `spo/internal/domain/custody/hardware.go`, and what a row does not state is refused before the device is asked: Calidus keys on any device, Catalyst voting keys and CIP-36 signing on a Keystone or a Trezor, a message signed with a payment, stake or DRep key, and a Trezor for anything a Ledger-only row names. The Trezor derivation type (`cardano-hw-cli`'s `--derivation-type`) is not set: the specs do not mention it, so Trezor keys are made with the tool's default (checklist item 20).

**Transactions** need no flag: when a key of the transaction is held on a device, the body is first brought to the form the device accepts, so the summary you are shown carries the id of the body that is signed, then the device witnesses exactly that body and you confirm on the device. `pool opcert issue` for a hardware cold key is issued by the device and checked before it is stored. A hardware key cannot be combined with a key held in the workspace in one transaction, except where the specs allow it.

**Unrestricted mode.** A device signs a certificate or vote that is not its own only in unrestricted mode (`drep register`, `drep retire` and `vote submit` with several votes can need it). `--allow-unrestricted` does not allow it: it only starts a question that says what the mode means and asks yes or no, default No. `--yes` does not answer that question, and without a terminal the command refuses. Without the flag the question is never asked and consent is never given; a command that needs the mode then fails with `the hardware wallet can sign this transaction only in unrestricted mode`.

**Errors**, each with what to do next:

| Error | Meaning and remedy |
| --- | --- |
| no device | none answered in time: connect, unlock, open the Cardano app; `[hardware] wait_seconds` waits longer |
| device too old | update the Cardano app or firmware; the minimums are `[hardware] min_ledger`, `min_trezor`, `min_keystone` |
| rejected | you declined on the device; nothing was signed, submitted or stored |
| disconnected | the device went away; reconnect and run again |
| expert mode required | enable expert mode in the device's Cardano app and use `--allow-unrestricted` |
| no canonicalizer, mixed holders, not hardware-canonical | the build cannot drive a device, the keys cannot be mixed, or a body was not canonical (a fault; report it) |

## ADA Handles

A payment destination (`wallet send`, `wallet send-assets`, `wallet claim-rewards`, and `poll submit`), the rewards address of `catalyst register` and `spo address` accept an ADA Handle, `$name` or `$sub@name`, in any letter case. Capability `ada-handle`: light mode only (a handle is looked up on the chain; offline mode refuses with `ADA Handles can only be resolved with a chain provider, not offline`).

The Handle API is a third party, so its answer is checked against the chain before it is used: a root handle is looked up by who holds the handle asset (Koios `asset_addresses`) and the holder's outputs must hold it exactly once; a sub-handle is read from the Handle API and verified against the chain or the inline datum; anything unverifiable is refused. Only the current handle policy is trusted. **The confirmation shows both the handle and the address it resolved to** (`to  $alice (addr1...)`), before you are asked. The API root is the network's (`https://api.handle.me`, `https://preprod.api.handle.me`, `https://preview.api.handle.me`), or `[handles] url` in [config.toml](./config-toml.md).

## Pool BLS keys

### `pool bls generate POOL`

Generates the pool's BLS12-381 key pair (upstream `04f_genBLSKeys`) into the workspace; the signing key is sealed and never printed, the verification key is. Refused on `mainnet`: upstream ships the script in its testnet tree only, and the key is needed in a registration certificate only from protocol version 12. An existing BLS key is refused. Needs: `bls-keygen`.

## SPO polls

CIP-94 polls, upstream `13a` and `13b`. They need the chain (light mode): offline, `poll-question` is absent and the commands refuse before anything is asked.

### `poll show TXHASH`

Prints the question, the numbered options (from 0) and the question hash an answer commits to, with the source. The question is what the chain provider reported. Needs: `poll-question`.

### `poll answer TXHASH [--option N] [--out FILE] [--yes]`

Shows the poll, takes the option (`--option`, or asks), confirms it (default No; `--yes` answers the confirmation) and writes the answer metadata to `FILE` (default `spopoll_<hash>.cbor`; an existing file is not replaced). An option outside the poll is refused.

### `poll submit PAYER DESTINATION AMOUNT POOL [--poll TXHASH [--option N] | --metadata-file ANSWER]`

Sends the answer as a payment that carries it and that the pool's cold key co-signs (a required signer), so it is attributable to the pool. The answer is built here (`--poll`, option asked when not given) or read from a file (`--metadata-file`); a message does not count. The cold key must be in the workspace. All options and needs of `wallet send` apply.

## Output rules

No command prints a passphrase, a token or a signing key. The recovery key appears only in the one-time display of `init`, `store passphrase change`, `store recovery-key new` and `store recover` (or on the descriptor given), and is read only by `store recover`. Error messages never include them.

Text that a chain, a provider, a peer or a file chose (anchor URLs, pool tickers and names, action titles, provider error bodies, the lines of a transaction summary) is printed through one scheme, `platform/textsafe`: control characters (C0, DEL and C1), bidirectional and other invisible format characters, line separators and bytes that are not UTF-8 are written as `\u{hex}`. `Quote` (used by the party commands) also escapes the space, quote and backslash so a value is one word; `Text` (used by the summaries and provider errors) leaves them.

## Exit status

`0` on success, `1` on any error. The message is on stderr, prefixed `spo:`. `spo tx status` and `--wait` use other non-zero codes for their outcomes, listed under [`tx status`](#tx-status-and---wait-after-a-submission). `spo status --check` exits `30` when a KES key expires soon and `31` when one is urgent, expired or unknown (see [`status`](#status)). A check whose verdict is not OK (`pool opcert check`: FALSE or UNKNOWN) is an error, unlike upstream `04e`, which exits `0` after a FALSE verdict.

## Command index

Every command and flag of the release binary, written from the command tree (`go test ./cmd/spo -run TestCLIReference -update-reference` in `spo/`; a test fails when it is out of date). The sections above say what the commands do.

<!-- BEGIN generated command index: do not edit -->

### Flags of every command

- `--accept-rollback`: open a workspace file that is older than its recorded state (a deliberate restore of an older backup); never saved, and a warning is printed when used
- `--cold-passphrase-fd int`: read the cold-key passphrase (the sub-key of cold-role keys under the standard policy; not the workspace passphrase) from this inherited file descriptor instead of prompting
- `--fido2-device string`: the FIDO2 authenticator to use (a device path as fido2-token -L prints it); default: the only one connected
- `--fido2-pin-fd int`: read the authenticator PIN from this inherited file descriptor instead of prompting
- `--new-cold-passphrase-fd int`: read the NEW cold-key passphrase of a rotation from this inherited file descriptor instead of prompting
- `--passphrase-fd int`: read the workspace passphrase from this inherited file descriptor (trailing newline stripped) instead of prompting; there is no passphrase flag or variable
- `--pin string`: with -C naming a sealed layout (a directory with heads/ and no workspace file): the pin of the layout, which is opened read-only and is never trusted by its directory alone: &lt;workspace id&gt;:layout:&lt;sequence&gt;:&lt;head hash&gt; (what "store convert --to-layout" printed) or &lt;workspace id&gt;:ck:&lt;checkpoint key hash&gt;[:&lt;minimum sequence&gt;]. Some commands have a --pin of their own
- `--store string`: where the sealed workspace is, when not in the workspace directory: s3://bucket/prefix, or a directory (default: the variable SPO_STORE, then [store] location in config.toml); the settings stay in the workspace directory
- `--unlock string`: how to unlock the workspace: passphrase, fido2 (a daily authenticator), backend (a composite slot of a Vault or KMS factor AND its passphrase or authenticator) or recovery-composite (the recovery key typed at a prompt AND the second authenticator) (default: the passphrase when the workspace has a passphrase slot, else fido2)
- `-C, --workspace string`: workspace directory (holds workspace.spo and config.toml) (default `.`)

#### `spo action`

Governance actions: create action files, submit them

#### `spo action create <kind> <return> --anchor-url URL [--anchor-hash HEX] [--anchor-unverified] [kind flags]`

Write a governance action file (no transaction)

- `--add-key stringArray`: update-committee: a member to add, 56-digit key hash (repeatable)
- `--add-script stringArray`: update-committee: a member to add, 56-digit script hash (repeatable)
- `--allow-cost-model-length-change`: parameter-change: accept a cost model with another number of values than the current one in the provider's parameters (a new Plutus version's model does); without it the command is refused
- `--amount uint64`: treasury-withdrawal: the amount in lovelace
- `--anchor-hash string`: blake2b-256 hash of the anchor document, 64 hex digits; when the document is fetched its own hash replaces this one
- `--anchor-unverified`: go on although the author signatures (CIP-100) of the anchor document do not verify, do not cover all of it, or could not be checked: nothing then says who wrote the document. The output says why it is not verified
- `--anchor-url string`: URL of the CIP-100 anchor document of the action (CIP-108) (https:// or ipfs://, at most 128 characters); needs --anchor-hash where the document cannot be fetched
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--constitution-hash string`: new-constitution: its blake2b-256 hash, 64 hex digits (replaced by the document's own hash where it is fetched)
- `--constitution-url string`: new-constitution: the URL of the constitution document
- `--cost-model-file string`: parameter-change: a JSON file {"PlutusV1": [...], "PlutusV2": [...], "PlutusV3": [...]} of the cost models to set (the languages in it)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--param stringArray`: parameter-change: NAME=VALUE (repeatable); the names are listed in the help of this command
- `--remove-key stringArray`: update-committee: a member to remove, 56-digit key hash (repeatable)
- `--remove-script stringArray`: update-committee: a member to remove, 56-digit script hash (repeatable)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--term-epoch uint64`: update-committee: the epoch the terms of the added members end (default: the current epoch plus committeeMaxTermLength)
- `--threshold string`: update-committee: the new committee threshold, a fraction (2/3) or a decimal (0.67)
- `--to string`: treasury-withdrawal: the receiving stake address (default: the deposit-return address)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--version string`: hard-fork: the target protocol version, MAJOR or MAJOR.MINOR

#### `spo action submit <payer> <action-file>... [--guardrails-script FILE] [--allow-unverified] [--collect NAME] [--message TEXT]... [--yes] [--transfer-file PATH]`

Put governance action files on the chain in one transaction (pays the proposal deposits)

- `--allow-cost-model-length-change`: parameter-change: accept a cost model with another number of values than the current one in the provider's parameters (a new Plutus version's model does); without it the command is refused
- `--allow-unverified`: go on when the registration of the deposit-return stake address cannot be checked (no reader in this mode, or the source does not know the answer). A wrong answer only makes the ledger reject the transaction. The summary lists the check that was skipped
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--guardrails-script string`: the constitution's guardrails script, a PlutusScriptV3 .plutus file (default ./guardrails-script.plutus); read only when a proposal needs it
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo address <name|address> [--offline] [--transfer-file PATH]`

Show the UTxOs, assets and rewards of an address

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo asset`

Mint and burn native assets, and show their records

#### `spo asset burn <policy.asset> <amount> <payer> [--collect NAME] [--yes] [--transfer-file PATH]`

Burn an amount of an asset under a stored policy

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--input stringArray`: spend exactly this UTxO, TXHASH#INDEX (repeatable)
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--no-wait`: do not wait for the transaction to be confirmed: the record stays pending until spo tx settle applies it (this command waits by default in light and online mode)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo asset meta`

Token-registry metadata of an asset: generate the signed entry, check it against the registry

#### `spo asset meta check <policy.asset|subject>`

Compare the asset record with what the token registry serves

#### `spo asset meta generate <policy.asset> [--set FIELD=VALUE]... [--out FILE]`

Create or sign the token-registry entry (CIP-26) of an asset

- `--out string`: write the signed public entry to this new file (for the registry pull request)
- `--set stringArray`: set a field of the asset record before signing: metaName, metaDescription, metaDecimals, metaTicker, metaUrl, metaLogoPNG (repeatable)

#### `spo asset mint <policy.asset> <amount> <payer> [--collect NAME] [--yes] [--transfer-file PATH]`

Mint an amount of an asset under a stored policy

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--input stringArray`: spend exactly this UTxO, TXHASH#INDEX (repeatable)
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--no-wait`: do not wait for the transaction to be confirmed: the record stays pending until spo tx settle applies it (this command waits by default in light and online mode)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo asset settle [--dry-run] [--transfer-file PATH]`

Apply the confirmed results of queued transactions (mints, burns, pool registrations and retirements) from the transfer file

- `--accept-submitted`: TRUSTS THE SUBMIT ALONE: also apply updates whose transaction the file records as submitted but not as confirmed in a block
- `--discard-unmatched`: drop pending updates whose transaction this transfer file does not know (use after clearing the queue)
- `--dry-run`: show what would be applied or discarded, change nothing
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo asset show <policy.asset>`

Show the record of an asset: what was minted and burned

#### `spo capabilities`

List what this workspace's configuration can do, and what it cannot and why

#### `spo catalyst`

Project Catalyst voting keys, CIP-36 registration and voting power

#### `spo catalyst key`

Catalyst voting keys

#### `spo catalyst key new <name> [--mnemonic-in-fd N] [--account N] [--index N]`

Generate a Catalyst voting key from a mnemonic and print its public key

- `--account uint32`: account number of the derivation path
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--hardware`: make the key on a hardware wallet (Ledger, Trezor or Keystone, as the device allows); only its public key and path are stored
- `--index uint32`: address index of the derivation path
- `--mnemonic-in-fd int`: derive the key from a mnemonic read from this file descriptor (never from the command line or the environment); without it a fresh 24-word phrase is generated, stored sealed and not shown
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo catalyst key qrcode <name> [--pin-fd N] [--yes]`

Show the PIN-protected QR code of a voting key on the terminal for the Catalyst mobile app

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--pin-fd int`: read the four-digit PIN from this file descriptor (never from the command line)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--yes`: answer the confirmation (the code is drawn on a terminal only; this flag does not change that)

#### `spo catalyst register <stake-name> <rewards-address|name> --vote-key NAME[:WEIGHT]... [--nonce N] [--purpose N]`

Sign a Catalyst (CIP-36) registration with the stake key and store the metadata

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--nonce uint64`: registration nonce (default: the current slot)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--purpose uint64`: voting purpose (0 is Catalyst)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--vote-key stringArray`: a voting key to delegate to, NAME[:WEIGHT] (repeatable; weight defaults to 1)

#### `spo catalyst status (<voting-key> | --stake NAME | --registration NAME)`

Show the voting power and delegation the Catalyst service reports

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--registration string`: a stored registration
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--stake string`: a stake account of the workspace

#### `spo committee`

Constitutional committee member: keys, hot-key authorisation, status, resignation

#### `spo committee authorize <cold> <hot> <payer> [--message TEXT]... [--yes]`

Authorise a hot key for a committee cold key on the chain

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo committee keys`

Committee member keys

#### `spo committee keys export-key-cold <name> <file>`

Write the PUBLIC committee cold key, for the computer that builds a transaction

- `--overwrite`: replace the file

#### `spo committee keys export-key-hot <name> <file>`

Write the PUBLIC committee hot key, for the computer that builds a transaction

- `--overwrite`: replace the file

#### `spo committee keys generate-cold <name> [--mnemonic | --mnemonic-in-fd N] [--account N] [--index N]`

Generate a committee cold key pair and its hash

- `--account uint32`: account number of the derivation path (derived keys)
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--hardware`: make the key on a hardware wallet (Ledger, Trezor or Keystone, as the device allows); only its public key and path are stored
- `--index uint32`: address index of the derivation path (derived keys)
- `--mnemonic`: derive the key (CIP-1852) from a freshly generated 24-word mnemonic, stored sealed in the workspace and not shown
- `--mnemonic-in-fd int`: derive the key from a mnemonic read from this file descriptor (never from the command line or the environment)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo committee keys generate-hot <name> [--replace] [--mnemonic | --mnemonic-in-fd N] [--account N] [--index N]`

Generate a committee hot key pair and its hash

- `--account uint32`: account number of the derivation path (derived keys)
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--hardware`: make the key on a hardware wallet (Ledger, Trezor or Keystone, as the device allows); only its public key and path are stored
- `--index uint32`: address index of the derivation path (derived keys)
- `--mnemonic`: derive the key (CIP-1852) from a freshly generated 24-word mnemonic, stored sealed in the workspace and not shown
- `--mnemonic-in-fd int`: derive the key from a mnemonic read from this file descriptor (never from the command line or the environment)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--replace`: replace an existing hot key and its files (the answer to upstream's prompt, which defaults to No)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo committee keys import-key-cold <name> <file>`

Take in the PUBLIC committee cold key of a key that is on another computer

#### `spo committee keys import-key-hot <name> <file>`

Take in the PUBLIC committee hot key of a key that is on another computer

#### `spo committee merge <name> --from DIR [--as NAME]`

Declare a committee member of an upstream directory the same as one of this workspace

- `--as string`: the name of the other committee member in the directory (default: &lt;name&gt;)
- `--from string`: the upstream directory that holds the other committee member

#### `spo committee rename <old> <new>`

Give a committee member another name

#### `spo committee resign <cold> <payer> [--anchor-url URL --anchor-hash HEX] [--anchor-unverified] [--message TEXT]... [--yes]`

Resign a committee cold key on the chain

- `--anchor-hash string`: blake2b-256 hash of the anchor document, 64 hex digits; when the document is fetched its own hash replaces this one
- `--anchor-unverified`: go on although the author signatures (CIP-100) of the anchor document do not verify, do not cover all of it, or could not be checked: nothing then says who wrote the document. The output says why it is not verified
- `--anchor-url string`: URL of the CIP-100 anchor document of the resignation (CIP-100) (https:// or ipfs://, at most 128 characters); needs --anchor-hash where the document cannot be fetched
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo committee status <name|hash|id>`

What the chain says about a committee cold or hot credential

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo completion`

Generate the autocompletion script for the specified shell

#### `spo completion bash`

Generate the autocompletion script for bash

- `--no-descriptions`: disable completion descriptions

#### `spo completion fish`

Generate the autocompletion script for fish

- `--no-descriptions`: disable completion descriptions

#### `spo completion powershell`

Generate the autocompletion script for powershell

- `--no-descriptions`: disable completion descriptions

#### `spo completion zsh`

Generate the autocompletion script for zsh

- `--no-descriptions`: disable completion descriptions

#### `spo drep`

DReps: keys, register or update, status, retire

#### `spo drep export-key <name> <file>`

Write the PUBLIC DRep key, for the computer that builds a transaction

- `--overwrite`: replace the file

#### `spo drep import-key <name> <file>`

Take in the PUBLIC DRep key of a key that is on another computer

#### `spo drep keys`

DRep keys

#### `spo drep keys generate <name> [--mnemonic | --mnemonic-in-fd N] [--account N] [--index N]`

Generate the DRep key pair and its id

- `--account uint32`: account number of the derivation path (derived keys)
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--hardware`: make the key on a hardware wallet (Ledger, Trezor or Keystone, as the device allows); only its public key and path are stored
- `--index uint32`: address index of the derivation path (derived keys)
- `--mnemonic`: derive the key (CIP-1852) from a freshly generated 24-word mnemonic, stored sealed in the workspace and not shown
- `--mnemonic-in-fd int`: derive the key from a mnemonic read from this file descriptor (never from the command line or the environment)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo drep merge <name> --from DIR [--as NAME]`

Declare a DRep of an upstream directory the same as one of this workspace

- `--as string`: the name of the other DRep in the directory (default: &lt;name&gt;)
- `--from string`: the upstream directory that holds the other DRep

#### `spo drep register <name> <payer> [--anchor-url URL --anchor-hash HEX] [--anchor-unverified] [--allow-anchor-clear] [--first-registration] [--message TEXT]... [--yes] [--transfer-file PATH]`

Register a DRep, or update its anchor (pays the DRep deposit on registration)

- `--allow-anchor-clear`: let an update without an anchor replace the anchor the DRep has on chain with none
- `--allow-unrestricted`: ask to let the hardware wallet sign in unrestricted mode, in which the device cannot check what a certificate or vote does for its own keys (a hardware key paying for a DRep or vote it does not own). The flag allows nothing by itself: you are asked to confirm at the terminal (default No), and --yes does not answer that question
- `--anchor-hash string`: blake2b-256 hash of the anchor document, 64 hex digits; when the document is fetched its own hash replaces this one
- `--anchor-unverified`: go on although the author signatures (CIP-100) of the anchor document do not verify, do not cover all of it, or could not be checked: nothing then says who wrote the document. The output says why it is not verified
- `--anchor-url string`: URL of the CIP-100 anchor document of the DRep (CIP-119) (https:// or ipfs://, at most 128 characters); needs --anchor-hash where the document cannot be fetched
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--first-registration`: you say that this DRep was never registered. Asked for when no chain source can say it (Koios cannot); refused when one says that it is
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo drep rename <old> <new>`

Give a DRep another name

#### `spo drep retire <name> <payer> [--single-source] [--message TEXT]... [--yes] [--transfer-file PATH]`

Retire a DRep and reclaim its deposit

- `--allow-unrestricted`: ask to let the hardware wallet sign in unrestricted mode, in which the device cannot check what a certificate or vote does for its own keys (a hardware key paying for a DRep or vote it does not own). The flag allows nothing by itself: you are asked to confirm at the terminal (default No), and --yes does not answer that question
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--single-source`: accept a read that rests on ONE chain source: the deposit a DRep refund is computed from, or the committee state a resignation rests on, with no second independent source to corroborate it. A false answer from one provider can cost the deposit. The summary says the read rested on a single source
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo drep status <name|id>`

What the chain says about a DRep: registered, expired or not registered

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo help [command]`

Help about any command

#### `spo inbox`

What your peers sent you, and what waits for your decision

#### `spo inbox delete ID...`

Remove messages from the inbox

#### `spo inbox import FILE|DIR... [--as coordinator|signer]`

Read envelope files: what a peer sent, carried by hand

- `--as string`: read the files as this role only: coordinator or signer (default: each file as what it is)
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--inbox string`: the inbox directory (default: [party] inbox in config.toml, else party/inbox in the workspace)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--outbox string`: the outbox directory (default: [party] outbox in config.toml, else party/outbox in the workspace)
- `--own-snapshot string`: an offline snapshot (a transfer file) that YOU took on this machine, used as this signer's own view of the UTxOs. Never a file a coordinator or any other party sent: refused when it is in the sealed workspace, the party directories, a link, or not yours alone. Without it, light mode uses its own provider and offline mode has none
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo inbox list [--unread]`

What your peers sent you, and what waits for your decision

- `--unread`: leave out what you have read

#### `spo inbox read ID [--keep-unread]`

Read one message of the inbox

- `--keep-unread`: leave it, or make it again, unread

#### `spo init --network <mainnet|preprod|preview> [--mode online|light|offline]`

Create a sealed workspace in the workspace directory

- `--mode string`: online (a node socket: spo provider set node), light (Koios) or offline (no network, no sessions); asked at a terminal when not given (default `offline`)
- `--network string`: mainnet, preprod or preview
- `--policy string`: unlock policy: standard (passphrase and recovery key), hardware (FIDO2 authenticators; needs --fido2-device and --recovery-device) or strict (one authenticator, no recovery key) (default `standard`)
- `--recovery-device string`: the second authenticator of the recovery composite (--policy hardware)
- `--recovery-key-fd int`: write the recovery key to this inherited pipe or socket (never a file) instead of showing it (needs --passphrase-fd)
- `--recovery-pin-fd int`: read the PIN of the recovery authenticator from this file descriptor
- `--remove-unfinished`: confirm the removal of the unfinished workspace an interrupted `init --policy hardware\|strict` left (see the marker workspace.spo.init-pending)
- `--yes`: answer yes to the provider confirmation (the statement is still printed)
- `--yes-strict`: accept that a strict workspace has no recovery key

#### `spo key`

Signing keys kept in upstream's encrypted form

#### `spo key convert <key> [--password-fd N]`

Turn a key kept in upstream's encrypted form into a sealed signing key

- `--password-fd int`: read the upstream password from this inherited file descriptor (trailing newline stripped); there is no password flag or variable

#### `spo list`

List what this workspace holds, by name: wallets, stake accounts, pools, DReps, parties

#### `spo lost [--peer NAME]`

Print what to do when this computer, or a peer's, is lost or stolen

- `--peer string`: the peer whose device is lost

#### `spo message NAME [TEXT]... [--file FILE] [--days N]`

Send a text message to an enrolled party

- `--days int`: how long it may wait for the peer, 1 to 30 days (default `30`)
- `--file string`: read the text from this file

#### `spo mode`

The workspace's mode of operation

#### `spo mode set <online|light|offline>`

Change the mode in config.toml

#### `spo node`

Deliver the hot node keys to a block producer

#### `spo node export <pool> --recipient FILE --out DIR [--kes N] [--no-tpm-identity] [--reason TEXT]`

Seal a pool's KES key, VRF key and operational certificate to a block producer (age ciphertext only)

- `--kes int`: number of the KES key (default: the newest one that has a certificate)
- `--no-tpm-identity`: record that the producer's identity is not held in a TPM-bound credential
- `--out string`: directory for the three ciphertext files (new or empty)
- `--reason string`: the reason, recorded in the audit log
- `--recipient string`: file with the block producer's age X25519 public key (age1...)

#### `spo offline`

The air-gap transfer file: snapshot, queue, files

#### `spo offline add <name> [--address ADDR] [--transfer-file PATH] [--parameters FILE]`

Add the chain state of a stored address to the transfer file

- `--address string`: the address itself (bech32), when its keys are on the offline machine and this workspace does not hold it
- `--parameters string`: read the protocol parameters from this copy of the hosted light-mode document instead of from the chain provider
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo offline add-drep <name> <drep-id> [--transfer-file PATH] [--parameters FILE]`

Add the state of a DRep to the transfer file

- `--parameters string`: read the protocol parameters from this copy of the hosted light-mode document instead of from the chain provider
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo offline attach <file> [--name NAME] [--transfer-file PATH]`

Attach a small file to the transfer file

- `--name string`: store the file under this name (default: the file's name)
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo offline clear transactions|history|files [--yes] [--transfer-file PATH]`

Remove the queue, the history or the attached files from the transfer file

- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)
- `--yes`: do not ask before removing queued transactions or files

#### `spo offline execute [N] [--yes] [--transfer-file PATH]`

Submit the Nth queued transaction (default 1) through the chain provider

- `--no-wait`: do not wait for the confirmation of an entry that carries a pending record update (this command waits for it by default): spo tx settle records the confirmation later
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo offline extract [--dir DIR] [--overwrite] [--transfer-file PATH]`

Write the attached files out of the transfer file

- `--dir string`: directory to write into (default: extracted in the workspace)
- `--overwrite`: replace files that already exist in the directory
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo offline info [--transfer-file PATH]`

Show what the transfer file holds

- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo offline new [--transfer-file PATH] [--parameters FILE] [--yes]`

Start a new transfer file from the chain's protocol parameters

- `--parameters string`: read the protocol parameters from this copy of the hosted light-mode document instead of from the chain provider
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)
- `--yes`: replace a file that holds queued transactions or files without asking

#### `spo offline witness`

Signing requests inside the transfer file: add, list, sign, import

#### `spo offline witness add <name> [slot...] [--transfer-file PATH]`

Put the open signatures of a transaction into the transfer file

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo offline witness import [name...] [--overwrite] [--transfer-file PATH]`

Take the signed requests of the transfer file into their transactions

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--overwrite`: replace a signature that a slot already holds
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo offline witness list [--transfer-file PATH]`

List the signing requests in the transfer file and which are signed

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo offline witness sign [request] --key NAME [--transfer-file PATH]`

Sign a request in the transfer file, after reading what it does

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--key string`: the stored staking key that signs (NAME or NAME.staking), POOL.node for the cold key of a pool, or the name of the paying key
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo outbox`

What you sent your peers, and whether they have it

#### `spo outbox export DIR [--yes] [--resend-rotation]`

Write EVERY waiting envelope as a file in DIR

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--resend-rotation`: write the rotation announcements that were already written again (valid for 7 days after the rotation)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--yes`: write the envelopes of several recipients to one directory without asking

#### `spo outbox list [--waiting]`

What you sent your peers, and whether they have it

- `--waiting`: only what still waits

#### `spo outbox remove ID [--yes]`

Take something out of the outbox, so that it is not sent

- `--yes`: do not ask

#### `spo outbox retry [ID]`

Send something again: a file that was lost, or what a transport refused

#### `spo party`

Multi-party signing: identities, enrollment and signing requests

#### `spo party access NAME (--valid-for TIME | --always) [--yes]`

Say until when an enrolled party is let in

- `--always`: with no end
- `--valid-for string`: how long, from now: 45m, 4h or 30d
- `--yes`: do not ask

#### `spo party approve [ID]...`

Review a signing request again, answer yes or no, and sign it

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--full`: show every input, output and metadata entry, unfolded (the default folds long lists and the metadata to their first entries). The summary block is bounded per category: a category beyond its bound is refused in the block and approve then needs --full
- `--inbox string`: the inbox directory (default: [party] inbox in config.toml, else party/inbox in the workspace)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--outbox string`: the outbox directory (default: [party] outbox in config.toml, else party/outbox in the workspace)
- `--own-snapshot string`: an offline snapshot (a transfer file) that YOU took on this machine, used as this signer's own view of the UTxOs. Never a file a coordinator or any other party sent: refused when it is in the sealed workspace, the party directories, a link, or not yours alone. Without it, light mode uses its own provider and offline mode has none
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo party bind (--key NAME [--role payment|stake] | --print --wallet HEX | --import --sign1 HEX --cose-key HEX) [--lifetime-days N]`

Prove your wallet in advance: a wallet key signs that this device is yours

- `--cose-key string`: with --import: the COSE_Key the wallet returned, hex
- `--import`: import the external wallet's answer to the request printed last
- `--key string`: the name of a payment or stake key of this workspace, in the vault or on the hardware wallet
- `--lifetime-days int`: how long the binding is valid, 1 to 180 days (default 90)
- `--print`: print the statement for an external wallet to sign (CIP-30 signData) and keep the request for ten minutes
- `--role string`: the role of --key: payment or stake (default `payment`)
- `--sign1 string`: with --import: the COSE_Sign1 the wallet returned, hex
- `--wallet string`: with --print: the external wallet's key hash (56 hex) or address (hex) to sign for

#### `spo party card`

Link cards: meet a peer with one file each, and let your two devices reach each other

#### `spo party card access NAME FILE --valid-for TIME [--overwrite]`

Make an access card: it lets one party in for a time

- `--overwrite`: replace FILE
- `--valid-for string`: how long, from now: 45m, 4h or 30d

#### `spo party card export FILE [--for NAME] [--stake-key NAME]... [--no-proof] [--title TEXT] [--valid-for TIME] [--new-address] [--overwrite]`

Write this device's link card, to meet a peer

- `--for string`: seal the card to this enrolled party
- `--new-address`: make another address: a new relay region and a new shared key
- `--no-proof`: leave the standing wallet proof out
- `--overwrite`: replace FILE
- `--stake-key stringArray`: share the public stake key of this stake account (repeatable)
- `--title string`: a line under your name on a picture, such as your pool or your ADA Handle
- `--valid-for string`: how long the card is taken: 4h or 30d (default 7 days, a picture 365d)

#### `spo party card import FILE`

Import the link card of an enrolled party

#### `spo party card list`

Show with which enrolled parties link cards were exchanged

#### `spo party card scan FILE [--camera DEVICE] [--overwrite]`

Scan a link card with the camera, and keep it in FILE

- `--camera string`: the camera, such as /dev/video2 (default: the first that works)
- `--overwrite`: replace FILE

#### `spo party challenge NAME [--hours N]`

Ask a party to prove its wallet now, over a fresh random number

- `--hours int`: how long the party has to answer, 1 to 24 (default `1`)

#### `spo party connect COORDINATOR [--interactive]`

Deprecated, use spo session or spo serve: connect to a coordinator whose invitation you hold

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--full`: show every input, output and metadata entry, unfolded (the default folds long lists and the metadata to their first entries). The summary block is bounded per category: a category beyond its bound is refused in the block and approve then needs --full
- `--inbox string`: the inbox directory (default: [party] inbox in config.toml, else party/inbox in the workspace)
- `--interactive`: review and ask for approval here, as each request arrives (the same prompts as spo party approve)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--outbox string`: the outbox directory (default: [party] outbox in config.toml, else party/outbox in the workspace)
- `--own-snapshot string`: an offline snapshot (a transfer file) that YOU took on this machine, used as this signer's own view of the UTxOs. Never a file a coordinator or any other party sent: refused when it is in the sealed workspace, the party directories, a link, or not yours alone. Without it, light mode uses its own provider and offline mode has none
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo party cosign PAYLOAD --script FILE --key NAME [--role payment|stake]`

Sign another member's proof of a shared wallet

- `--key string`: a payment or stake key of this workspace that the script names
- `--role string`: the role of --key: payment or stake (default `payment`)
- `--script string`: your own copy of the wallet's native script

#### `spo party enroll FILE --as NAME --role ROLE... [--key-role R]... [--pool P]... [--shared-wallet W]... [--unscoped] [--binding BFILE] [--valid-for TIME]`

Enroll another party from its identity document

- `--as string`: the local name for this party (letters, digits, - and _)
- `--binding string`: the party's wallet binding file, given with its document
- `--key-role stringArray`: a key role this coordinator may ask for: stake, payment, pool-cold, drep, committee-cold, committee-hot, ... (repeatable)
- `--pool stringArray`: a pool a request may be about, pool1... or 56 hexadecimal characters (repeatable)
- `--role stringArray`: coordinator, signer or machine (repeatable)
- `--shared-wallet stringArray`: a shared wallet of yours that this coordinator may ask your payment key for, by name or script hash; needs --key-role payment (repeatable)
- `--unscoped`: also allow the parts of a body that name no pool: withdrawals, stake and vote delegations, DRep and committee certificates, and by file every payment-key request
- `--valid-for string`: enroll for a time: 45m, 4h or 30d (default: with no end)

#### `spo party events [--noise] [--limit N]`

Show the multi-party audit log

- `--limit int`: show only the last N events
- `--noise`: show the refusals that failed before the signature step

#### `spo party export FILE [--binding BFILE] [--overwrite]`

Write this workspace's public identity document

- `--binding string`: also write this device's wallet binding to BFILE
- `--overwrite`: replace FILE (and BFILE) if it exists

#### `spo party hold`

Keeper peers: let a party keep mail for another who is away

#### `spo party hold allow HOLDER --for NAME | --for-all [--yes]`

Allow a party to hold the mail between you and another party

- `--for string`: the party at the other end of the mail
- `--for-all`: every party enrolled now; each pair is listed before you are asked
- `--yes`: do not ask (what the holder learns is still printed)

#### `spo party hold deny HOLDER --for NAME | --for-all`

Take back what spo party hold allow gave

- `--for string`: the party at the other end of the mail
- `--for-all`: every party you allowed HOLDER for

#### `spo party hold list`

Who may hold your mail, for whom you hold, and what you hold now

#### `spo party hold offer NAME NAME`

Offer to hold the mail between two parties on this device

#### `spo party hold withdraw NAME NAME`

Stop holding the mail between two parties

#### `spo party inbox`

The older path of spo inbox import

#### `spo party inbox import FILE|DIR... [--as coordinator|signer]`

Read envelope files: what a peer sent, carried by hand

- `--as string`: read the files as this role only: coordinator or signer (default: each file as what it is)
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--inbox string`: the inbox directory (default: [party] inbox in config.toml, else party/inbox in the workspace)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--outbox string`: the outbox directory (default: [party] outbox in config.toml, else party/outbox in the workspace)
- `--own-snapshot string`: an offline snapshot (a transfer file) that YOU took on this machine, used as this signer's own view of the UTxOs. Never a file a coordinator or any other party sent: refused when it is in the sealed workspace, the party directories, a link, or not yours alone. Without it, light mode uses its own provider and offline mode has none
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo party init [--label TEXT] [--tailcat=false]`

Create this workspace's party identity

- `--label string`: the name peers see for this identity (default: the workspace directory's name)
- `--tailcat`: make the tailcat node key that connecting to peers needs (default: yes in online and light mode, no in offline mode); --tailcat=false makes an identity for files only

#### `spo party list [--handles]`

List the enrolled parties and the wallets they have proven

- `--handles`: look the ADA Handle of each proven address up at the chain provider

#### `spo party outbox`

The older path of spo outbox: export, retry, status

#### `spo party outbox export DIR [--yes] [--resend-rotation]`

Write EVERY waiting envelope as a file in DIR

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--resend-rotation`: write the rotation announcements that were already written again (valid for 7 days after the rotation)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--yes`: write the envelopes of several recipients to one directory without asking

#### `spo party outbox retry [ID]`

Send something again: a file that was lost, or what a transport refused

#### `spo party outbox status [--waiting]`

What you sent your peers, and whether they have it

- `--waiting`: only what still waits

#### `spo party proof`

Renew and withdraw wallet proofs after enrollment: send, ask, accept, reject, revoke

#### `spo party proof accept NAME [--binding BFILE]`

Record a peer's newer wallet proof, after you confirm its fingerprint

- `--binding string`: a wallet binding file (spo party export FILE --binding BFILE) instead of the one that was sent

#### `spo party proof ask [NAME]...`

Ask peers for a newer wallet proof before theirs ends

#### `spo party proof reject NAME`

Drop a peer's newer wallet proof, or its question for one of yours

#### `spo party proof revoke (--key NAME [--role payment|stake] | --print --wallet HEX | --import --sign1 HEX --cose-key HEX | --by-device) [--of NAME | --all-devices] [--to NAME]... [--yes]`

Withdraw your wallet's word for a device, and tell the peers

- `--all-devices`: every device this wallet key vouched for
- `--by-device`: withdraw this device's wallet proofs with the device's own key, without the wallet key
- `--cose-key string`: with --import: the COSE_Key the wallet returned, hex
- `--import`: import the external wallet's answer to the request printed last
- `--key string`: the name of a payment or stake key of this workspace, in the vault or on the hardware wallet
- `--of string`: another device of yours, by the name you enrolled it under (default: this device)
- `--print`: print the statement for an external wallet to sign (CIP-30 signData) and keep the request for ten minutes
- `--role string`: the role of --key: payment or stake (default `payment`)
- `--sign1 string`: with --import: the COSE_Sign1 the wallet returned, hex
- `--to stringArray`: tell only this enrolled party (repeatable; default: every active one)
- `--wallet string`: with --print: the external wallet's key hash (56 hex) or address (hex) to sign for
- `--yes`: do not ask

#### `spo party proof send [NAME]...`

Send this device's wallet proof to the parties that enrolled it

#### `spo party prove [NAME] [--key K [--role payment|stake]]... [--script FILE] [--address ADDR] [--print --wallet HEX | --import --sign1 HEX --cose-key HEX]`

Answer a party that asked for a wallet proof

- `--address string`: also show the peer this address of the wallet (bech32); it is needed for an ADA Handle to be found
- `--cose-key stringArray`: with --import: the COSE_Key of the --sign1 in the same place, hex
- `--import`: answer with signatures made elsewhere
- `--key stringArray`: a payment or stake key of this workspace, in the vault or on the hardware wallet (repeatable with --script)
- `--print`: print the text to sign, for the wallet's own software (CIP-30 signData) or a co-signer
- `--role string`: the role of each --key: payment or stake (default `payment`)
- `--script string`: the wallet is this script: a native script (JSON) or a Plutus script file
- `--sign1 stringArray`: with --import: a COSE_Sign1, hex (repeatable with --script)
- `--wallet string`: with --print: the external wallet's key hash (56 hex) or address (hex)
- `--wallet-kind string`: with --import: say that the key is in software or on hardware; the peer sees it as your word
- `--yes`: send an answer that does not prove the wallet without asking

#### `spo party refuse ID [--reason TEXT]`

Decline a signing request

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--inbox string`: the inbox directory (default: [party] inbox in config.toml, else party/inbox in the workspace)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--outbox string`: the outbox directory (default: [party] outbox in config.toml, else party/outbox in the workspace)
- `--own-snapshot string`: an offline snapshot (a transfer file) that YOU took on this machine, used as this signer's own view of the UTxOs. Never a file a coordinator or any other party sent: refused when it is in the sealed workspace, the party directories, a link, or not yours alone. Without it, light mode uses its own provider and offline mode has none
- `--reason string`: why, for your own log (never sent)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo party request`

Ask enrolled signers for signatures (coordinator)

#### `spo party request export POOL|NAME [--out DIR] [--purpose TEXT] [--renew]`

Write the signing requests of an open collection as files

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--out string`: directory to write the request files to (default: the party outbox)
- `--purpose string`: what this is for, as you tell the signer (a claim; the signer decodes the body itself)
- `--renew`: send a new request for a slot that already has one outstanding
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo party request queue POOL|NAME [--purpose TEXT] [--renew]`

Seal the signing requests of an open collection into the outbox, for a session to deliver

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--purpose string`: what this is for, as you tell the signer (a claim; the signer decodes the body itself)
- `--renew`: send a new request for a slot that already has one outstanding
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo party requests`

List the signing requests waiting for a decision

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--inbox string`: the inbox directory (default: [party] inbox in config.toml, else party/inbox in the workspace)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--outbox string`: the outbox directory (default: [party] outbox in config.toml, else party/outbox in the workspace)
- `--own-snapshot string`: an offline snapshot (a transfer file) that YOU took on this machine, used as this signer's own view of the UTxOs. Never a file a coordinator or any other party sent: refused when it is in the sealed workspace, the party directories, a link, or not yours alone. Without it, light mode uses its own provider and offline mode has none
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo party review ID`

Show a signing request in full: what the transaction does and whose money moves

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--full`: show every input, output and metadata entry, unfolded (the default folds long lists and the metadata to their first entries). The summary block is bounded per category: a category beyond its bound is refused in the block and approve then needs --full
- `--inbox string`: the inbox directory (default: [party] inbox in config.toml, else party/inbox in the workspace)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--outbox string`: the outbox directory (default: [party] outbox in config.toml, else party/outbox in the workspace)
- `--own-snapshot string`: an offline snapshot (a transfer file) that YOU took on this machine, used as this signer's own view of the UTxOs. Never a file a coordinator or any other party sent: refused when it is in the sealed workspace, the party directories, a link, or not yours alone. Without it, light mode uses its own provider and offline mode has none
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo party revoke NAME`

Revoke an enrolled party

- `--yes`: do not ask

#### `spo party rotate [--label TEXT] [--tailcat] [--link] [--yes]`

Replace this workspace's party identity and announce the new one to the enrolled parties

- `--label string`: the label peers see for the new identity (default: the old label)
- `--link`: first hand the announcement to the peers that are online, over the peer link
- `--tailcat`: a new tailcat node key: the first one of an identity that has none, or in place of one that may be in other hands
- `--yes`: do not ask whether to replace the identity

#### `spo party rotation`

Announcements that an enrolled party replaced its identity: list, accept, reject

#### `spo party rotation accept NAME [--binding BFILE]`

Replace an enrolled party's identity by the one it announced, after you confirm the new fingerprint

- `--binding string`: the new identity's wallet binding file

#### `spo party rotation list`

List the announcements that wait for your confirmation

#### `spo party rotation reject NAME`

Drop an announcement; the enrollment stays as it is

#### `spo party scope NAME --key-role R... [--pool P]... [--shared-wallet W]... [--unscoped]`

Change what an enrolled coordinator may ask of this machine

- `--key-role stringArray`: a key role this coordinator may ask for: stake, payment, pool-cold, drep, committee-cold, committee-hot, ... (repeatable)
- `--pool stringArray`: a pool a request may be about, pool1... or 56 hexadecimal characters (repeatable)
- `--shared-wallet stringArray`: a shared wallet of yours that this coordinator may ask your payment key for, by name or script hash; needs --key-role payment (repeatable)
- `--unscoped`: also allow the parts of a body that name no pool: withdrawals, stake and vote delegations, DRep and committee certificates, and by file every payment-key request

#### `spo party serve [--invite NAME]... [--outbox DIR]`

Deprecated, use spo session or spo serve: serve requests to signers that hold an invitation

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--invite stringArray`: write an invitation (the sealed tailcat address) for this enrolled signer (repeatable)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--outbox string`: where invitations are written (default: [party] outbox, else party/outbox in the workspace)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo party show [NAME] [--handles]`

Show this workspace's party identity, or what is known of a party and its wallet

- `--handles`: look the ADA Handle of the proven address up at the chain provider

#### `spo policy`

Native asset minting policies

#### `spo policy export-key <name> <file>`

Write the PUBLIC policy key, for the computer that builds a transaction

- `--overwrite`: replace the file

#### `spo policy import-key <name> <file>`

Take in the PUBLIC policy key of a key that is on another computer

- `--valid-until uint64`: the slot at which the policy ends, as spo policy new --lifetime printed it (default: a policy without a time limit)

#### `spo policy merge <name> --from DIR [--as NAME]`

Declare a policy of an upstream directory the same as one of this workspace

- `--as string`: the name of the other policy in the directory (default: &lt;name&gt;)
- `--from string`: the upstream directory that holds the other policy

#### `spo policy new <name> [--lifetime SLOTS]`

Create a minting policy: a key, the script that requires its signature, the policy id

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--hardware`: make the key on a hardware wallet (Ledger, Trezor or Keystone, as the device allows); only its public key and path are stored
- `--lifetime uint64`: make the policy expire this many slots from now (default: never)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo policy rename <old> <new>`

Give a policy another name

#### `spo poll`

SPO polls (CIP-94): show, answer, submit

#### `spo poll answer <txhash> [--option N] [--out FILE] [--yes]`

Write the answer metadata file for one option of a poll

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--option int`: the option number to answer (default: asked)
- `--out string`: file to write (default spopoll_&lt;hash&gt;.cbor)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--yes`: answer yes to the confirmation of the option

#### `spo poll show <txhash>`

Show the question and numbered options of the poll a transaction published

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo poll submit <payer> <destination> <amount> <pool> [--poll TXHASH [--option N] | --metadata-file ANSWER] [--yes]`

Send a poll answer: a payment that carries it and that the pool's cold key co-signs

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--input stringArray`: spend exactly this UTxO, TXHASH#INDEX (repeatable)
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--only-utxo-with-asset stringArray`: spend only UTxOs that hold this asset: a policy id, or a policy id and the asset name in hex (repeatable)
- `--option int`: the option number to answer with --poll (default: asked)
- `--poll string`: build the answer here for the poll published by this transaction
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--skip-utxo-with-asset stringArray`: never spend UTxOs that hold this asset: a policy id, or a policy id and the asset name in hex (repeatable)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--utxo-limit string`: spend at most this many UTxOs of the source
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve the transaction without asking (the summary is still printed)

#### `spo pool`

Pool keys, certificates and registration

#### `spo pool bls`

Pool BLS keys (testnet only)

#### `spo pool bls generate <pool>`

Generate the BLS key pair a pool registration needs from protocol version 12 (testnet only)

#### `spo pool calidus`

The Calidus pool key (CIP-151): generate it, register it, look it up

#### `spo pool calidus new <name> [--mnemonic-in-fd N] [--account N] [--index N]`

Generate a Calidus key from a mnemonic and print its id

- `--account uint32`: account number of the derivation path
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--hardware`: make the key on a hardware wallet (Ledger, Trezor or Keystone, as the device allows); only its public key and path are stored
- `--index uint32`: address index of the derivation path
- `--mnemonic-in-fd int`: derive the key from a mnemonic read from this file descriptor (never from the command line or the environment); without it a fresh 24-word phrase is generated, stored sealed and not shown
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo pool calidus register-metadata <calidus-name> <pool> [--nonce N] [--yes]`

Sign the Calidus registration with the pool cold key and store the metadata

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--nonce uint64`: registration nonce (default: the current slot)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--yes`: continue to the hardware wallet without asking (only when the cold key is on a device)

#### `spo pool calidus sign <calidus-name> <text>`

Sign a text with the Calidus key

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo pool calidus status <calidus-id|public-key|pool|name|all>`

List the Calidus keys registered on chain for a pool or a key

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo pool cert`

The pool registration certificate

#### `spo pool cert generate <pool> [--raise-cost] [--accept-ticker] [--protection-key-fd N]`

Make the pool metadata, the pool id files and the registration certificate from the descriptor

- `--accept-ticker`: accept the ticker with disallowed characters replaced by _
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--protection-key-fd int`: read the registration protection key from this inherited file descriptor
- `--raise-cost`: raise poolCost to the protocol's minimum pool cost when it is below it
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo pool descriptor`

The pool descriptor (&lt;pool&gt;.pool.json): new, show, set

#### `spo pool descriptor new <pool>`

Write a template pool descriptor into the workspace

- `--cost string`: fixed cost per epoch, in lovelace
- `--extended-meta-url string`: URL of the extended metadata (empty for none)
- `--margin string`: margin, a decimal from 0.00 to 1.00
- `--meta-description string`: metadata description (at most 255 characters)
- `--meta-homepage string`: metadata homepage URL
- `--meta-name string`: metadata name (at most 50 characters)
- `--meta-ticker string`: metadata ticker (3 to 5 letters or digits)
- `--meta-url string`: URL where &lt;pool&gt;.metadata.json will be published (at most 128 characters)
- `--owner stringArray`: owner stake account NAME or NAME:WITNESS, witness "local" or "external" (repeatable)
- `--pledge string`: pledge, in lovelace
- `--relay stringArray`: relay TYPE:ENTRY:PORT (repeatable)
- `--reward string`: name of the reward account

#### `spo pool descriptor set <pool> KEY=VALUE...`

Change operator fields of the pool descriptor

#### `spo pool descriptor show <pool>`

Print the pool descriptor (without the registration protection key)

#### `spo pool export-info <pool-id> <file> [--attach] [--transfer-file PATH]`

Write a pool's public registration data to a file, for an offline import

- `--attach`: also add the file to the offline transfer file
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo pool export-key <pool> <file>`

Write the PUBLIC cold key of a pool, for the computer that builds its registration

- `--overwrite`: replace the file

#### `spo pool import <name> <pool-id|info.json> [--cold FILE] [--vrf FILE] [--account NAME:PAYMENT_SKEY:STAKE_SKEY]... [--dry-run] [--continue] [--accept-metadata-mismatch] [--transfer-file PATH]`

Bring a pool that was set up elsewhere into the workspace, from the chain or an info file

- `--accept-metadata-mismatch`: take published metadata that does not hash to the registered hash (default: show both hashes and ask, default No)
- `--account stringArray`: an owner or rewards account's keys: NAME:PAYMENT_SKEY or NAME:PAYMENT_SKEY:STAKE_SKEY, files (repeatable)
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--cold string`: the pool's cold signing key file (node.skey)
- `--continue`: go on when other artefacts of the pool already exist (adds to them; the descriptor is never replaced)
- `--dry-run`: check everything and print what would be imported; write nothing
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--single-source`: go on when the pool's registration data rests on ONE provider (no second provider reads pools, or it does not answer); recorded in the audit log. A disagreement between two providers is never overridden
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--vrf string`: the pool's VRF signing key file (vrf.skey)
- `--yes`: confirm the data shown (reward address, owners, margin, cost, pledge, relays) without asking

#### `spo pool import-key <pool> <file>`

Take in the PUBLIC cold key of a pool whose cold key is on another computer

#### `spo pool kes`

KES key rotation

#### `spo pool kes generate <pool>`

Generate the KES key pair for the next operational certificate

#### `spo pool keys`

Pool cold keys

#### `spo pool keys generate <pool> [--hardware [--index N]]`

Generate the cold key pair and the operational certificate issue counter

- `--hardware`: make the key on a hardware wallet (Ledger, Trezor or Keystone, as the device allows); only its public key and path are stored
- `--index uint32`: index of the hardware derivation path

#### `spo pool merge <name> --from DIR [--as NAME]`

Declare a pool of an upstream directory the same as one of this workspace

- `--as string`: the name of the other pool in the directory (default: &lt;name&gt;)
- `--from string`: the upstream directory that holds the other pool

#### `spo pool metadata`

The pool metadata to publish

#### `spo pool metadata show <pool> [--extended]`

Print &lt;pool&gt;.metadata.json (or the extended metadata) for publishing at poolMetaUrl

- `--extended`: the extended metadata instead

#### `spo pool opcert`

Operational certificates

#### `spo pool opcert check [<pool>] [--next] [--opcert-file FILE] [--number N]`

Check an operational certificate against the chain

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--next`: check that the counter is the chain's plus one (a certificate about to be installed)
- `--number int`: check the stored certificate with this number (default: the newest)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--opcert-file string`: check this certificate file instead of a stored one
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--single-source`: go on when a second provider is not configured (issue requires this) or does not answer; the counter then rests on ONE source and the acknowledgement is recorded in the audit log. A disagreement between two sources, including one that differs by one, is never overridden

#### `spo pool opcert counter <pool|pool-id>`

Show the operational certificate counter of a pool on the chain

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--single-source`: go on when a second provider is not configured (issue requires this) or does not answer; the counter then rests on ONE source and the acknowledgement is recorded in the audit log. A disagreement between two sources, including one that differs by one, is never overridden

#### `spo pool opcert issue <pool>`

Issue the operational certificate for the waiting KES key, or for one a KES agent holds

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--counter uint64`: issue with this counter instead of the stored one (also creates a missing counter file)
- `--kes-vkey-file string`: certify the KES key of this verification key file, made by a KES agent, instead of the waiting one (needs --out)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--out string`: write the certificate for --kes-vkey-file to this new file
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--single-source`: go on when a second provider is not configured (issue requires this) or does not answer; the counter then rests on ONE source and the acknowledgement is recorded in the audit log. A disagreement between two sources, including one that differs by one, is never overridden

#### `spo pool opcert new-counter <pool>`

Create the issue counter of a pool that has none

- `--value uint64`: the next issue number

#### `spo pool register <pool> <payer> [--first-registration] [--type REG|REREG] [--allow-unverified] [--single-source] [--allow-pending] [--valid-for 3d] [--message TEXT]...`

Register or update a pool: one transaction, signed by the cold key, the payer and every owner

- `--allow-pending`: leave the slots of signers that are not in this workspace open, write their witness transfer files and exit 0 while waiting
- `--allow-unverified`: go on when the chain could not say whether the pool is registered: the type then comes from the descriptor. A wrong type only makes the ledger reject the transaction. The summary lists every check that was skipped
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--first-registration`: you say that this pool was never registered. Asked for when no chain source can say it (Koios cannot); refused when one, or the descriptor, says that it was
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--no-wait`: do not wait for the transaction to be confirmed: the record stays pending until spo tx settle applies it (this command waits by default in light and online mode)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--single-source`: accept a registration state that rests on ONE chain source. A false answer decides wrongly between registration and re-registration. The summary says so
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--type string`: force the registration type: REG (first registration, pays the deposit) or REREG (re-registration)
- `--valid-for string`: how long the transaction is valid, for example 36h or 3d, at most 7d (default: 100000 slots, about 27h)
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: not accepted: this command is always asked

#### `spo pool rename <old> <new>`

Give a pool another name

#### `spo pool retire <pool> <payer> [--message TEXT]...`

Send the retirement certificate: one transaction, signed by the payer and the pool cold key

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--no-wait`: do not wait for the transaction to be confirmed: the record stays pending until spo tx settle applies it (this command waits by default in light and online mode)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: not accepted: this command is always asked

#### `spo pool retire-cert <pool> [--epoch N]`

Make the retirement certificate of a pool (no transaction)

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--epoch uint64`: retire at this epoch (default: the next one)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo pool status <pool|pool-id>`

Is the pool registered on the chain? (the facts, with their source)

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo pool vrf`

Pool VRF keys

#### `spo pool vrf generate <pool>`

Generate the VRF key pair

#### `spo pool witness`

Witnesses of an open registration: export, sign, import, status, info, assign, clear

#### `spo pool witness assign <pool> <owner> <party|external>`

Change who is asked for the open signature of an owner

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo pool witness clear <pool> [--yes]`

Discard the open witness collection of a pool

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--yes`: answer yes to the question

#### `spo pool witness export <pool> <slot> <file>`

Write the witness transfer file of an open slot, for its signer to sign

- `--overwrite`: replace the file

#### `spo pool witness import <pool> <file> [--overwrite]`

Take a signed witness transfer file into the open collection

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--overwrite`: replace a witness the slot already holds
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo pool witness info <pool>`

Report the witness collection of a pool: state, window and which slots are signed

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--watch`: stay, and show the signatures again as each comes in

#### `spo pool witness sign <file> --key NAME`

Sign a witness transfer file with the stored key it asks for (on the signer's machine)

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--key string`: the stored staking key that signs (NAME or NAME.staking), the name of the paying key, or the key with its ending: POOL.node, NAME.drep, NAME.cc-cold, NAME.cc-hot, POLICY.policy
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo pool witness status <pool>`

Show the open witness collection: state, expiry and which slots are signed

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo provider`

Chain provider settings

#### `spo provider order <node|koios|ogmios>...`

Set the order of preference among the configured providers

#### `spo provider set koios [--url URL]
  spo provider set demeter --url URL
  spo provider set ogmios --url URL
  spo provider set node <socket path | tcp://host:port> [--timeout-seconds N]`

Name a chain provider of this workspace

- `--timeout-seconds int`: node only: bound each operation against the node (default 30)
- `--url string`: endpoint (koios: default the network's public API; demeter, ogmios: required)
- `--yes`: answer yes to the confirmation (the statement is still printed)

#### `spo provider token`

API tokens of chain providers

#### `spo provider token clear <koios|demeter|ogmios>`

Remove a stored provider API token

#### `spo provider token set <koios|demeter|ogmios> [--token-fd N]`

Store a provider's API token in the sealed workspace

- `--token-fd int`: read the token from this inherited file descriptor

#### `spo relay`

Run your group's own relay, so that no public one carries your tunnels

#### `spo relay allow PASS --as NAME`

Admit a member, or take a new pass of one

- `--as string`: your name for the member (required)

#### `spo relay check`

Ask the private relay whether it admits this device and its peers

#### `spo relay deny NAME`

Stop admitting a member

#### `spo relay init --host HOST [--port N] [--stun-port N]`

Make a relay in this directory, and print its address

- `--host string`: the DNS name or IPv4 address under which members reach this machine (required)
- `--port int`: the TCP port that members connect to (default `443`)
- `--stun-port int`: the UDP port that members ask for their own address (STUN) (default `3478`)

#### `spo relay pass FILE [--overwrite]`

Write the pass that lets your peers reach this device through a private relay

- `--overwrite`: replace FILE if it exists

#### `spo relay serve [--listen ADDR] [--stun-listen ADDR]`

Run the relay until it is stopped

- `--listen string`: the TCP address to bind, such as :8443 or 192.0.2.7:443 (default: the port of the relay's address)
- `--stun-listen string`: the UDP address to bind for STUN (default: the STUN port of the relay's address)

#### `spo relay show`

Print the relay's address and its members

#### `spo serve`

Stay reachable for your peers with nobody at the keyboard (service mode)

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--check`: check the settings and that the workspace is in reach, then exit; nothing is unlocked, changed or served
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--own-snapshot string`: an offline snapshot that YOU took on this machine, as this signer's own view of the UTxOs (as for spo party review). Without it, light mode uses its own provider; with neither, a signing request that arrives is refused, because a network peer must not make you sign blind
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo session`

Meet your peers now: show who is online, deliver the outbox, receive the inbox

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--own-snapshot string`: an offline snapshot that YOU took on this machine, as this signer's own view of the UTxOs (as for spo party review). Without it, light mode uses its own provider; with neither, a signing request that arrives is refused, because a network peer must not make you sign blind
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo stake`

Stake addresses: register, delegate, vote-delegate, deregister, status

#### `spo stake delegate <delegator-name> <pool-id|pool-name> [--payer NAME] [--message TEXT]... [--yes] [--allow-unverified] [--single-source]
  spo stake delegate <delegator-name> --stored-cert [--payer NAME] ...`

Delegate a stake account to a pool

- `--allow-unverified`: go on when a chain check cannot be made (no reader in this mode, or the source does not know the answer): the stake address registration state, the pool or DRep registration. A wrong answer only makes the ledger reject the transaction. The summary lists every check that was skipped
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--payer string`: name of the stored address that pays the fee
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--single-source`: accept a read that rests on ONE chain source: the reward balance, the deposit or the pool registration, with no second independent source to corroborate it. A false answer from one provider can cost the deposit or the rewards. The summary says the read rested on a single source
- `--stored-cert`: use the stored &lt;delegator-name&gt;.deleg.cert (made by spo stake delegation-cert) instead of making one
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo stake delegation-cert <pool-id|pool-name> <delegator-name>`

Make the pool delegation certificate of a stake account (no chain, no transaction)

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo stake deregister <stake-name> <payer-name> [--message TEXT]... [--yes] [--single-source] [--transfer-file PATH]`

Deregister a stake address and take back the key deposit

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--single-source`: accept a read that rests on ONE chain source: the reward balance, the deposit or the pool registration, with no second independent source to corroborate it. A false answer from one provider can cost the deposit or the rewards. The summary says the read rested on a single source
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo stake export-key <name> <file>`

Write the PUBLIC stake key of an account, to give to another operator

- `--overwrite`: replace the file

#### `spo stake import-key <name> <file>`

Take in the PUBLIC stake key of an owner who signs on another device

#### `spo stake register <stake-name> <payer-name> [--message TEXT]... [--yes] [--allow-unverified] [--transfer-file PATH]`

Register a stake address on the chain (pays the key deposit)

- `--allow-unverified`: go on when a chain check cannot be made (no reader in this mode, or the source does not know the answer): the stake address registration state, the pool or DRep registration. A wrong answer only makes the ledger reject the transaction. The summary lists every check that was skipped
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo stake status <stake-name|stake-address> [--transfer-file PATH]`

Show the on-chain state of a stake address

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo stake vote-delegate <delegator-name> <drep-id|always-abstain|always-no-confidence> [--payer NAME] [--message TEXT]... [--yes] [--allow-unverified]
  spo stake vote-delegate <delegator-name> --stored-cert [--payer NAME] ...`

Delegate the votes of a stake account to a DRep or a predefined choice

- `--allow-unverified`: go on when a chain check cannot be made (no reader in this mode, or the source does not know the answer): the stake address registration state, the pool or DRep registration. A wrong answer only makes the ledger reject the transaction. The summary lists every check that was skipped
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--payer string`: name of the stored address that pays the fee
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--stored-cert`: use the stored &lt;delegator-name&gt;.vote-deleg.cert (made by spo stake vote-delegation-cert) instead of making one
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo stake vote-delegation-cert <drep-id|always-abstain|always-no-confidence> <delegator-name>`

Make the vote delegation certificate of a stake account (no transaction)

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo status [--check] [--format text|json] [--pool NAME]... [--soon-days N] [--urgent-days N]`

What needs attention: KES keys that expire, transactions that wait for confirmation, mail that waits

- `--byron-genesis string`: path of a Byron genesis file, for a private network
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset)
- `--check`: exit 30 when the worst pool is soon, 31 when it is urgent, expired or unknown, 0 otherwise
- `--format string`: text, or json (a stable shape, docs/reference/spo-cli.md) (default `text`)
- `--pool stringArray`: only this pool (repeat for more); a pool the workspace does not hold is an error
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--soon-days int`: a key with this many days left or fewer is soon (default `14`)
- `--urgent-days int`: a key with this many days left or fewer is urgent (fewer than --soon-days) (default `3`)

#### `spo store`

Check, back up and manage the sealed workspace

#### `spo store attach <location> [--network <name>]`

Set this computer up for a workspace that is kept elsewhere

- `--device string`: a name for this computer that others see while it holds the workspace (1 to 32 of A-Z a-z 0-9 . _ -); none is sent unless given
- `--head string`: SEQUENCE:MAC of a state you know; one that does not contain it is refused
- `--mode string`: mode for a new config.toml: offline, light or online (light needs a provider; set it afterwards) (default `offline`)
- `--network string`: network for a new config.toml when the directory has none
- `--pin string`: the long-lived pin &lt;workspace id&gt;:ck:&lt;key hash&gt;[:&lt;minimum sequence&gt;]; a state that does not contain a checkpoint signed by that key is refused

#### `spo store backup [<dest>] [--sink <URL>]`

Write a consistent copy of the workspace, then verify the copy

- `--checkpoint-device string`: the checkpoint authenticator (a device path as fido2-token -L prints it); default: the only one connected
- `--checkpoint-pin-fd int`: read the PIN of the checkpoint authenticator from this inherited file descriptor instead of prompting
- `--no-checkpoint`: do not sign a checkpoint although the workspace has a checkpoint key
- `--sink string`: send the verified backup to a sink: s3://bucket/prefix or dir:/absolute/path (instead of &lt;dest&gt;)

#### `spo store backups --sink <URL> [--pin PIN] [--below SEQ]`

List the backups of this workspace in a sink

- `--below uint64`: list only backups below this head sequence (start below the ones already looked at)
- `--pin string`: the long-lived pin &lt;workspace id&gt;:ck:&lt;checkpoint key hash&gt;: also verify the checkpoints against it
- `--sink string`: the sink: s3://bucket/prefix or dir:/absolute/path

#### `spo store checkpoint --checkpoint-device DEV [--checkpoint-pin-fd N]`

Sign the workspace's current state at its location with the checkpoint key

- `--checkpoint-device string`: the checkpoint authenticator (a device path as fido2-token -L prints it); default: the only one connected
- `--checkpoint-pin-fd int`: read the PIN of the checkpoint authenticator from this inherited file descriptor instead of prompting

#### `spo store convert (--to-layout DIR | --from-layout DIR --pin PIN [--at SEQ]) [--no-checkpoint] [--checkpoint-device DEV --checkpoint-pin-fd N] [--force] [--network N]`

Convert between the workspace and a sealed, padded object layout in a directory (ADR 0012 stage 3)

- `--accept-lower-counters`: go on although the counters of the workspace being replaced cannot be fully read because its file is unusable (it does not parse, fails verification, or is older than its head file): the restored workspace may hold LOWER operational certificate and KES counters. Never honoured for a credential problem, and what can be read is still carried
- `--adopt-layout`: trust an existing layout in DIR that this machine has no pin for (see the how-to); needed only when the workspace has no checkpoint key that verifies every head
- `--allow-older`: allow a backup that is older than the workspace or has diverged from it (discards the changes made since; the operational certificate and KES counters of the workspace are carried forward, never lowered)
- `--allow-other-workspace`: DANGEROUS: allow a backup of a different workspace to replace this one; the current workspace and everything in it is lost (needs --force)
- `--allow-weaker-policy`: allow a backup with a weaker unlock policy than the workspace's; needs --force and the current recovery credential
- `--at uint64`: with --from-layout: use this head instead of the newest one that verifies (it must satisfy the pin)
- `--checkpoint-device string`: the checkpoint authenticator (a device path as fido2-token -L prints it); default: the only one connected
- `--checkpoint-pin-fd int`: read the PIN of the checkpoint authenticator from this inherited file descriptor instead of prompting
- `--current-recovery-device string`: the authenticator of the CURRENT recovery composite (hardware workspace, with --allow-weaker-policy)
- `--force`: replace an existing workspace
- `--from-layout string`: import the sealed layout in this local directory (an absolute or relative path, or dir:/absolute/path) as the workspace; needs --pin
- `--network string`: network for a new config.toml when the directory has none
- `--no-checkpoint`: do not sign the head although the workspace has a checkpoint key
- `--pin string`: with --from-layout: the pin of the layout: &lt;workspace id&gt;:layout:&lt;sequence&gt;:&lt;head hash&gt; (what --to-layout printed), &lt;workspace id&gt;:ck:&lt;checkpoint key hash&gt;[:&lt;minimum sequence&gt;], or local (the pin this machine keeps for a layout it exported)
- `--recovery-key-in-fd int`: read the CURRENT workspace's recovery key from this inherited file descriptor instead of prompting (with --allow-weaker-policy)
- `--recovery-pin-fd int`: read the PIN of the current recovery authenticator from this file descriptor (with --allow-weaker-policy under hardware)
- `--to-layout string`: the local directory to write the sealed layout to (an absolute or relative path, or dir:/absolute/path)

#### `spo store location`

Show where the workspace's sealed state is, who holds it, and what this computer keeps

#### `spo store move <location> [--device NAME] [--keep-old] [--yes]`

Move the workspace to another location, and leave one copy in use

- `--device string`: a name for this computer that others see while it holds the workspace (1 to 32 of A-Z a-z 0-9 . _ -); none is sent unless given
- `--keep-old`: keep the old file on this computer, set aside as workspace.spo.moved-SEQUENCE, instead of deleting it once the new copy is verified
- `--yes`: do not ask for confirmation

#### `spo store passphrase`

The workspace passphrase

#### `spo store passphrase change [--old-passphrase-fd N] [--new-passphrase-fd N] [--recovery-key-in-fd N]`

Replace the passphrase; the recovery key stays and must be presented

- `--new-passphrase-fd int`: read the new passphrase from this inherited file descriptor
- `--old-passphrase-fd int`: read the OLD passphrase, typed again, from this inherited file descriptor instead of prompting (it is a second reading, apart from --passphrase-fd)
- `--recovery-key-in-fd int`: read the CURRENT recovery key from this inherited file descriptor instead of prompting

#### `spo store purge-retired [--dry-run]`

Delete the records the removed relay client left in the workspace

- `--dry-run`: list the records and change nothing

#### `spo store recover [--recovery-key-in-fd N] [--new-passphrase-fd N] [--recovery-key-fd N]`

Open the workspace with the recovery key when the passphrase is lost

- `--leave-unreachable stringSlice`: accept leaving this cold record (KIND/LABEL, as the refusal names it) under its old cold factor when it cannot be re-established; repeat per record
- `--new-passphrase-fd int`: read the new passphrase from this inherited file descriptor
- `--recovery-key-fd int`: write the new recovery key to this inherited pipe or socket (never a file) instead of showing it (needs --recovery-key-in-fd and --new-passphrase-fd)
- `--recovery-key-in-fd int`: read the recovery key from this inherited file descriptor

#### `spo store recovery-key`

The recovery key

#### `spo store recovery-key new [--recovery-key-fd N]`

Make a new recovery key; the old one stops working

- `--recovery-key-fd int`: write the recovery key to this inherited pipe or socket (never a file) instead of showing it (needs --passphrase-fd)
- `--recovery-key-in-fd int`: read the CURRENT recovery key from this inherited file descriptor instead of prompting

#### `spo store restore [<backup>] [--sink <URL> --pin <PIN>] [--force] [--allow-older] [--allow-weaker-policy ...] [--network N]`

Replace the workspace with a backup, after verifying it

- `--accept-lower-counters`: go on although the counters of the workspace being replaced cannot be fully read because its file is unusable (it does not parse, fails verification, or is older than its head file): the restored workspace may hold LOWER operational certificate and KES counters. Never honoured for a credential problem, and what can be read is still carried
- `--allow-older`: allow a backup that is older than the workspace or has diverged from it (discards the changes made since; the operational certificate and KES counters of the workspace are carried forward, never lowered)
- `--allow-other-workspace`: DANGEROUS: allow a backup of a different workspace to replace this one; the current workspace and everything in it is lost (needs --force)
- `--allow-weaker-policy`: allow a backup with a weaker unlock policy than the workspace's; needs --force and the current recovery credential
- `--below uint64`: with a long-lived pin: start the search below this head sequence (after a refusal that names a sequence, or a limit stop); an older backup than a verified one is restored only this way
- `--current-recovery-device string`: the authenticator of the CURRENT recovery composite (hardware workspace, with --allow-weaker-policy)
- `--force`: replace an existing workspace
- `--network string`: network for a new config.toml when the directory has none
- `--pin string`: the pin that store backup --sink printed, with --sink: the exact pin (workspace id:head sequence:head hash:file sha256), or the long-lived pin &lt;workspace id&gt;:ck:&lt;checkpoint key hash&gt;[:&lt;minimum sequence&gt;], which restores the newest backup whose checkpoint verifies
- `--recovery-key-in-fd int`: read the CURRENT workspace's recovery key from this inherited file descriptor instead of prompting (with --allow-weaker-policy)
- `--recovery-pin-fd int`: read the PIN of the current recovery authenticator from this file descriptor (with --allow-weaker-policy under hardware)
- `--sink string`: restore from a sink instead of a file: s3://bucket/prefix or dir:/absolute/path (needs --pin)

#### `spo store slots`

List the key slots (kinds and ids; nothing secret)

#### `spo store verify [--backup FILE] [--deep] [--checkpoint FILE --pin PIN] [--layout DIR --pin PIN [--at SEQ] [--locked]]`

Check that the stored records match the authenticated audit chain; print the chain head

- `--at uint64`: with --layout: use this head instead of the newest one that verifies (it must satisfy the pin)
- `--backup string`: verify this backup file instead of the workspace
- `--checkpoint string`: verify the backup given by --backup against this checkpoint file (with --pin; no passphrase is asked)
- `--deep`: also decrypt every record under the current keys
- `--head string`: SEQUENCE:MAC another computer or your notes show; the check fails unless the audit chain contains it
- `--layout string`: check the sealed object layout in this local directory (needs --pin); nothing is changed
- `--locked`: with --layout: only the checks that need no credential (the pins, heads, signatures, slots object and manifest root)
- `--pin string`: with --checkpoint: the long-lived pin &lt;workspace id&gt;:ck:&lt;checkpoint key hash&gt;[:&lt;minimum sequence&gt;]; with --layout: the pin of the layout (&lt;workspace id&gt;:layout:&lt;sequence&gt;:&lt;head hash&gt;, that long-lived pin, or local)
- `--with-cold-factor`: also open every cold-role record with a fresh factor presentation (a touch, or the cold-key passphrase), read-only

#### `spo toolchain`

Inspect the pinned external tools

#### `spo toolchain check`

Locate every external tool and apply the version gates

#### `spo tui`

Open the terminal UI: the same commands as menus and forms

#### `spo tx`

Transactions already on their way

#### `spo tx settle [--dry-run] [--confirmations N] [--transfer-file PATH]`

Apply the pending record updates whose transactions the providers confirm

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--confirmations uint64`: confirmations that count as confirmed (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--dry-run`: decide and print what would be applied or discarded, change nothing
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file (default: offlineTransfer.json in the workspace directory)

#### `spo tx status TXID`

Say whether a transaction is in a block, asking every configured provider

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--confirmations uint64`: confirmations that count as confirmed (default `1`)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo tx witness`

Signatures of a transaction that was built with --collect: list, status, export, sign, import, assign, tell, send, clear

#### `spo tx witness assign <name> <slot> <party|external>`

Say which enrolled party is asked for the signature of a stake key or a shared wallet's member

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo tx witness clear <name> [--yes]`

Give a waiting transaction up

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--yes`: answer yes to the question

#### `spo tx witness export <name> <slot> <file>`

Write the witness file of an open signature, for the computer that has the key

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--overwrite`: replace the file
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo tx witness import <name> <file>`

Take a signed witness file into the transaction it was made for

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--overwrite`: replace a signature the slot already holds
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo tx witness list`

List the transactions that wait for signatures

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo tx witness send <name>`

Send a transaction whose signatures are all in

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--no-wait`: do not wait for the transaction to be confirmed: the record stays pending until spo tx settle applies it (this command waits by default in light and online mode)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)

#### `spo tx witness show <file>`

Show what the transaction in a witness file does, without signing it

#### `spo tx witness sign <file> --key NAME`

Sign a witness transfer file with the stored key it asks for (on the signer's machine)

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--key string`: the stored staking key that signs (NAME or NAME.staking), the name of the paying key, or the key with its ending: POOL.node, NAME.drep, NAME.cc-cold, NAME.cc-hot, POLICY.policy
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo tx witness status <name>`

Show what a waiting transaction does, which signatures are in, and the next step

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--watch`: stay, and show the signatures again as each comes in

#### `spo tx witness tell <name> <party>...`

Send peers a message that says what a waiting transaction does

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)

#### `spo version`

Print the version, release set, commit, Go version and build tags

#### `spo vote`

Votes: create vote files, submit them, tally

#### `spo vote create <voter> <action-id|all> [yes|no|abstain] [--anchor-url URL --anchor-hash HEX] [--anchor-unverified]`

Write a vote file for a governance action (no transaction)

- `--anchor-hash string`: blake2b-256 hash of the anchor document, 64 hex digits; when the document is fetched its own hash replaces this one
- `--anchor-unverified`: go on although the author signatures (CIP-100) of the anchor document do not verify, do not cover all of it, or could not be checked: nothing then says who wrote the document. The output says why it is not verified
- `--anchor-url string`: URL of the CIP-100 anchor document of the vote (CIP-100) (https:// or ipfs://, at most 128 characters); needs --anchor-hash where the document cannot be fetched
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo vote submit <payer> <vote-file>... [--voter NAME] [--message TEXT]... [--yes] [--transfer-file PATH]`

Put vote files on the chain in one transaction

- `--allow-unrestricted`: ask to let the hardware wallet sign in unrestricted mode, in which the device cannot check what a certificate or vote does for its own keys (a hardware key paying for a DRep or vote it does not own). The flag allows nothing by itself: you are asked to confirm at the terminal (default No), and --yes does not answer that question
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--voter string`: name of the voter whose key signs (default: the stored key whose hash is the voter of the vote files, found by the file names)
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo vote tally [all | <action-id> | <voter> | <stake-account> | <action-kind>]...`

Show the percentages and thresholds of the open governance actions

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only

#### `spo wallet`

Payment wallets

#### `spo wallet claim-rewards <stake-name> <destination> [--payer NAME] [--message TEXT]... [--metadata-file FILE]... [--encrypt-messages] [--yes] [--transfer-file PATH]`

Withdraw the whole reward balance of a stake account to an address

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--input stringArray`: spend exactly this UTxO, TXHASH#INDEX (repeatable)
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--only-utxo-with-asset stringArray`: spend only UTxOs that hold this asset: a policy id, or a policy id and the asset name in hex (repeatable)
- `--payer string`: name of the stored address that pays the fee
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--skip-utxo-with-asset stringArray`: never spend UTxOs that hold this asset: a policy id, or a policy id and the asset name in hex (repeatable)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--utxo-limit string`: spend at most this many UTxOs of the source
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo wallet export-key <name> <file>`

Write the PUBLIC payment key of a wallet, to become a member of a shared wallet

- `--overwrite`: replace the file

#### `spo wallet import-key <name> <file>`

Take in the PUBLIC payment key of a key that is on another computer

- `--address string`: the address of the wallet, when it has a stake part (default: the address without one)

#### `spo wallet merge <name> --from DIR [--as NAME]`

Declare a wallet of an upstream directory the same as one of this workspace

- `--as string`: the name of the other wallet in the directory (default: &lt;name&gt;)
- `--from string`: the upstream directory that holds the other wallet

#### `spo wallet new <name> [--stake] [--mnemonic | --mnemonic-in-fd N] [--account N] [--index N] [--hardware [--multisig] [--hybrid]]`

Create a wallet: a payment key and address, optionally with a stake key

- `--account uint32`: account number of the derivation path (mnemonic and hardware wallets)
- `--hardware`: make the key on a hardware wallet (Ledger, Trezor or Keystone, as the device allows); only its public key and path are stored
- `--hybrid`: hardware payment key with a stake key kept in the workspace (needs --stake)
- `--index uint32`: address index of the derivation path (mnemonic and hardware wallets)
- `--mnemonic`: derive the keys from a freshly generated 24-word mnemonic (implies --stake)
- `--mnemonic-in-fd int`: derive the keys from a mnemonic read from this file descriptor (implies --stake)
- `--multisig`: use the multi-signature purpose (1854H) for the hardware payment key
- `--stake`: also create a stake key, the base address and the stake address

#### `spo wallet rename <old> <new>`

Give a wallet another name

#### `spo wallet send <from> <to> <amount> [--message TEXT]... [--collect NAME] [--yes] [--transfer-file PATH]`

Send lovelace (and every asset of the source) from a stored wallet

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--input stringArray`: spend exactly this UTxO, TXHASH#INDEX (repeatable)
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--only-utxo-with-asset stringArray`: spend only UTxOs that hold this asset: a policy id, or a policy id and the asset name in hex (repeatable)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--skip-utxo-with-asset stringArray`: never spend UTxOs that hold this asset: a policy id, or a policy id and the asset name in hex (repeatable)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--utxo-limit string`: spend at most this many UTxOs of the source
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo wallet send-assets <from> <to> <asset>[=amount]... [--lovelace N] [--collect NAME] [--sum-duplicates] [--yes] [--transfer-file PATH]`

Send native assets (with the lovelace they need) from a stored wallet

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--encrypt-messages`: encrypt the --message lines with CIP-83 basic encryption; the passphrase is asked for without echo, or read from --message-passphrase-fd (an empty one is the CIP-83 default, "cardano")
- `--input stringArray`: spend exactly this UTxO, TXHASH#INDEX (repeatable)
- `--keep-policy stringArray`: with ALLASSETS: keep the assets of this policy id on the source (repeatable)
- `--lovelace string`: send this many lovelace along with the assets (raised to the destination's minimum)
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--message-passphrase-fd int`: read the message passphrase from this inherited file descriptor (trailing newline stripped); there is no passphrase flag or variable
- `--metadata-file stringArray`: attach a metadata file, .json or .cbor, as another label of the transaction's metadata (repeatable)
- `--metadata-record stringArray`: attach a registration record of the workspace as metadata, by the name the registration command printed (NAME.calidus-registration.json or NAME.vote-registration.cbor; repeatable); no file is written
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--only-utxo-with-asset stringArray`: spend only UTxOs that hold this asset: a policy id, or a policy id and the asset name in hex (repeatable)
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--skip-utxo-with-asset stringArray`: never spend UTxOs that hold this asset: a policy id, or a policy id and the asset name in hex (repeatable)
- `--sum-duplicates`: add up the amounts of an asset that is named more than once (default: refuse)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--utxo-limit string`: spend at most this many UTxOs of the source
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)
- `--yes`: approve without asking (the summary is still printed)

#### `spo wallet shared`

Wallets that several people spend from together (M of N keys): new, show, send, and its stake

#### `spo wallet shared claim-rewards <shared-wallet> [--signer MEMBER]... [--collect NAME] [--message TEXT]...`

Withdraw the rewards of a shared wallet into that wallet

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--signer stringArray`: a member who signs, or with --collect is asked to (repeatable)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)

#### `spo wallet shared delegate <shared-wallet> [--pool POOL] [--drep DREP] [--signer MEMBER]... [--collect NAME] [--message TEXT]...`

Delegate the stake of a shared wallet to a pool, a DRep or both

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--drep string`: who votes: a DRep id, a stored DRep, always-abstain or always-no-confidence
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--pool string`: the pool: an id or the name of a stored pool
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--signer stringArray`: a member who signs, or with --collect is asked to (repeatable)
- `--single-source`: accept a read that rests on ONE chain source: the reward balance, the deposit or the pool registration, with no second independent source to corroborate it. A false answer from one provider can cost the deposit or the rewards. The summary says the read rested on a single source
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)

#### `spo wallet shared deregister <shared-wallet> [--signer MEMBER]... [--collect NAME] [--message TEXT]...`

End the stake registration of a shared wallet and take the deposit back

- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--signer stringArray`: a member who signs, or with --collect is asked to (repeatable)
- `--single-source`: accept a read that rests on ONE chain source: the reward balance, the deposit or the pool registration, with no second independent source to corroborate it. A false answer from one provider can cost the deposit or the rewards. The summary says the read rested on a single source
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)

#### `spo wallet shared new <name> --required M --member NAME[=FILE]... [--stake]`

Make a shared wallet from the public payment keys of its members

- `--member stringArray`: a member: NAME of a stored wallet, or NAME=FILE with a public payment key (repeatable)
- `--required int`: how many members must sign (required)
- `--stake`: give the address a stake part that the same members decide over (default: none, for ever)

#### `spo wallet shared send <shared-wallet> <to> [amount] [--asset ASSET[=AMOUNT]]... [--signer MEMBER]... [--collect NAME] [--message TEXT]...`

Pay lovelace or native assets out of a shared wallet

- `--asset stringArray`: a native asset to send, ID=AMOUNT, ID=ALL or NAME.asset=AMOUNT (repeatable)
- `--byron-genesis string`: path of a Byron genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--byron-to-shelley-epochs uint64`: Byron epochs before the hard fork (default: the network's preset; mainnet 208, preprod 4, preview 0)
- `--collect string`: do not send: keep the transaction under NAME, sign with the keys that are here, and collect the other signatures (spo tx witness status NAME). A key of which only the public half is stored here is allowed
- `--message stringArray`: CIP-20 message line, at most 64 bytes (repeatable)
- `--offline`: do not consult the chain, whatever the workspace mode; the current slot comes from the clock
- `--shelley-genesis string`: path of a Shelley genesis file, for a private network (default: the values of the workspace's network, which are built in)
- `--signer stringArray`: a member who signs this payment, or with --collect is asked to (repeatable)
- `--transfer-file string`: offline transfer file to read UTxOs and parameters from and to queue to (default: offlineTransfer.json in the workspace directory); offline mode only
- `--wait`: after submitting, wait until the transaction is in a block on every configured provider (light and online mode; never resubmits; Ctrl-C stops waiting, not the transaction)
- `--wait-confirmations uint64`: with --wait: confirmations to wait for (blocks on top of, and including, the one that holds the transaction) (default `1`)
- `--wait-timeout duration`: with --wait: how long to wait before giving up (the transaction may still be included) (default `5m0s`)

#### `spo wallet shared show <name> [--script FILE]`

Show the address and members of a shared wallet

- `--script string`: write the native script (JSON) to this new file

#### `spo workspace`

Bring an upstream-layout directory into the sealed workspace, and write one out, encrypted

#### `spo workspace checkpoint-key`

The checkpoint key that signs backups (ADR 0012 stage 2)

#### `spo workspace checkpoint-key enroll --checkpoint-device DEV [--checkpoint-pin-fd N]`

Make the checkpoint key on an authenticator and record it in the workspace

- `--checkpoint-device string`: the checkpoint authenticator (a device path as fido2-token -L prints it); default: the only one connected
- `--checkpoint-pin-fd int`: read the PIN of the checkpoint authenticator from this inherited file descriptor instead of prompting
- `--old-checkpoint-device string`: the authenticator of the EXISTING checkpoint key, which signs the replacement statement (strict workspace)
- `--old-checkpoint-pin-fd int`: read the PIN of the existing checkpoint authenticator from this inherited file descriptor
- `--recovery-device string`: the authenticator of the CURRENT recovery composite (hardware workspace; needed to replace a key)
- `--recovery-key-in-fd int`: read the CURRENT recovery key from this file descriptor instead of prompting (needed to replace a key)
- `--recovery-pin-fd int`: read the PIN of the recovery authenticator from this file descriptor

#### `spo workspace checkpoint-key remove`

Remove the checkpoint key record (backups are no longer signed)

- `--old-checkpoint-device string`: the authenticator of the EXISTING checkpoint key, which signs the replacement statement (strict workspace)
- `--old-checkpoint-pin-fd int`: read the PIN of the existing checkpoint authenticator from this inherited file descriptor
- `--recovery-device string`: the authenticator of the CURRENT recovery composite (hardware workspace)
- `--recovery-key-in-fd int`: read the CURRENT recovery key from this file descriptor instead of prompting
- `--recovery-pin-fd int`: read the PIN of the recovery authenticator from this file descriptor

#### `spo workspace checkpoint-key show`

Print the checkpoint key hash and the SSH public key

#### `spo workspace export <dir> (--password-fd N | --generate-password [--password-out-fd N]) [--owner NAME]... [--overwrite] [--reason TEXT]`

Write pools and wallets out of the sealed workspace in the upstream file layout, keys encrypted

- `--generate-password`: encrypt with a password generated here (160 random bits, base32 groups), shown once on the terminal or written to --password-out-fd; exclusive with --password-fd
- `--overwrite`: write into a directory that is not empty, replacing files of the same name
- `--owner stringArray`: export only this pool or wallet (repeatable; default: all)
- `--password-fd int`: encrypt the signing keys with the password read from this inherited file descriptor (trailing newline stripped); there is no password flag or variable
- `--password-out-fd int`: with --generate-password: write the generated password to this inherited pipe or socket (never a file) instead of showing it
- `--reason string`: why the keys are exported; recorded in the audit log (not secret: no key material)

#### `spo workspace import [dir]... [--depth N] [--only KIND:NAME[@DIR]]... [--rename KIND:NAME[@DIR]=NEW]... [--all] [--dry-run] [--manifest FILE] [--password-fd N] [--keep-encrypted] [--overwrite]`

Bring the pools and wallets of upstream-layout folders into the sealed workspace

- `--all`: select every owner found
- `--defer-encrypted`: do not import upstream-encrypted key files: list each as left in the source and do not import its owner (no password, no gpg)
- `--depth int`: also read sub-folders of each folder to this depth (0 to 4)
- `--dry-run`: read and check everything and print the plan; write nothing
- `--format string`: how --dry-run prints: table or json (default `table`)
- `--manifest string`: take folders, depth, selection and renames from this TOML file (not with those flags)
- `--manifest-out string`: write that manifest to a new file (never replaces one) and import nothing
- `--only stringArray`: import only this owner: KIND:NAME[@DIR], KIND pool, wallet or other (repeatable)
- `--overwrite`: replace artefacts that already exist in the workspace (default: refuse the owner)
- `--owner stringArray`: import only this pool or wallet, by name (repeatable; same as --only NAME)
- `--password-fd int`: read the password of upstream's encrypted keys from this inherited file descriptor (trailing newline stripped); there is no password flag or variable
- `--print-manifest`: print the manifest the folders and flags stand for and import nothing
- `--rename stringArray`: store an owner under another name: KIND:NAME[@DIR]=NEW (repeatable; the owner must be selected)

#### `spo workspace migrate [--quarantine POOL]...`

Convert a workspace of the old format (records keyed by name) to the current one

- `--quarantine stringArray`: go on for this pool although its descriptor or records are unresolved; it is left unusable (repeatable)
- `--remove-copies`: delete the .pre-migrate copies once the migrated workspace verifies and opens (best effort on modern storage)

#### `spo workspace policy`

The unlock policy (standard, hardware or strict); a change is a rotation: spo workspace rotate

#### `spo workspace policy set --policy standard|hardware|strict [--recovery-device PATH]`

Change the unlock policy (the same operation as workspace rotate --policy)

- `--current-recovery-device string`: the authenticator of the CURRENT recovery composite (hardware workspace); default --recovery-device, or the session device with --unlock recovery-composite
- `--keep-copy string`: also write a copy of the file from before the rotation to FILE (never overwritten, mode 0600); it opens with the OLD credentials: destroy it after the new factors are confirmed
- `--leave-unreachable stringSlice`: accept leaving this cold record (KIND/LABEL, as the refusal names it) under its old cold factor instead of re-establishing it; needs the recovery credential; repeat per record
- `--new-fido2-device string`: the NEW daily authenticator of the table (hardware, strict); default --fido2-device, and required in a --unlock recovery-composite session, where --fido2-device is the current recovery authenticator
- `--new-fido2-pin-fd int`: read the PIN of the NEW daily authenticator (--new-fido2-device) from this file descriptor
- `--new-passphrase-fd int`: read the NEW workspace passphrase of a standard table from this file descriptor instead of prompting (twice)
- `--old-recovery-pin-fd int`: read the PIN of the current recovery authenticator from this file descriptor when it is not --recovery-device
- `--policy string`: standard, hardware or strict
- `--recovery-device string`: the second authenticator of the recovery composite (hardware)
- `--recovery-key-fd int`: write the new recovery key to this file descriptor instead of showing it
- `--recovery-key-in-fd int`: read the CURRENT recovery key from this file descriptor instead of prompting
- `--recovery-pin-fd int`: read the PIN of the recovery authenticator (--recovery-device) from this file descriptor; never the daily PIN
- `--yes-remove stringSlice`: confirm the removal of this slot id (strict workspace: one flag per existing slot; see workspace slot list)
- `--yes-strict`: accept that a strict workspace has no recovery key

#### `spo workspace policy show`

Print the unlock policy

#### `spo workspace rotate --policy standard|hardware|strict [--recovery-device PATH]`

Replace the workspace key and every data key, and write a new slot table under a policy

- `--current-recovery-device string`: the authenticator of the CURRENT recovery composite (hardware workspace); default --recovery-device, or the session device with --unlock recovery-composite
- `--keep-copy string`: also write a copy of the file from before the rotation to FILE (never overwritten, mode 0600); it opens with the OLD credentials: destroy it after the new factors are confirmed
- `--leave-unreachable stringSlice`: accept leaving this cold record (KIND/LABEL, as the refusal names it) under its old cold factor instead of re-establishing it; needs the recovery credential; repeat per record
- `--new-fido2-device string`: the NEW daily authenticator of the table (hardware, strict); default --fido2-device, and required in a --unlock recovery-composite session, where --fido2-device is the current recovery authenticator
- `--new-fido2-pin-fd int`: read the PIN of the NEW daily authenticator (--new-fido2-device) from this file descriptor
- `--new-passphrase-fd int`: read the NEW workspace passphrase of a standard table from this file descriptor instead of prompting (twice)
- `--old-recovery-pin-fd int`: read the PIN of the current recovery authenticator from this file descriptor when it is not --recovery-device
- `--policy string`: standard, hardware or strict
- `--recovery-device string`: the second authenticator of the recovery composite (hardware)
- `--recovery-key-fd int`: write the new recovery key to this file descriptor instead of showing it
- `--recovery-key-in-fd int`: read the CURRENT recovery key from this file descriptor instead of prompting
- `--recovery-pin-fd int`: read the PIN of the recovery authenticator (--recovery-device) from this file descriptor; never the daily PIN
- `--yes-remove stringSlice`: confirm the removal of this slot id (strict workspace: one flag per existing slot; see workspace slot list)
- `--yes-strict`: accept that a strict workspace has no recovery key

#### `spo workspace slot`

The unlock slots of the workspace (ADR 0011)

#### `spo workspace slot add-backend --backend vault|kms --with passphrase|fido2`

Add a composite slot of a Vault or KMS factor AND a passphrase or FIDO2 factor

- `--backend string`: vault or kms: the backend that [vault] or [kms] in config.toml names
- `--new-passphrase-fd int`: read the NEW passphrase of the composite (--with passphrase) from this file descriptor instead of prompting (twice)
- `--with string`: passphrase or fido2: the factor beside the backend, new for this slot

#### `spo workspace slot add-fido2 [--new-fido2-device DEV] [--new-fido2-pin-fd N]`

Add a passkey on a security key as a way to open the workspace (a fido2-hmac slot)

- `--new-fido2-device string`: the authenticator to add, when it is not --fido2-device
- `--new-fido2-pin-fd int`: read the PIN of the authenticator to add from this file descriptor instead of prompting

#### `spo workspace slot list`

List the policy and the slots (kinds, ids, factors; nothing secret)

#### `spo workspace slot remove <slot id or its first characters>`

Remove a slot (a rotation: the workspace key and every data key are replaced)

- `--current-recovery-device string`: the authenticator of the CURRENT recovery composite when it is not --recovery-device
- `--keep-copy string`: also write a copy of the file from before the removal to FILE (never overwritten, mode 0600); it opens with the OLD credentials
- `--old-recovery-pin-fd int`: read the PIN of the current recovery authenticator from this file descriptor when it is not --recovery-device
- `--recovery-device string`: the authenticator of the recovery composite (hardware workspace)
- `--recovery-key-fd int`: write the new recovery key to this file descriptor instead of showing it
- `--recovery-key-in-fd int`: read the CURRENT recovery key from this file descriptor instead of prompting
- `--recovery-pin-fd int`: read the PIN of the recovery authenticator (--recovery-device) from this file descriptor
<!-- END generated command index -->
