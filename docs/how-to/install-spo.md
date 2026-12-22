# Install spo

Download one program, check it, run it. With Nix there is nothing to install: `nix run --accept-flake-config github:mochipool/workbench#spo` runs `spo` with its external tools already pinned. The rest of this page is for the release binaries.

> **No release has been published with these files yet.** The workflow that builds them has not run.

## Which file

| Machine | File |
| --- | --- |
| Linux, x86-64 | `spo-VERSION-linux-amd64` |
| Linux, ARM 64 | `spo-VERSION-linux-arm64` |
| Mac, Apple silicon | `spo-VERSION-darwin-arm64` |
| Mac, Intel | `spo-VERSION-darwin-amd64` |

Windows: use the Linux file inside WSL 2.

`spo` is the only program an operator needs, the service (`spo serve`) included. The one other file, `spo-node-keys-VERSION-linux-ARCH`, is for a block producer host that receives its keys with [`spo node export`](./deliver-keys-to-a-block-producer.md). It is a separate program on purpose: it writes signing keys in clear and cannot open a workspace, and `spo` cannot write them.

## Download and verify

From the release page, take your file and `SHA256SUMS`. Then:

```sh
sha256sum --ignore-missing -c SHA256SUMS        # macOS: shasum -a 256 --ignore-missing -c SHA256SUMS
gh attestation verify spo-VERSION-linux-amd64 --repo mochipool/workbench
```

The first line must say `OK` for your file. It detects a damaged download, not a replaced release: whoever can replace the binary can replace the sums. The second checks the build provenance attestation: that this file was built by this repository's workflow. It needs the [GitHub CLI](https://cli.github.com/) and a login. You can also [build the file yourself](./cut-a-release.md#build-the-binaries-yourself) and compare.

## Install

```sh
sudo install -m755 spo-VERSION-linux-amd64 /usr/local/bin/spo
spo version
```

On a Mac the files are not signed or notarised. If macOS refuses to start a file you have verified, remove the quarantine mark: `xattr -d com.apple.quarantine /usr/local/bin/spo`.

Shell completion, if you want it:

```sh
spo completion bash | sudo tee /etc/bash_completion.d/spo >/dev/null
spo completion zsh  > "${fpath[1]}/_spo"
spo completion fish > ~/.config/fish/completions/spo.fish
```

## The external tools

A release binary creates and opens workspaces on its own. To build transactions it also drives `cardano-cli` and, for some commands, `cardano-node`, `bech32`, `cardano-hw-cli`, `cardano-signer`, `gpg` and the `fido2-*` tools of libfido2. It never searches `PATH` for them: it takes them from a manifest, a JSON file named by the variable `SPO_TOOLCHAIN`. The Nix package carries its own. For a release binary you write it, with the absolute paths of your tools. Its `networks` entry names the genesis files; without them, commands that need one (`spo serve` among them) ask for `--shelley-genesis FILE`:

```json
{
  "release": "my-tools",
  "tools": {
    "cardano-cli":  { "path": "/usr/local/bin/cardano-cli",  "version": "11.2.3.0", "min": "11.0.0" },
    "cardano-node": { "path": "/usr/local/bin/cardano-node", "version": "11.1.3",   "min": "11.0.0" },
    "bech32":       { "path": "/usr/local/bin/bech32" }
  },
  "networks": {
    "mainnet": { "shelleyGenesis": "/etc/spo/mainnet-shelley-genesis.json", "byronGenesis": "/etc/spo/mainnet-byron-genesis.json" }
  }
}
```

The versions to use are in [`versions.nix`](../../versions.nix) of the release you installed. A tool that reports another version than `version` is refused. `spo toolchain check` says what passes, and `spo capabilities` what this workspace can do with it. A manifest is not checked against anything: whoever can write it, or the programs it names, controls what `spo` runs. Keep them writable by root only.

## First run

Run `spo` alone, at a terminal, in an empty directory of its own:

```sh
mkdir -m700 ~/spo && cd ~/spo && spo
```

The terminal UI leads you to make a workspace. Without a terminal, `spo` prints what to do; the command is `spo init --network preview`. Write down the recovery key and make a backup (`spo store backup FILE`) before you put anything of value in it.

## Where the state is

Checked by running the release build for linux/amd64 with `HOME`, the XDG directories and `TMPDIR` pointed at empty directories, and tracing every file it opened for writing: `version`, `help`, completion, bare `spo`, the TUI, `init` (light and offline), `store verify`, `store backup`, `store move` to a directory, `party init`, `wallet new`, `list`. Nothing was written to `HOME` or to any XDG directory.

| Where | What |
| --- | --- |
| The workspace directory (`-C`, default: the current one) | `workspace.spo` (sealed), `workspace.spo.head`, `workspace.spo.head.lock`, `spo.toml` (settings, no secrets). While in use, or after some commands that only read, also SQLite's `workspace.spo-wal` and `workspace.spo-shm` |
| After `store move`, the old directory | `spo.toml`, and **the old state, still there**: `workspace.spo.moved-N` and its `.head`. They are sealed like the workspace; delete them when you no longer want them |
| The location of `--store`, `SPO_STORE` or `[store]` | the workspace itself, when it is not in the directory |
| Where you say | backups, exports and the other files a command is told to write |
| `TMPDIR` | private directories `spo-state-*` and the like for the length of a command; they are removed, and the next run removes what a killed one left |

Not exercised by that check: a session that reaches its peers, a bucket, hardware wallets and security keys, and the external tools' own files. A session needs the network: a device fetches the relay map from `tailcat.dev` once, when it chooses its link address (the first `spo party card export`, `session` or `serve`), and not when your group [runs its own relay](./run-a-private-relay.md) or `[tailcat] derp_map_url` names another map. When the map cannot be fetched, the command stops and names the host ([Hosts](../reference/hosts.md)).

## Upgrade

1. Back up: `spo store backup FILE`.
2. Stop `spo serve` if it runs.
3. Verify and install the new file as above. Update the tool manifest if the release set changed.
4. Run `spo version` and `spo store verify`. If a command says the workspace has an older format, it names `spo workspace migrate`: see [Migrate a workspace](./migrate-a-workspace.md).
5. Start the service again and give the passphrase.

To go back, install the old file. A workspace that a newer version has migrated does not open with an older one: use the copy that the migration or your backup kept.

## Uninstall

```sh
sudo rm /usr/local/bin/spo /etc/bash_completion.d/spo
sudo systemctl disable --now spo-serve && sudo rm /etc/systemd/system/spo-serve.service /etc/sysusers.d/spo.conf   # if you ran the service
```

That leaves your workspaces. **Deleting a workspace directory destroys its keys**: keep a backup and the recovery key if anything on chain depends on them.
