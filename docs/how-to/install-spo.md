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

The binary works alone: keys, transactions, signing, certificates, peers, `spo serve` and the genesis values of mainnet, preprod and preview are in it. Only these need a program that you install yourself:

| Program | For |
| --- | --- |
| [`cardano-hw-cli`](https://github.com/vacuumlabs/cardano-hw-cli) | a Ledger, Trezor or Keystone |
| `fido2-token`, `fido2-cred`, `fido2-assert` (libfido2) | a security key that unlocks the workspace (`--unlock fido2`, the `hardware` and `strict` policies) or signs checkpoints |
| `gpg` | signing keys that the upstream scripts encrypted: read by `workspace import` and `key convert`, written by `workspace export` |

`spo` never searches `PATH` for them. It takes them from a manifest, a JSON file named by the variable `SPO_TOOLCHAIN`, with absolute paths. Name only those you use:

```json
{
  "release": "my-tools",
  "tools": {
    "cardano-hw-cli": { "path": "/usr/local/bin/cardano-hw-cli", "version": "1.20.0" },
    "fido2-token":  { "path": "/usr/bin/fido2-token" },
    "fido2-cred":   { "path": "/usr/bin/fido2-cred" },
    "fido2-assert": { "path": "/usr/bin/fido2-assert" },
    "gpg":          { "path": "/usr/bin/gpg" }
  }
}
```

With `version` a tool that reports another one is refused; the versions a release was tested with are in its [`versions.nix`](../../versions.nix). A command that needs a program it was not told of names it and stops before it asks for anything. `spo toolchain check` says what passes (and without a manifest, what there is to name), and `spo capabilities` what this workspace can do. The Nix package carries its own manifest and tools. A manifest is not checked against anything: whoever can write it, or the programs it names, controls what `spo` runs. Keep them writable by root only.

For a private network that uses the name of a public one, give its genesis files with `--shelley-genesis` and `--byron-genesis`, or in the manifest: `"networks": { "preview": { "shelleyGenesis": "/etc/spo/shelley-genesis.json", "byronGenesis": "/etc/spo/byron-genesis.json" } }`. `spo` warns when their values are not those of the public network.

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
| The workspace directory (`-C`, default: the current one) | `workspace.spo` (sealed), `workspace.spo.head`, `workspace.spo.head.lock`, `spo.toml` (settings, no secrets). While a command runs, also SQLite's `workspace.spo-wal` and `workspace.spo-shm`, which hold sealed records and page numbers only. The command removes them; those of a killed one stay until the next |
| After `store move`, the old directory | `spo.toml`, which names the new place. The old file is deleted once the new copy is verified. With `--keep-old` it stays, sealed, as `workspace.spo.moved-N` with its `.head`: no later rotation or change of the passphrase reaches it, so delete it when you no longer want it. A move that was interrupted leaves the note `workspace.spo.move` (no secrets); run the same move again |
| The location of `--store`, `SPO_STORE` or `[store]` | the workspace itself, when it is not in the directory |
| Where you say | backups, exports and the other files a command is told to write |
| `TMPDIR` | private directories `spo-state-*` and the like for the length of a command; they are removed, and the next run removes what a killed one left |

Not exercised by that check: a session that reaches its peers, a bucket, hardware wallets and security keys, and the external tools' own files. A session needs the network: a device fetches the relay map from `tailcat.dev` once, when it chooses its link address (the first `spo party card export`, `session` or `serve`), and not when your group [runs its own relay](./run-a-private-relay.md) or `[tailcat] derp_map_url` names another map. When the map cannot be fetched, the command stops and names the host ([Hosts](../reference/hosts.md)).

## Upgrade

1. Back up: `spo store backup FILE`.
2. Stop `spo serve` if it runs.
3. Verify and install the new file as above. Update your tool manifest, if you have one and the tool versions changed.
4. Run `spo version` and `spo store verify`. If a command says the workspace has an older format, it names `spo workspace migrate`: see [Migrate a workspace](./migrate-a-workspace.md).
5. Start the service again and give the passphrase.

To go back, install the old file. A workspace that a newer version has migrated does not open with an older one: use the copy that the migration or your backup kept.

## Uninstall

```sh
sudo rm /usr/local/bin/spo /etc/bash_completion.d/spo
sudo systemctl disable --now spo-serve && sudo rm /etc/systemd/system/spo-serve.service /etc/sysusers.d/spo.conf   # if you ran the service
```

That leaves your workspaces. **Deleting a workspace directory destroys its keys**: keep a backup and the recovery key if anything on chain depends on them.
