+++
id = "Xrelease"
kind = "extension"
title = "The binary alone: what it carries and what it is told"
status = "draft"
contexts = ["workspace", "chain-access"]
use_cases = []
depends_on = ["Cconf", "Cchain", "04d"]
+++

# Xrelease: the binary alone

This spec is not upstream behaviour. Upstream reads the genesis files from paths in its configuration and runs its tools from `PATH`. The port's binary is one file that is downloaded and run, with no installation around it (issue #78), so what it needs for the public networks is in it, and what cannot be in it is named by the operator.

## Inputs

- **SPO-Xrelease-IN-640** For each network a workspace can name (`mainnet`, `preprod`, `preview`; the presets of SPO-Cconf-INV-004) the binary holds the values it computes with: of the Shelley genesis the system start, slot length, epoch length, slots per KES period, KES evolutions and network magic; of the Byron genesis the start time, slot duration and `k`. They are the values of the published files, whose hashes are recorded beside them. They are used when no file is given. In online mode without a file the node's own answer comes first.
- **SPO-Xrelease-IN-641** `--shelley-genesis` and `--byron-genesis`, then the files a tool manifest names for the network, replace the built-in values, for a private network. Beside a Shelley file with other values than the network's own, the built-in Byron values are not used: the time of a slot then needs `--byron-genesis` (SPO-Xparty-INV-202).
- **SPO-Xrelease-IN-642** The external programs the binary runs are `cardano-hw-cli` (a hardware wallet), `fido2-token`, `fido2-cred` and `fido2-assert` (a security key) and `gpg` (signing keys that upstream's scripts encrypted), and no other. It never looks for them in `PATH`: the manifest that `SPO_TOOLCHAIN` names has their paths. Without a manifest everything else works.

## Preconditions

- **SPO-Xrelease-PRE-641** A genesis file whose values are not those of the network the workspace names is used as given and reported once by the command, on the error output, with each value that differs.

## Messages

- **SPO-Xrelease-OUT-643** A command that needs an external program and has no manifest names the program and `SPO_TOOLCHAIN`, before it asks for anything. `toolchain check` without a manifest lists the programs and what each is for, and succeeds; with a manifest that cannot be read it fails.
