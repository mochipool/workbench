# Documentation

This directory documents the Cardano SPO Workbench, a Nix flake that bundles cardano-node, cardano-cli, gitmachtl's SPO scripts, cardano-hw-cli, cardano-signer, trezorctl, a `workbench-doctor` health check, udev rules and a release-set manifest, together with the `workbench` orchestrator that runs multi-step operator workflows over the scripts, and `spo`, a single Go binary that does the same work with sealed keys and lets several operators sign together.

To start with `spo`: [its reference](./reference/spo-cli.md), [the terminal UI](./reference/spo-tui.md), [its architecture](./explanation/spo-architecture.md) and [a first collaboration](./tutorials/first-collaboration.md). Its modes are one command at a time, the terminal UI, a session with peers (`spo session`) and service (`spo serve`).

The pages are organised using the Diataxis framework, which separates documentation by what the reader is trying to do.

| Quadrant | Reader's goal | How it is written here |
| --- | --- | --- |
| Tutorials | Learn by doing | A guided path with a known result. You follow it from start to end. |
| How-to guides | Get a specific task done | Prerequisites, then steps. Assumes you know what you want. |
| Reference | Look up a fact | Dry, complete and structured like the code. No advice. |
| Explanation | Understand why | Discussion of design and trade-offs. No step-by-step instructions. |

## Tutorials

* [Set up the workbench](./tutorials/set-up-the-workbench.md)
* [Rotate KES keys on preview](./tutorials/rotate-kes-on-preview.md)
* [Your first collaboration: register a pool with two owners](./tutorials/first-collaboration.md)

## How-to guides

Environment and tooling:

* [Install spo](./how-to/install-spo.md)
* [Check your environment](./how-to/check-your-environment.md)
* [Configure Determinate Nix](./how-to/configure-determinate-nix.md)
* [Use on NixOS](./how-to/use-on-nixos.md)
* [Customise script settings](./how-to/customise-script-settings.md)
* [Cut a release](./how-to/cut-a-release.md)

Hardware wallets:

* [Give USB access to hardware wallets](./how-to/give-usb-access-to-hardware-wallets.md)
* [Update Trezor firmware](./how-to/update-trezor-firmware.md)
* [Update Keystone firmware](./how-to/update-keystone-firmware.md)
* [Update the Ledger Cardano app](./how-to/update-ledger-cardano-app.md)

Working with peers:

* [Collaborate with a peer](./how-to/collaborate-with-a-peer.md)
* [Run as a service](./how-to/run-as-a-service.md)
* [Run a private relay](./how-to/run-a-private-relay.md)

Building and testing:

* [Run the Nix checks in a container](./how-to/run-nix-checks-in-a-container.md)

Operator workflows:

* [Rotate KES keys](./how-to/rotate-kes-keys.md)
* [Watch KES expiry](./how-to/watch-kes-expiry.md)
* [Unlock slots, the unlock policy, rotation and node export](./how-to/slots-policy-and-rotation.md)
* [Unlock with a Vault or KMS key](./how-to/unlock-with-vault-or-kms.md)
* [Back up to a sink: a directory or an S3 bucket](./how-to/back-up-to-a-sink.md)
* [Work from any computer: keep the workspace in your own bucket](./how-to/work-from-any-computer.md)
* [Convert a workspace to a sealed layout](./how-to/convert-to-a-sealed-layout.md)
* [Claim rewards air-gapped](./how-to/claim-rewards-air-gapped.md)
* [Update pool parameters](./how-to/update-pool-parameters.md)
* [Import pools and wallets kept in separate folders](./how-to/import-multi-folder-layout.md)
* [Send ADA](./how-to/send-ada.md)
* [Vote on governance actions](./how-to/vote-on-governance-actions.md)
* [Resume an interrupted run](./how-to/resume-an-interrupted-run.md)

## Reference

* [Flake outputs](./reference/flake-outputs.md)
* [Release set](./reference/release-set.md)
* [Supported systems and networks](./reference/supported-systems-and-networks.md)
* [workbench CLI](./reference/workbench-cli.md)
* [workbench.toml](./reference/workbench-toml.md)
* [spo CLI](./reference/spo-cli.md)
* [spo TUI](./reference/spo-tui.md)
* [spo.toml](./reference/config-toml.md)
* [Hosts](./reference/hosts.md): every host `spo` can contact, and how to replace or turn off each
* [Workflows](./reference/workflows.md)
* [Run state](./reference/run-state.md)

## Explanation

* [Architecture of the flake](./explanation/architecture.md)
* [Architecture of `spo`](./explanation/spo-architecture.md)
* [Release sets and versioning](./explanation/release-sets-and-versioning.md)
* [Work modes](./explanation/work-modes.md)
* [Orchestrator design](./explanation/orchestrator-design.md)
* [Architecture decision records](./explanation/adr/README.md) for the Go reference implementation
* [Security model](./explanation/security-model.md)
* [User journeys](./explanation/user-journeys.md): what you can do, what can go wrong, what is not there yet

## Development

For contributors and agents, outside the four quadrants above:

* [Handoff: state of the workbench](./development/handoff.md)
* [Owner decisions](./development/owner-decisions.md)
* [Concerns register](./development/go-reference-implementation-concerns.md)
* [Security review, December 2026](./development/security-review-2026-12.md)
* [Tests against real services](./development/real-service-tests.md)
* [Dependency review](./development/dependency-review.md)
* [Unconfirmed with Ogmios](./development/ogmios-unconfirmed.md), [node socket checklist](./development/node-socket-checklist.md), [hardware device checklist](./development/hardware-device-checklist.md)
* [Architecture audit](./development/architecture-audit.md): contexts, aggregates, hosts, and the refactoring plan
* [Task coverage](./development/task-coverage.md): each upstream task, its `spo` command, and what is missing
* [User journey findings](./development/journey-findings.md)
* [Roadmap: native port of the SPO scripts](./development/roadmap-native-port.md)
