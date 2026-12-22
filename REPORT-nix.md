status: final
commit: 7b99d43 (issue #81; one commit on top of your tip, drop it if you do not want the pin yet)

nix, issue #81: pin moved to cardano-cli 11.9.0.0 (newest release). NOT proven compatible with the scripts.

How the flake gets it: built from the tagged source through the upstream flake (cache.iog.io), not from a
release archive. Script gate (SPO-Cconf-INV-008): cli 11.0.0 to 99.99.9, so 11.9.0.0 passes.

Proof with release binaries, same registration certificate, relay 203.0.113.7:
- 11.2.3.0 (cardano-cli release archive): 077100cb (reversed, bug reproduced)
- 11.2.3.0 (inside the cardano-node 11.1.3 archive, other commit): cb007107
- 11.9.0.0 (cardano-cli release archive): cb007107

Pass on 7b99d43: version-manifest, spo-compat, workbench-tests, readme-sync, spec-lint, spo-spec-coverage,
nix flake metadata, linkcheck.

NOT run:
- parity tests against 11.9.0.0: I built the workbench over the prebuilt binaries, but running
  test/parity with them was BLOCKED by this session's auto-mode permission classifier
  ("Undermining Oversight"). I did not try another way. The owner can allow it, or run it below.
- source build of the 11.9.0.0 flake input, .#spo, dev shells, spo-parity (no cache.iog.io).
- 11.9.0.0 against a 11.1.3 node; the workbench real-script e2e.

Risk for your decision: 11.9.0.0 is days old and well ahead of node 11.1.3 (it depends on cardano-api
^>=11.14 and on the Dijkstra ledger). CI may fail or behaviour may differ. I did not test 11.4 to 11.8
or whether one of them is a smaller safe step.
flake.lock: the cardano-cli entry was written from a git fetch (api.github.com 403); other root inputs
keep their revisions.

Owner, on a machine with cache.iog.io:
  nix build --accept-flake-config --no-link -L .#spo .#checks.x86_64-linux.spo-parity .#checks.x86_64-linux.spo-tagged-no-binary
  nix develop --accept-flake-config -c cardano-cli version
and the orchestrator e2e in docs/development/handoff.md.
