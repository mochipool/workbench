+++
id = "Xcatalyst"
kind = "extension"
title = "Catalyst status: what the Catalyst service reports, and how it is read"
status = "draft"
contexts = ["community"]
use_cases = []
depends_on = ["09a", "Xhosts"]
+++

# Xcatalyst: Catalyst status

Upstream's `09a_catalystVote query` ([09a](../upstream/scripts/09a_catalystVote.md), SPO-09a-EXT-006, SPO-09a-OUT-008) asks the Catalyst API about a voting key. This spec is what the port adds or does differently: the other subjects it asks about, the host as the operator's setting, and the service's answer as hostile input.

The numbers come from the service and from nowhere else. A registration is transaction metadata (label 61284) and a stake balance is chain data, but the voting power is what Catalyst computes from a snapshot by its own rules (which snapshot, which minimum, which cap), and the chain providers of this port cannot find the registration of a stake key. So nothing is derived from chain data and presented as voting power.

Built from upstream's two requests and the fields upstream reads; `voting_group`, `as_at`, and `delegations` with `voting_key`, `weight`, `value` and `group` are read when present. None of it was checked against the service.

## Interface

- **SPO-Xcatalyst-IF-560** `spo catalyst status` takes exactly one subject: a voting key reference (SPO-09a-IF-006, upstream's `query`), `--stake NAME` (a stake account of the workspace) or `--registration NAME` (a registration stored by `catalyst register`). It reads the workspace and writes nothing.
- **SPO-Xcatalyst-IF-561** `[catalyst] url` names the API root: absent, upstream's (SPO-Cconf-IN-005) for mainnet and preprod and none for preview; `"off"`, no service. It must be `https`, or `http` to this computer, without credentials, query or fragment.

## Invariants

- **SPO-Xcatalyst-INV-562** In offline mode, and with the setting `"off"`, no reader is wired and nothing is sent.

## Messages

- **SPO-Xcatalyst-OUT-563** Before the first request the command prints the service's host once, whether the operator named it or it is the default, and that it learns the keys asked about.

## Security

- **SPO-Xcatalyst-SEC-564** One request has a time limit of 10 seconds; no redirect is followed; an answer of more than 1 MiB is refused.
- **SPO-Xcatalyst-SEC-565** An answer is refused unless it is one JSON value with no key twice, every field read has its type (keys matched exactly, numbers non-negative integers, keys 32 bytes of hex, times RFC 3339) and every text is at most 200 bytes with nothing a terminal could act on. Fields not read are ignored.

## Outputs

- **SPO-Xcatalyst-OUT-566** The output names the service as the reporter, states that nothing is verified against the chain, and for every answer the snapshot time when the service states one, the time of the last update and whether it is final.

## Behaviour

- **SPO-Xcatalyst-EXT-567** For a stake account or a registration, the delegations request is made with the stake key, then the voter request for each voting key the service or the registration names (at most 50), without asking about their other delegators. With a registration, the output says whether the service holds the same voting keys and weights. A stake key the service has nothing for is a failure for `--stake`, and for `--registration` is reported as not there (yet).
- **SPO-Xcatalyst-EXT-568** A stored registration whose witness does not verify is refused before anything is asked.
- **SPO-Xcatalyst-OUT-569** For a voting key, at most 50 delegators are asked about one by one, and the output says how many were not.
- **SPO-Xcatalyst-EXT-570** HTTP 404, a missing or null `voter_info` and a missing `reward_address` are "no data"; any other status is an error. Upstream does not look at the status. A request that reaches no answer is made five times (SPO-09a-EXT-006).
