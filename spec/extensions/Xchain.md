+++
id = "Xchain"
kind = "extension"
title = "What the answer of a chain provider can be taken for"
status = "draft"
contexts = ["chain-access"]
use_cases = ["GenerateVote", "QueryVote", "StakeStatus", "RegisterStakeAddress"]
depends_on = ["24a", "24c", "03b", "08b"]
+++

# Xchain: what the answer of a chain provider can be taken for

This spec is not upstream behaviour. The scripts read the chain through `cardano-cli`; the port reads it through its own node adapter and through Ogmios. These requirements are what a real cardano-node 11.0.1 and a real Ogmios 7.0.0 showed that their documentation does not say (`docs/development/real-service-tests.md`).

## Invariants

- **SPO-Xchain-INV-746** **An action of this epoch is on the chain.** The node adapter reads the governance actions and the votes on them from the live governance state, the state upstream's `query gov-state` prints (SPO-24a-MODE-001, SPO-24c-MODE-001). The node's narrower list of proposals, which is also what Ogmios answers with, is a snapshot of the last epoch boundary: an action, or a vote, of the present epoch is not in it. An action that is asked for by its id and is missing from such a list is unknown, with that reason; it is never "not on chain".
- **SPO-Xchain-INV-747** **A reply of an unknown shape is unknown.** A governance reply of a node (constitution, committee, ratify state, governance state) whose shape, constructor or length the adapter does not know gives unknown, never "none" and never a default.
- **SPO-Xchain-INV-748** **Ogmios leaves out idle accounts.** Ogmios lists a stake account only while it delegates to a pool or to a DRep. An empty list is therefore unknown: the account is not registered, or it is and delegates to nobody. A "registered" of another source stands beside it without a disagreement.
- **SPO-Xchain-INV-749** **A term without an end.** A genesis can give a committee member the term 2^64-1. Both adapters state such a term as unknown, not as an epoch.
- **SPO-Xchain-INV-750** **The parameters of scripts come from every source.** The node adapter's protocol parameters state the cost models, the execution-unit prices as exact numbers, the transaction's execution limit and the collateral percentage under cardano-cli's names, so that an action that needs the guardrails script can be built from a node alone; only the evaluation of the script needs a provider that evaluates (SPO-25d's port).
