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
- **SPO-Xchain-INV-753** **"All inputs are spent" is not a rejection.** A node answers so when it has the transaction already, in its mempool or in a block, and when another transaction took the inputs. Both adapters give the outcome as unknown, with the node's words, so that the operator looks for the transaction before paying again. Any other text of the mempool rule is a rejection in the node's words.

## Preconditions and failures

- **SPO-Xchain-PRE-990** **Protocol parameters no network has are refused.** Whatever the source (Koios, the light-mode parameters document, a file given with `--parameters`, Ogmios, a node, the offline transfer file), the reader the composition wires refuses parameters with a fee per byte (`minFeeA`) above 10 000 lovelace (mainnet: 44), a fixed fee (`minFeeB`) above 10 ADA (mainnet: 155381 lovelace), a price of a UTxO byte (`coinsPerUTxOByte`) above 20 000 lovelace (mainnet: 4310), a price of a reference-script byte above 10 000 lovelace (mainnet: 15) or a rational with a zero denominator, or a maximum transaction size outside 1 000 bytes to 1 MiB (mainnet: 16384). The refusal names the parameter, its value, the bound and the source, and says that nothing was built, signed or written. The deposits are not bounded: the ledger refuses a transaction whose deposit is not the chain's. The price of a UTxO byte is bounded more tightly than the fees, at about 4.6 times mainnet's, because it is not a fee: an output that carries a token to somebody else holds the minimum the price sets, so a price inside a loose bound would hand that recipient the operator's ADA unseen by the fee rules. At the bound an output of one token to a base address holds 4.74 ADA (at mainnet's price 1.02 ADA). A governance change of the price beyond the bound needs a release that raises it.
- **SPO-Xchain-PRE-992** **A high fee is not paid unasked.** A transaction built here whose fee is above 2 ADA (`txbuild.HighFee`, the limit of SPO-Xchain-PR-991) is refused when nobody is asked to confirm it (`--yes`), Plutus script or not, and nothing is signed, submitted or queued; the refusal says to run the command without `--yes`.
- **SPO-Xchain-PRE-982** **The fee of a queued transaction is read before it is submitted.** `offline execute` decodes the signed transaction of the entry, which the upstream scripts may have built, and its summary shows the fee as read from the transaction (`fee ..., read from the signed transaction`), not as a claim of the file. A fee above 2 ADA adds the `WARNING` line of SPO-Xchain-PR-991, Plutus script or not, and with `--yes` is refused as in SPO-Xchain-PRE-992. A transaction that cannot be decoded is listed under `NOT CHECKED` ("the fee was not read: ..."), and with `--yes` is refused, since nothing verified its fee; nothing is submitted and the queue is untouched.

## Prompts

- **SPO-Xchain-PR-991** **A high fee is said.** The confirmation of a transaction built here (every command of the shared pipeline, and `wallet send`) shows a line `WARNING` under the fee when the fee is above 2 ADA and the transaction carries no Plutus script: a transaction of the largest size pays less at mainnet's prices, so the parameters it was computed from may be false. The limit is the one the review of a witness file warns at (SPO-Xparty-SEC-601). A Plutus transaction's fee is shown without the line. A signer is told the same of somebody else's transaction: the review of a request received over a session, like that of a witness file, warns of a fee above the limit, Plutus script or not, because the requester chose it.

## Outputs

- **SPO-Xchain-OUT-751** **A list of the start of the epoch is said to be one.** When the actions and votes come from such a list (Ogmios always; a node whose live governance state cannot be read), `vote tally` prints a warning with the reason before the actions, also when none matches, and `vote create` prints it with the action, since an earlier vote may be missing.
- **SPO-Xchain-OUT-752** **What a deregistration could lose is said.** The deposit of an action returns to the account it names, or to the treasury when the account is gone. The node adapter reads those deposits from the live state. When no source had a live list, the summary of a deregistration states under "NOT CHECKED" that an action submitted in this epoch was not seen. A live list is not contradicted by an old one that lacks an action; an old one is by a live one that has it.
