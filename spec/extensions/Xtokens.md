+++
id = "Xtokens"
kind = "extension"
title = "Token tickers and decimals where money is confirmed"
status = "draft"
contexts = ["pool-operations"]
use_cases = ["DescribeTokens"]
depends_on = ["12b", "Xhosts", "Ptx"]
+++

# Xtokens: what a confirmation says of a token

This spec is not upstream behaviour: upstream's scripts print the policy id, the asset name and, from its token-registry lookup, more, without saying how far that can be believed. A token is identified by its policy id and asset name, and what a transaction moves is the raw quantity. A ticker and a number of decimals are what a token registry says ([CIP-26](https://cips.cardano.org/cip/CIP-26)): a third party's claim that anyone with a minting policy can make, "ADA" included.

## Security

- **SPO-Xtokens-SEC-500** A ticker (at most 9 characters) and a name (at most 50) of the registry are printed in quotes, after control, bidirectional and invisible characters are removed (and the removal said), with every character outside printable ASCII written as `\u{hex}` and a cut marked. A ticker or name that reads as ADA or lovelace, also spaced, with look-alike characters of other scripts, with the ada sign or with a one-letter prefix, is marked `!! NOT ADA`.
- **SPO-Xtokens-SEC-501** The raw quantity, the policy id and the asset name are printed for every token whether or not the registry is asked; what the registry says is a further line that begins `says the registry:`, never a replacement. The scaled amount is exact (integer arithmetic). Decimals outside 0 to 19 are not used, and the line says so. An entry whose signatures or policy do not verify is not used.

## Invariants

- **SPO-Xtokens-INV-502** The lookup never fails or blocks a command: all the lookups of one confirmation share 5 seconds, at most 32 distinct assets are asked, the first failure that is not an answer ends them, and nothing is asked when the registry is `"off"`, in offline mode or on a network without a registry.

## Messages

- **SPO-Xtokens-OUT-503** The confirmations that list tokens (`wallet send`, `wallet send-assets`, `asset mint` and `asset burn` with the minted or burned asset on its own line, the other payment and pool summaries with outputs, the decoded body of `pool witness sign` and `tx witness show`, `status` and `send`) add the registry's line under each token, and then once: why nothing was looked up, or why the registry could not be asked, and that its word is an unverified claim of the named host.
- **SPO-Xtokens-OUT-504** Before `offline execute` asks to submit a queued transaction, it lists the tokens the signed transaction itself mints, burns and pays, each with the registry's line, at most 32 rows, and says how many are left out. The review of a peer's signing request (`party review`, and `party approve` before its summary block and question) lists them the same way, from the transaction of the request.
- **SPO-Xtokens-OUT-505** `address` shows the same registry line under each asset of a payment address, in its outputs and in its totals, with the same note; with the registry off or not answering it shows raw units and says why, and the query does not fail.
