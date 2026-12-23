+++
id = "Xledger"
kind = "extension"
title = "Ledger files: canonical bytes, and the limits of the Conway ledger"
status = "draft"
contexts = ["pool-operations"]
use_cases = []
depends_on = ["05a", "24a", "25a"]
+++

# Xledger: ledger files

Not upstream behaviour: the scripts hand a certificate, vote or action file to cardano-cli and show what it prints. `spo` decodes the file itself ([ADR 0019](../../docs/explanation/adr/0019-cardano-primitives-from-blink-labs.md)), and the file may come from another operator.

## Preconditions and failures

- **SPO-Xledger-PRE-940** A certificate, pool certificate, vote or governance action file is accepted only when writing the decoded value again gives the bytes of the file. An integer in a longer form than needed, an indefinite length where cardano-cli writes a definite one, a list out of order and any trailing byte are refused with "not in the canonical encoding" or a decoding error. Known difference: cardano-cli writes a set of more than 23 pool owners with an indefinite length, and such a file is refused.
- **SPO-Xledger-PRE-941** The index of a governance action is at most 65535, as in the ledger. A larger one is refused when a vote or an action is built and when a file is read; it is never cut to fewer bits.
- **SPO-Xledger-PRE-942** A hard-fork action to a major protocol version above 12 is refused, when it is built and when a file is read: the Conway ledger does not read it.
- **SPO-Xledger-PRE-943** Text in a COSE structure that is not UTF-8 is refused.
- **SPO-Xledger-PRE-996** **A UTxO that holds a reference script is not spent.** The automatic selection of the paying inputs (every transaction command, and the shared-wallet ones) leaves out a UTxO that carries a reference script, as the choice of collateral already does: spending it would destroy the script, and the fee is computed without the size of reference scripts, so the ledger would refuse the transaction. When nothing else is left, the command refuses before anything is built, says how many UTxOs hold a reference script, and says to move the script's UTxO with a tool that handles reference scripts or to pay from another address. Deviation: upstream spends such a UTxO and computes the fee with `--reference-script-size 0` (SPO-Ptx-EXT-002, SPO-25b-EXT-005), and does not record or express reference scripts at all (SPO-Cutxo-IN-005).
- **SPO-Xledger-OUT-997** **What was left out is said.** When the selection left out UTxOs that hold a reference script, the confirmation summary shows one `WARNING` line with their number, saying that they are not spent and the script stays where it is.

## Invariants

- **SPO-Xledger-INV-940** What stays written by hand (bech32, ids, native scripts, COSE, reading an operational certificate and a `.plutus` file) gives the same value as Blink Labs' code for everything both read, and accepts nothing that theirs refuses, over random values and hostile encodings.
- **SPO-Xledger-INV-941** The bytes of every primitive are recorded, and a change of the record is explained in the commit that makes it.
- **SPO-Xledger-INV-981** **The offline snapshot keeps the reference scripts.** The rule of SPO-Xledger-PRE-996 holds offline: the snapshot of a payment address in the transfer file (`offline new`, `offline add`) lists the UTxOs that hold a reference script in a field of the port's own next to `utxoJSON`, `"spoReferenceScripts": ["<txhash>#<index>", ...]`, sorted, and left out when there is none; `utxoJSON` itself keeps upstream's shape (SPO-Ptransfer-OUT-005), because upstream's `execute` compares it with its own rendering as text (SPO-Ptransfer-PRE-004), which never names a reference script (SPO-Cutxo-IN-005), and upstream's offline scripts read only the fields they name. Reading the snapshot, a UTxO holds a reference script when the list names it or when its entry has a `referenceScript` field that is not null, the field `cardano-cli query utxo --output-json` writes, whoever wrote the file. A file that says neither (one of upstream's, or of an older `spo`) cannot tell, and is taken as written: its UTxOs are read as holding none and nothing is refused. `offline execute` refuses as stale a UTxO that the snapshot says holds a reference script and the chain says does not, and states in a `WARNING` line the UTxOs that hold one on the chain where the snapshot does not say so, since a transaction built from that snapshot may spend them. Inline datums and datum hashes are not carried further than they are: no selection, fee or check reads them.
- **SPO-Xledger-INV-999** **Sums of amounts do not wrap.** The total of the collateral inputs, and the fee of a transaction with a Plutus script (the size fee plus the price of its execution units), are added with a check: a sum past the largest amount is refused as an overflow, never taken modulo 2^64.
