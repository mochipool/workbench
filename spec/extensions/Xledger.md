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

## Invariants

- **SPO-Xledger-INV-940** What stays written by hand (bech32, ids, native scripts, COSE, reading an operational certificate and a `.plutus` file) gives the same value as Blink Labs' code for everything both read, and accepts nothing that theirs refuses, over random values and hostile encodings.
- **SPO-Xledger-INV-941** The bytes of every primitive are recorded, and a change of the record is explained in the commit that makes it.
