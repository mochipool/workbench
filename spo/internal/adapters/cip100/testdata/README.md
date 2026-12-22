# Test documents of the anchor verification

Nothing here is made up by `spo`: the signatures were made by other people with
other tools.

| File | Source | Licence |
| --- | --- | --- |
| `cips/*` | <https://github.com/cardano-foundation/CIPs> at `f5edbd86a704225b7782cf172bec9e90e385dd11`: `CIP-0100/example.*`, `CIP-0108/examples`, `CIP-0119/examples`, `CIP-0136/examples`, `CIP-0169/examples` (`preview/` for the vote and the withdrawal) | CC-BY-4.0, the authors of the CIPs |
| `anchors/2024-11-19-hard-fork-info.jsonld` | <https://github.com/IntersectMBO/governance-actions> at `7197cb6d95202d6b6bee73f6da42b7e8156769b2`, `mainnet/2024-11-19-infohf/metadata.jsonld`: the anchor of a mainnet info action, signed with a plain key | the repository states none |
| `anchors/2025-09-03-snek-budget.jsonld` | the same, `mainnet/2025-09-03-info-snek/snek-budget.jsonld`: a mainnet info action signed by a wallet (CIP-0008) and by a plain key | the repository states none |
| `anchors/incorrect-author-example.json` | the same, `schemas/treasury-withdrawals/examples/`: a document whose author signature is wrong on purpose | the repository states none |
| `corpus.json` | Made here: every document with a body and a context in those two repositories, with its SHA-256, the blake2b-256 hash of the canonical body and the plain signatures as `jsonld` 8.3.3 and `rdf-canonize` 3.4.0 (the libraries of cardano-signer 1.35.0) and `@noble/curves` give them | - |
| `w3c-rdfc10.json` | <https://github.com/w3c/rdf-canon> at `5ffaaa13c0e19a2a2f9e60d0ecd9efaf3edab633`, `tests/rdfc10`: input and expected output of the evaluation tests with SHA-256, put into one file | W3C 3-clause BSD |

## The whole corpus

The other documents of the corpus are not copied. To check all of them, clone the
two repositories at the commits above side by side as `cips` and
`governance-actions`, and run in `spo/`:

```sh
SPO_CIP100_CORPUS=<that directory> go test ./internal/adapters/cip100 -run TestCorpus -v
```
