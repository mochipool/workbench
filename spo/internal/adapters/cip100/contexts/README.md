# Built-in JSON-LD contexts

Copies of the contexts the CIPs publish, from
<https://github.com/cardano-foundation/CIPs> at
`f5edbd86a704225b7782cf172bec9e90e385dd11` (CC-BY-4.0, the authors of the CIPs),
unchanged. `verify.go` pins each by its SHA-256. They are read for a document whose
`@context` is a link to one of them; `spo` never downloads a context.

`cip-0100.common.jsonld` has had one other version (December 2023 to January 2024,
with IRIs under `cips.cardano.org`). A document signed under that one and linking to
the file does not verify.
