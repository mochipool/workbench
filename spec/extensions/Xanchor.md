+++
id = "Xanchor"
kind = "extension"
title = "Author signatures of governance documents (CIP-100)"
status = "draft"
contexts = ["pool-operations"]
use_cases = ["GenerateVote", "GenerateAction", "RegisterDRep", "CheckDRep", "ResignCommitteeColdKey"]
depends_on = ["21b", "21c", "23e", "24a", "25a"]
+++

# Xanchor: author signatures of governance documents

This spec is not upstream behaviour. Upstream runs `cardano-signer verify --cip100` and shows its verdict, which stops nothing (SPO-21c-EXT-004, SPO-24a-EXT-002, SPO-24a-EXT-003, SPO-25a-EXT-003). The port checks the signatures itself and refuses what it cannot verify unless the operator says otherwise.

Terms: a **document** is the JSON at an anchor's URL, of [CIP-100](https://cips.cardano.org/cip/CIP-0100) or of a CIP that extends it (CIP-108, CIP-119, CIP-136, CIP-169). Its **body** is what the authors sign; the `authors` and the `@context` are not signed.

## Security

- **SPO-Xanchor-SEC-520** **When a document is verified.** Only when it names at least one author, every author entry has a signature that verifies, no key occurs twice, `hashAlgorithm` is `blake2b-256`, and the signatures cover the whole body (SEC-522). A document that names no author is **unsigned**. Everything else, every error included, is **not verified**, with the reason.
- **SPO-Xanchor-SEC-521** **What is signed.** The blake2b-256 hash of the canonical N-Quads of the body, read as JSON-LD with the document's own context and canonicalised by URDNA2015. Only the part of JSON-LD that these documents use is read; anything else (`@id`, `@value`, `@graph` or a context in the body, `@import`, `@base`, language maps, aliases of keywords, a number that tools read differently, a key that occurs twice in an object, an IRI with a character that N-Quads does not allow) refuses the document.
- **SPO-Xanchor-SEC-522** **Parts no signature covers.** A field or a type that the context does not define, and a null, are left out of the signed text without a trace. Each is listed with its place, at most 20 of them, and the document is not verified. cardano-signer refuses such documents too.
- **SPO-Xanchor-SEC-523** **What is not signed cannot mislead.** The context maps the names of the fields, and no signature covers it. A field whose signed statement is that of another field (a `title` that stands for the abstract) counts as not covered. An author's name is not signed: it is shown as a claim, next to the key. The title is taken only from a verified document.
- **SPO-Xanchor-SEC-524** **Bounds, and no network.** The check contacts nothing. A context that is a link is read from the copies of the CIP contexts built into the program, each pinned by its SHA-256; any other link refuses the document. A document without a context has the one of CIP-100. A document is refused above 1 MiB, 32 levels, 64 authors, 50,000 statements, or a fixed amount of canonicalisation work (blank nodes that look alike cost exponential work in the algorithm).

## Signatures

- **SPO-Xanchor-EXT-525** `ed25519` is a plain signature over the hash by the 32-byte `publicKey`. `CIP-0008` (and its old name `CIP-0030`) is a wallet signature: a `COSE_Sign1` whose payload is the hash, by the key `publicKey`, with an address in its protected header that belongs to that key. Any other algorithm does not verify.

## Invariants

- **SPO-Xanchor-INV-526** The canonical text of a body is byte for byte that of the reference tools: the vectors of CIP-100, CIP-108 and CIP-136, and `jsonld.js` with `rdf-canonize`, which cardano-signer uses, over the documents of the CIP repository and of Intersect's governance-actions repository. It does not depend on the order of the fields. The canonicaliser passes the W3C tests of RDFC-1.0, except the escapes of control characters, where the tools that sign keep the older rule.

## Preconditions

- **SPO-Xanchor-PRE-527** **The operator's own anchor** (`drep register`, `committee resign`, `vote create` and `action create` with an anchor URL). A document that is not verified, is unsigned, or was not downloaded refuses the run before anything is signed or stored, unless `--anchor-unverified` is given; the summary and the result then say why it is not verified. `drep register` takes an unsigned document: CIP-119 has no authors, and the DRep's key registers its hash.
- **SPO-Xanchor-PRE-529** **The document of an action that is voted on.** With one action id the decision was given before anybody saw the document, so a document that is not verified, does not hash to the anchor on chain or cannot be downloaded refuses the vote unless `--anchor-unverified` is given. With `all` the result is shown and the operator is asked; a vote given then is recorded as a decision. `drep status` shows the result and refuses nothing.

## Messages

- **SPO-Xanchor-OUT-528** The result comes first (`VERIFIED`, `UNSIGNED` or `NOT VERIFIED` with the reason), then each author with `signature valid` or `signature INVALID`, the whole key, the algorithm, the claimed name in quotes and the reason, then each part no signature covers, then that a signature proves the key only. A refusal holds the same lines. They stand in the summary of a transaction, before the question for a vote, and in the output of `drep status`, `vote create` and `action create`.
