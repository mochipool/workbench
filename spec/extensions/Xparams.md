+++
id = "Xparams"
kind = "extension"
title = "The light-mode parameters document: an unreachable host and a supplied copy"
status = "draft"
contexts = ["pool-operations", "chain-access"]
use_cases = ["NewSnapshot", "AddToSnapshot"]
depends_on = ["01workOffline", "Clight", "Cconf"]
+++

# Xparams: the light-mode parameters document

This spec is not upstream behaviour. In light mode upstream fetches one hosted protocol-parameters document (SPO-Clight-EXT-001) and stores it unchanged in the transfer file (SPO-01workOffline-EXT-002); when the host does not answer, the script stops. The port does the same and adds what an operator needs then: a refusal that names what is missing, and a copy of the same document given by hand.

Why the document and not the provider: the transfer file is read by upstream's `cardano-cli` on the offline machine, which needs cardano-cli's member names, the cost models in the ledger's order and the governance extras (SPO-01workOffline-EXT-001). Koios' `epoch_params` has other names and no governance extras, Ogmios answers in its own form, and the node adapter keeps only the values it models. The hosted file is therefore not replaced by a conversion.

## Interface

- **SPO-Xparams-IF-001** `spo offline new`, `offline add` and `offline add-drep` take `--parameters FILE`: the protocol parameters are read from FILE, a copy of the hosted light-mode document, and no request is made for them. Everything else (UTxOs, rewards, DRep state, the sync check, the era where a provider states one) is still read from the configured provider. Without a provider that states the era, it is the one the document records.

## Invariants

- **SPO-Xparams-INV-001** A supplied document is checked as the fetched one is, and refused by the same rules: a size bound, JSON with a `sposcriptsLightMode` object, `lastUpdate` at most six hours old (SPO-Cconf-PRE-006), the network magic of the workspace (SPO-Cconf-PRE-007) and the parameters the port reads. It is stored byte for byte.
- **SPO-Xparams-INV-002** No transfer file is written with a parameters document that is not in cardano-cli's names (no `txFeePerByte`), since the offline machine could not use it; nor without an era.

## Messages

- **SPO-Xparams-OUT-001** When the hosted document cannot be used, the error names its URL and the cause, says that nothing was written or sent, and gives the ways out: try again; `--parameters` with a fetched copy (and how to fetch it); or, to build and send from this computer, the operator's own node or Ogmios without Koios.
- **SPO-Xparams-OUT-002** A snapshot refused because no era is known, or because the parameters cannot be used offline, names `--parameters` and Koios as the ways out.
