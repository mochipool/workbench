# Ogmios provider: not confirmed against a live service

The Ogmios adapter (`spo/internal/adapters/ogmios`; [ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md) decision 7) was run against a real Ogmios 7.0.0 on a private network on 2026-12-22 ([Chain](./real-service-tests.md#chain)): every read, submission, script evaluation and following the chain. **It has never spoken to a hosted one**, Demeter's or another. The shapes are those of the published schema, `@cardano-ogmios/schema` 6.14.0. Issue #42 tracks the hosted run. For each item below, record the real answer as a fixture, then delete the item.

## Demeter

* That the endpoint accepts JSON-RPC over HTTPS `POST` at the URL its console gives, without a WebSocket.
* That the API key is read from the `dmtr-api-key` header when it is not in the host name, and what HTTP status and body a missing, wrong or rate-limited key gives.
* The Ogmios version it runs. The minimum the adapter needs, per query:

| Query | Needed for | Since |
| --- | --- | --- |
| `rewardAccountSummaries` answering a list | reward account | 6.13; the older object answers read Unknown |
| `operationalCertificates` | opcert counter | 6.12 |
| `delegateRepresentatives` and `stakePools` filtered as asked | DRep, pool | 6.11 |
| `governanceProposals` | governance actions; the deposits that return to an account | 6.8 |

## Confirmation depth (issue #55)

A wait for more than one confirmation follows the chain over a WebSocket at the configured address, with the same key header (SPO-Xconfirm-INV-745). To confirm on Demeter:

* That the endpoint takes a WebSocket, with the key in the header or in the host name. If it does not, the wait is refused before anything is built.
* Whether all requests of one URL reach one Ogmios and node. Each look is one conversation with one server, so the depth is true of that server; the reads over HTTP may be of another.

## Shapes and meanings

* A response carries the `id` of the request, or at least its `method`.
* An HTTP error status with a JSON-RPC error object for a refused request.
* `rewardAccountSummaries`: an account that is not registered is left out of the list, and so is one that is registered and delegates to nobody (seen on 7.0.0). Read as unknown.
* `stakePools`: a pool that is not registered is left out of the object. Read as "not registered". A pool with a pending retirement is still listed, and nothing in the answer says it is retiring.
* `delegateRepresentatives`: a DRep that is not registered is left out; an expired one is listed. The predefined options may be listed whatever the filter.
* `utxo` by output reference: an output that is spent or never existed is left out. Read as "not in the UTxO set". A transaction that failed phase 2 leaves only its collateral return.
* `operationalCertificates`: every pool that made a block is a key, and the number is the counter the node enforces.
* `constitutionalCommittee`: a member with a hot key who is not yet enacted, or no longer, is listed as `unrecognized`.
* `constitution`: `guardrails` is `null`, not missing, when there is no script.
* `protocolParameters`: `minFeeReferenceScripts.base` is a plain decimal, in lovelace per byte.
* `eraSummaries`: times are seconds from the system start, and the last era's end is after the tip.
* `submitTransaction`: codes 3000 to 3999 are rejections, except 3997, which is also what a transaction already in the mempool or in a block may give. 3997 and every code outside that range (other than an invalid request) are read as an unknown outcome.
* `evaluateTransaction`: code 3010 is a script that failed.

## The run

On preview, with Koios also configured:

1. `spo provider set demeter --url URL`, then `spo provider token set demeter`.
2. `spo capabilities`, then `spo pool opcert counter`, `spo pool opcert check` and a `spo stake deregister` that is declined at the prompt. Both providers must agree.
3. `spo provider order demeter koios`, and the same again.
4. A small payment with `--wait`, then `--wait --wait-confirmations 2`, which must state the block and the depth, or be refused before anything is built when the endpoint takes no WebSocket.
5. The same reads with a mainnet endpoint. Every one must be refused as another network.
