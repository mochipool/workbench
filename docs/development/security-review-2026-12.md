# Security review, December 2026

A review of the work merged for [ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md): the wallet proof between peers, the ADA Handle lookup, the Ogmios adapter, the backup sink on the standard library's HTTP client, and what the removal of the relay left. It covers the changes `dfdba116..84e738f8`. The reviewer did not write the code. It was read and tested in process, against stand-ins: no real device, Ogmios, Koios, S3 or STS was used.

Paths in the table are under `spo/internal/`, with the line numbers after the fixes of the review itself. R4 and R7 to R13 were worked on afterwards (issues #50 to #52); their evidence names the code as it was found.

## Findings

No finding is critical. The one major finding is fixed, and of the others all are fixed but R11, which is kept on purpose, so none is open that needs an entry of its own in the [concerns register](./go-reference-implementation-concerns.md).

| Id | Severity | Component | What can happen | Evidence | Fix or recommendation | Status |
| --- | --- | --- | --- | --- | --- | --- |
| R1 | major | Wallet proof, `party cosign` and `party prove --key` | A pool cold key that was imported under a payment name, in a workspace that knows its pool only by the id, signed a proof. `cosign` printed the signature for another member; `prove` signed and refused the answer only afterwards. The role history does not show such a key, and SPO-Xwalletproof-SEC-075 says a known pool id never signs. The signed text is a wallet proof and cannot serve as a transaction or a certificate, so the harm is a cold key in use and its public key shown, not a loss of the pool. | `adapters/cli/party_proof.go:243`, `:468`; `TestReviewAKnownPoolIDNeverSignsAProof` failed before the fix | Both commands refuse a known pool id (the workspace's own, or one in an enrolled party's scope) before the vault or a device is asked to sign | fixed |
| R2 | minor | `party cosign` | A member is asked to vouch for a device and saw only its fingerprint. Someone who passes on a text for his own device relies on the member not comparing 32 characters. | `adapters/cli/party_proof.go:332`, `:481`; `TestReviewCosignNamesTheDevice` | The question says for both devices: this device, "your party NAME", or "not a party you enrolled" | fixed |
| R3 | minor | Hardware proof | Whoever can change a stored signing file could write two paths in it, `path` and `Path`. Go took the last one for the check, and the device tool is expected to read `path`, so the check saw another path than the one signed with. The answer must still verify for the key that was asked for, which limits the use. | `adapters/hwcli/proof.go:93`; `TestReviewASigningFileWithTwoPathsIsRefused`: the stand-in was asked to sign | A repeated key, or one that differs from `path` only in case, is refused | fixed |
| R4 | minor | Provider API key | The stored key is not tied to its endpoint. Whoever can write `spo.toml` changes the `url` of `[ogmios]`, or names another provider's token in `token_record`, and the next command sends the key to that https host. For Vault and KMS a file that others can write is refused as the authority; for this key it is not. `provider set ogmios --url NEW` also keeps the key; it says so. | `adapters/cli/envflow.go:274`, `adapters/cli/provider.go:98`; `TestReviewAnUntrustedFileDoesNotGetTheAPIKey` in `spo/cmd/spo` is skipped and fails with `SPO_REVIEW_OPEN=1` | The key is stored with the scheme, host and port of its endpoint and sent only there; a key without one (stored earlier) is withheld until stored again, not bound on first use; a file untrusted for a reason of its own stores and releases no key. A platform that cannot check the file is left to the binding (SPO-Xcustody-SEC-101 to 103) | fixed |
| R5 | minor | S3 sink, reads | A download without a stated length that was cut at its deadline could be reported as complete: 37 of 2000 bytes and no error. The server sees the connection close, ends the body in good order, and that end wins the race. The SHA-256 of the pin or of the upload catches the short file, so nothing wrong is restored; but the operator is told that the object was changed, and the partial file is deleted instead of resumed. | `adapters/objstore/s3/s3.go:306`; the existing `TestS3DeadlineDoesNotTrustTheSinksContentLength` failed repeatedly on the loaded machine; `TestReviewAnEndAfterTheDeadlineIsNotTheEndOfTheObject` | An end that arrives after the transfer was cut is reported as the cut | fixed |
| R6 | minor | S3 sink, credentials from the environment | A long-term key passed the check when any token and an invented expiry stood beside it. AWS would refuse the request, but the rule is to refuse before anything is sent. | `adapters/objstore/s3/creds.go:49`; `TestReviewALongTermKeyWithAnInventedExpiryIsRefused` | A key id that AWS marks as long-term (`AKIA`) is refused. The expiry stays the operator's word; AWS enforces the real one | fixed |
| R7 | minor | ADA Handle | `party show NAME` looks the handle up unless `--no-lookup` is given, and so tells one or both providers that this machine is interested in the peer's address. `party list` asks only with `--handles`. | `adapters/cli/party.go:248`, `:593` | Opt-in with `--handles` in both, as said in the line that says nothing was looked up (SPO-Xparty-OUT-102) | fixed |
| R8 | note | S3 sink, web identity | `AWS_ENDPOINT_URL`, often set for a compatible store, is also where the web identity token is sent. The AWS SDKs do the same, and it must be https. | `adapters/objstore/s3/creds.go:159`, `s3.go:165` | The token goes to `AWS_ENDPOINT_URL_STS` or the region's STS; with `AWS_ENDPOINT_URL` and no STS variable a web identity is refused (SPO-Xbackup-SEC-101) | fixed |
| R9 | note | Wallet proof | The signed text does not name the network. The nonce and both devices bind it to one question, so an answer cannot be moved; a peer that names no address is simply not told which network was meant. | `domain/walletproof/challenge.go` | The signed text is `spo-wallet-proof-v3 network <magic> ...`; version 2 is replaced, not accepted beside it (SPO-Xwalletproof-SEC-104) | fixed |
| R10 | note | Ogmios | The first network check holds a lock during its request. Callers that wait for it do not see their own cancellation until it returns. It cannot be bypassed: a failed check is not kept and a wrong network is. | `adapters/ogmios/client.go:449` | The check is guarded by a channel a waiter can give up on (SPO-Xconfirm-INV-101) | fixed |
| R11 | note | Relay leftovers | `parties.SetPeerProof` has no caller, and no transport answers `ports.ErrIdentityRefused`. Neither weakens admission. | `app/parties/proof.go:202`, `app/multisig/outbox.go:193` | Kept. The peer mail work calls `SetPeerProof`; `ErrIdentityRefused` is the stated behaviour of the outbox for any transport (SPO-Xpeerlink-OUT-099), its file is being rewritten by that work, and removing it would withdraw the requirement | kept |
| R12 | note | Relay leftovers | The sealed address of a removed relay (`relay.addr`), which holds a pre-shared key, stays in an old workspace and in its backups, and no command deletes it. | `ports/party.go:386`, SPO-Xparty-INV-043 | `store purge-retired` lists and, after a typed word, deletes both retired kinds, with an audit entry; `store verify` says they are there (SPO-Xparty-IF-103) | fixed |
| R13 | note | Script wallets | The costliest script found that a peer can send (16 KiB, 12 unsigned keys) took 0.06 to 0.27 s to judge on a loaded machine. It is judged again for each accepted proof on every `party list` and `party show`. | `domain/nativescript/script.go:301`, `app/multisig/proof.go:591`; `TestReviewTheCostOfAPeersScriptIsBounded` | A script over 256 parts or 64 keys is not evaluated; the verdict is kept with the proof, bound to a hash of what was judged (SPO-Xparty-INV-106) | fixed |

A cold key of a pool that neither workspace knows still cannot be recognised. That is WP3 in the register, an accepted residual.

## Checked and found sound

**Wallet proof.** By reading, with the existing tests:

* The text has its own label; no transaction hash, certificate or policy message can take its form. Reserved prefixes keep other signing commands from producing one.
* The nonce, both devices, the wallet and the window are signed and compared. A question takes one answer and is removed in the transaction that accepts it. The clock allowance applies only before the start of the window, not after its end.
* COSE is parsed strictly; small-order keys are refused.
* Native scripts are judged as the ledger does, repeated keys and time bounds included. A script that needs no signature, an unknown slot and a Plutus script are never shown as proven. Depth, size and the number of keys are bounded.
* A staking part beside a proven key is never called proven, and what the peer only says is called its word.
* No proof feeds an authorisation decision.

**ADA Handle.** The policy id is fixed per network, and names are limited to the handle alphabet, so escapes, bidirectional marks and look-alike letters cannot be shown. A failed read, a disagreement and a truncated answer are "unknown", never "none".

**Ogmios.**

* The key travels only in a header. Redirects are not followed, plain http is only for the loopback, answers are bounded and amounts are read as exact integers.
* Text from the server is cleaned before it is shown.
* A submission is not repeated, its id is compared with the local one, and an unclear answer is reported as unknown.
* In the governance reads, one row that does not decode makes the whole answer unknown.

**S3 sink.**

* The hash of the streamed body is signed and sent as a checksum. Puts only create. https is required, redirects are not followed, and answers and listings are bounded.
* Object names keep to a fixed alphabet, and names from the store are cleaned before they are shown.
* The token file is read only through trusted directories. The answer of STS is parsed strictly, and credentials that live longer than 12 hours are refused. No secret was found in an error text.

**Relay removal.** `party serve` refuses an empty list of allowed peers. The retired records are never read.

## Not reviewed

* Real devices and live services: what a Ledger or Keystone shows and signs, a Demeter or Ogmios endpoint, AWS and STS.
* The tailcat library, and the peer link below the changes of this range.
* The terminal interface after the session code was removed, beyond a look at the added lines.
* The Vault and KMS adapters. R6 concerns the S3 sink only; whether KMS takes a long-term key with an invented token was not checked.
* ADRs 0005, 0006 and 0014 were read in part, so agreement with every decision in them is not claimed.
* The Koios adapter, except how it is used for handles.
