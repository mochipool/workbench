# Tests against real services

Most tests of `spo` use stand-ins inside the test process. The tests on this page talk to a real service, or to an emulator of one, that you name in environment variables. Their names contain `Real` (`TestRealS3…`, `TestRealVault…`). Without the variables they skip and say which one is missing.

Rules for every section:

* A test reaches the address you configured, and servers it started itself on loopback, and nothing else. The guard in `spo/test/netguard` refuses every other host.
* Use a throw-away server, bucket or key. The tests make and delete things on it.
* Run the commands from `spo/`.
* "Verified against an emulator" is not "verified against the service". The tables say which one it was.

## Vault and OpenBao (Transit unlock factor)

| Variable | Meaning |
| --- | --- |
| `SPO_TEST_VAULT_ADDR` | A running server: `https://host:port`, or `http://` to a loopback IP address (`http://127.0.0.1:8200`, not `localhost`) |
| `SPO_TEST_VAULT_TOKEN` | A token for it. With a root token of a throw-away server (`vault server -dev`) the tests make mounts, keys, policies and tokens of their own and remove them. Any other token is used as it is, for the contract test only |
| `SPO_TEST_VAULT_KEY` | `<mount>/<key name>`: the Transit key a token that is not root may use |
| `SPO_TEST_VAULT_CACERT` | A PEM file of the server's CA, when the system roots do not have it |
| `SPO_TEST_VAULT_BIN` | The path of a `vault` or `bao` binary. The tests start servers of their own with it (raft storage, TLS under a test CA, an audit file), which they can seal, stop and join with a standby |
| `SPO_TEST_VAULT_OLD_BIN` | A `vault` binary before 1.13, to see that it is refused |

**On your own Vault, with your own token.** Make the key and the policy of [the how-to](../how-to/unlock-with-vault-or-kms.md#vault-transit), log in, and run:

```
SPO_TEST_VAULT_ADDR=https://vault.example:8200 SPO_TEST_VAULT_TOKEN="$(vault print token)" \
SPO_TEST_VAULT_KEY=transit/spo-unlock go test -count=1 -v -run TestRealVaultPassesTheContract ./internal/adapters/vaultkms/
```

It wraps and unwraps random bytes and leaves nothing behind.

**Everything, on servers the tests start:**

```
SPO_TEST_VAULT_BIN="$(command -v vault)" go test -count=1 -v -run TestRealVault ./internal/adapters/vaultkms/ ./cmd/spo/
```

**A dev server in a container** (what a CI job with a service container does; the tests that need to seal or audit the server skip):

```
docker run -d --name vault -p 127.0.0.1:8200:8200 -e VAULT_DEV_ROOT_TOKEN_ID=root hashicorp/vault
SPO_TEST_VAULT_ADDR=http://127.0.0.1:8200 SPO_TEST_VAULT_TOKEN=root go test -count=1 -v -run TestRealVault ./internal/adapters/vaultkms/ ./cmd/spo/
```

### Results, 2026-12-22

| Service | Version | Passed | Differs or skipped |
| --- | --- | --- | --- |
| HashiCorp Vault, own server (raft, TLS) | 2.2.3 | The adapter tests and the command-layer tests | Namespaces: Enterprise only, skipped |
| HashiCorp Vault, dev server in a container | 2.2.3 | The adapter tests that need no server of their own, and the command-layer tests | Seal, standby, audit log: skipped |
| HashiCorp Vault, own server | 1.13.0 | The adapter tests and the command-layer tests | `associated_data` works from this version |
| HashiCorp Vault, own server | 1.12.11 | Refused, as it must be | Ignores `associated_data` with a warning |
| OpenBao, own server (raft, TLS) | 2.7.4 | The adapter tests, namespaces included, and the command-layer tests | |

The command-layer tests are `TestRealVaultThroughTheCommandLayer` and `TestRealVaultUsingAColdKeyAsksNothingMore` in `cmd/spo`. All rows ran on the same code.

What the tests cover: the contract with each AEAD key type (`aes128-gcm96`, `aes256-gcm96`, `chacha20-poly1305`) and with a service, batch, periodic and AppRole token under the documented policy; a JWT login against Vault's own JWT method with a key pair of the test; refused keys (derived, RSA, Ed25519, HMAC, missing); a root token, an unknown token, a revoked one (before and while the client holds it), an expired one, a renewed one, one that runs out of uses; a policy without decrypt and a policy for nothing; a rotated Transit key, `rewrap`, `min_decryption_version`; a sealed, stopped and restarted server; no CA, another CA, a name the certificate does not have; a standby that forwards, one that redirects, one whose active node is gone; answers damaged by a proxy in front (huge, padded, cut, doubled, HTML, empty, slow). At the command layer: `slot add-backend`, `--unlock backend`, `spo serve`, a slot removed and added again after a key rotation, a revoked token, a sealed server while the passphrase still opens, and the number of calls an unlock and a cold-key operation make (three, and no more).

What a real server does differently from the old stand-ins:

* A token's end and a missing right are both 403. The client now tells them apart by the call that was refused.
* Transit's `rewrap` refuses a ciphertext that was made with associated data. Neither the ADR nor the how-to had said so.
* A standby whose active node is gone answers `307` with the address of the dead node, not `503`.
* An answer whose connection ends before its declared length was accepted when what had arrived was whole. It is refused now. (Found with the proxy in front of the real server.)

### What the operator of the Vault learns

Read from the file audit device of a Vault and an OpenBao server while the tests ran (`TestRealVaultAuditLog`):

| In clear | As an HMAC under a key of the server | Not sent at all |
| --- | --- | --- |
| Time, client address, the token's accessor, display name, policies and metadata, the mount and key name, the kind of call | The token, the wrapped secret, the ciphertext, the associated data (genesis nonce and slot id) | The workspace's name and path, pools, the command, the slot's passphrase, any cold key |

The HMAC of the associated data is the same at each unlock of a slot, so the log links the unlocks of one slot. The server itself sees the wrapped secret in clear while it answers, and a device with `log_raw=true` writes it and the token in clear. That secret opens nothing without the slot's other factor.

## AWS KMS (unlock factor): emulators only

**No test has run against AWS.** There were no AWS credentials to test with. What ran is the wire protocol against two emulators.

| Variable | Meaning |
| --- | --- |
| `SPO_TEST_KMS_ENDPOINT` | An emulator on loopback, or the public endpoint of your key's region |
| `SPO_TEST_KMS_KEY_ARN` | The key to use. An emulator may leave it out: the tests make keys there. At any other address it is required, and no key is made, disabled or deleted |
| `SPO_TEST_KMS_ACCESS_KEY`, `SPO_TEST_KMS_SECRET_KEY`, `SPO_TEST_KMS_SESSION_TOKEN` | A session of an emulator that checks signatures. Your own `AWS_*` variables are used only at an address that is not loopback |
| `SPO_TEST_KMS_NODECRYPT` | `id,secret,token` of a session without `kms:Decrypt` |
| `SPO_TEST_STS_ENDPOINT`, `SPO_TEST_KMS_ROLE_ARN` | An emulator's STS and a role to assume there with a web identity |

**On your own AWS account.** Make a symmetric key, log in, and run (two Encrypt calls or fewer and about ten Decrypt calls, each a fraction of a cent):

```
eval "$(aws configure export-credentials --format env)"
SPO_TEST_KMS_ENDPOINT=https://kms.eu-west-1.amazonaws.com SPO_TEST_KMS_KEY_ARN=arn:aws:kms:eu-west-1:<account>:key/<id> \
go test -count=1 -v -run 'TestRealKMSPassesTheContract|TestRealKMSRefusesCredentials' ./internal/adapters/vaultkms/
```

**An emulator that checks signatures and policies** (moto; the script starts it, makes a key and two sessions, and prints the variables):

```
pip install 'moto[server,kms,sts,iam]'
python3 test/realsvc/moto_kms.py > /tmp/kms.env &
. /tmp/kms.env; go test -count=1 -v -run TestRealKMS ./internal/adapters/vaultkms/
```

**LocalStack** (key states and STS; it does not check signatures):

```
docker run -d --name localstack -e SERVICES=kms,sts,iam -e PARITY_AWS_ACCESS_KEY_ID=1 -p 127.0.0.1:4566:4566 localstack/localstack:4
SPO_TEST_KMS_ENDPOINT=http://127.0.0.1:4566 SPO_TEST_STS_ENDPOINT=http://127.0.0.1:4566 \
SPO_TEST_KMS_ROLE_ARN=arn:aws:iam::000000000000:role/spo go test -count=1 -v -run TestRealKMS ./internal/adapters/vaultkms/
```

### Results, 2026-12-22

| Emulator | Version | Passed | Differs or skipped |
| --- | --- | --- | --- |
| moto (`test/realsvc/moto_kms.py`) | 5.2.7 | Contract, refused credentials (signature, session token, key id, a session without `kms:Decrypt`), faulty answers | Leaves out `EncryptionAlgorithm`, which the script adds; words refusals in XML with status 403; does not check the time; no web identity; key states skipped |
| LocalStack | 4.14.0 | Contract, web identity through its STS, faulty answers; of the key states: disabled, scheduled for deletion, another key, another region | Checks no signature; encrypts with an asymmetric key under `SYMMETRIC_DEFAULT`, which AWS documents as refused. The test logs that and goes on. The test of refused credentials is skipped |

What remains for a real AWS KMS:

* That AWS accepts the signature and the exact answers have the shape the client insists on (`KeyId`, `EncryptionAlgorithm`).
* A key policy with conditions on `kms:EncryptionContext:spo-genesis` and `kms:EncryptionContext:spo-slot`. Neither emulator applies conditions to the test.
* AWS's own refusal of a request more than five minutes off. The emulators do not check the time; the default suite does, against a stand-in taught AWS's documented answer.
* Real throttling (the tests put a proxy in front that answers in AWS's words), the public STS with a real web identity, and an IAM Identity Center session.
* Other clouds: `spo` has no client for Google Cloud KMS or Azure Key Vault. Only Vault Transit and AWS KMS are built.

## S3: workspace in a bucket, lease, backup sink

| Variable | Meaning |
| --- | --- |
| `SPO_TEST_S3_ENDPOINT` | `https://host[:port]`, or `http://` to a loopback address |
| `SPO_TEST_S3_ACCESS_KEY`, `SPO_TEST_S3_SECRET_KEY` | The key pair |
| `SPO_TEST_S3_BUCKET` | A bucket for tests, without versioning. On a loopback server it is made when it is absent |
| `SPO_TEST_S3_REGION` | The region to sign for; `us-east-1` when unset |
| `SPO_TEST_S3_SESSION_TOKEN` | The session token of the key pair. Required for a server that is not on loopback: `spo` takes short-lived credentials only. On loopback the tests ask the server's STS for a session, and send a token of no meaning when it has none |
| `SPO_TEST_S3_LOCK_BUCKET` | A bucket with versioning, Object Lock and a default COMPLIANCE rule, for the backup tests. On loopback the tests make `<bucket>-lock`. **What they put there stays until its retention ends** |
| `SPO_TEST_S3_CA_BUNDLE` | A PEM file that replaces the system roots |
| `SPO_TEST_S3_DOMAIN` | The domain of virtual-host addressing (`s3.eu-west-1.amazonaws.com`), to test that form too. For a plain-http server on loopback, configure the server for `example.com` and name that |

`spo` speaks https only. For a plain-http server on loopback the tests stand a TLS front before it, which changes no byte and cuts connections when a test asks for lost answers. Every test works under a random prefix `spo-test/<hex>` and removes it.

**On your own bucket, at AWS, R2 or GCS.** No such bucket has been tested: there were no credentials. Make two throw-away buckets (the second with Object Lock and a default COMPLIANCE rule of one day), log in, and run:

```
eval "$(aws configure export-credentials --format env)"; \
SPO_TEST_S3_ENDPOINT=https://s3.eu-west-1.amazonaws.com SPO_TEST_S3_REGION=eu-west-1 SPO_TEST_S3_DOMAIN=s3.eu-west-1.amazonaws.com \
SPO_TEST_S3_ACCESS_KEY="$AWS_ACCESS_KEY_ID" SPO_TEST_S3_SECRET_KEY="$AWS_SECRET_ACCESS_KEY" SPO_TEST_S3_SESSION_TOKEN="$AWS_SESSION_TOKEN" \
SPO_TEST_S3_BUCKET=<bucket> SPO_TEST_S3_LOCK_BUCKET=<locked bucket> \
go test -p 1 -count=1 -v -timeout 60m -run TestRealS3 ./internal/adapters/objstore/... ./internal/adapters/objlease/ ./cmd/spo/
```

It makes some tens of thousands of small requests. For R2, use the account's endpoint, the region `auto`, temporary credentials, and no `SPO_TEST_S3_DOMAIN`. Google's XML API has, as far as we know, preconditions on generations and no `If-Match` on a put; expect `spo` to refuse GCS.

**SeaweedFS** (its release binary; `s3.json` holds one identity with the key pair and the actions Admin, Read, Write, List and Tagging):

```
weed server -dir=./data -ip=127.0.0.1 -ip.bind=127.0.0.1 -filer -s3 -s3.port=8333 -s3.config=s3.json -s3.domainName=example.com -volume.max=100 &
SPO_TEST_S3_ENDPOINT=http://127.0.0.1:8333 SPO_TEST_S3_ACCESS_KEY=weedkey SPO_TEST_S3_SECRET_KEY=weedsecret SPO_TEST_S3_BUCKET=spo-test SPO_TEST_S3_REGION=us-east-1 \
go test -p 1 -count=1 -v -timeout 60m -run TestRealS3 ./internal/adapters/objstore/... ./internal/adapters/objlease/ ./cmd/spo/
```

**LocalStack:** `docker run -d -e SERVICES=s3,sts -p 127.0.0.1:4566:4566 localstack/localstack@sha256:3ebc37595918b8accb852f8048fef2aff047d465167edd655528065b07bc364a` (4.14.0), then the same command with the endpoint `http://127.0.0.1:4566` and the key pair `test`, `test`.

### Results, 2026-12-22

Run by hand on one machine, all servers on loopback, with the code of that day.

| | SeaweedFS 4.59 (release binary) | LocalStack 4.14.0 (image) | Garage 2.1.0 (image) |
| --- | --- | --- | --- |
| Conditional writes | Honoured | Honoured | **Ignored**: `If-None-Match` and `If-Match` answer 200 |
| Client (`TestRealS3Client`) | Pass | Pass | Fails, as it must |
| 16 writers, 150 rounds of creates and 150 of overwrites | One winner each; the others get 412 `PreconditionFailed` | The same | Two or more winners in every round |
| Versions and Object Lock | Pass | Pass | No Object Lock (501) |
| Lease: 8 processes, 1600 turns, lost answers, 3 holders killed | Pass; a killed holder is passed over after 10.1 s (term and margin: 8 s) | Pass; the same | Fails with two holders, as it must |
| Backup sink, and backup and restore by the program | Pass | Pass | Not run: no Object Lock |
| Workspace: move, attach, checkpoint, verify, rollback by the store, back home | Pass | Pass | `store move` refuses it and says why; the workspace is unharmed |
| Turns: a session and four writers in processes of their own, then a killed session | Pass | Pass | Not run |

What differs, and what the servers do not support:

* No server answered 409 `ConditionalRequestConflict`; only the stand-in has.
* SeaweedFS does not check the region of a signature. In this setup it gives out no session token (its STS answers 403), so the token the tests sent meant nothing to it.
* LocalStack checks no signature, no clock, no region and no body hash. It says nothing about whether our requests are signed correctly; SeaweedFS and Garage do.
* Garage has no STS. It answers a wrong region with 400 `AuthorizationHeaderMalformed` and a wrong body hash with 400 `InvalidDigest`.
* Virtual-host addressing passed on SeaweedFS and Garage and was not tried on LocalStack.
* Neither `spo` nor its sink deletes a backup; the bucket's lifecycle does, once the retention ends. The backup test checks that the credential that wrote a backup cannot delete it.

**MinIO: no result is claimed.** Docker Hub has no `minio/minio` image any more, and this project does not build other people's servers from source. Before that rule, one build of RELEASE.2025-10-15T17-29-55Z was tried and thrown away; the final code has not run on it and CI does not. Two behaviours seen there are kept as modes of the stand-in `spo/test/s3stand`, so the default suite covers them: it hangs up after a 412 without `Connection: close` (`CloseAfterRefusal`), and its version listing gives a delete marker an empty ETag and ends the key marker with a hint to its cache (`MinIOVersions`).

These runs found four faults, all fixed with tests in the default suite: S3R-1 to S3R-4 in the [concerns register](./go-reference-implementation-concerns.md#object-store-lease-adr-0015-work-package-6).

## In CI

The `services` job of [`go.yml`](../../.github/workflows/go.yml) runs them, for a pull request to main only, against Vault in dev mode, Vault binaries of two releases, the KMS and STS emulator `spo/test/realsvc/moto_kms.py`, and two S3 servers: SeaweedFS (the project's release binary, checked against its sum) with every S3 test, and LocalStack (a service container pinned by digest) without the long races. It fails when none of `TestRealS3…` or `TestRealVault…` passed. None of this is AWS or a production Vault.

## Hardware wallets

There is no opt-in test here. The released `cardano-hw-cli` reaches a Ledger over USB only, so an emulator cannot stand in without building the tool and the app from source. What ran once on the real Ledger app, what only the stand-in has seen, and what to try on a device are in the [device checklist](./hardware-device-checklist.md#what-ran-on-real-firmware).


## Chain

A private Cardano network on this machine, made by `tools/devnet.sh`: two block-producing cardano-nodes in the Conway era and an Ogmios, all real releases, in containers. The tests are in `spo/test/devnet`. They read through both chain adapters side by side, with cardano-cli as the third opinion, and then run the operator's journeys with the real `spo` binary, every transaction being built and signed by the native code and judged by the ledger.

```sh
eval "$(tools/devnet.sh up /tmp/devnet)"
cd spo && go test -count=1 -v -timeout 60m ./test/devnet/
../tools/devnet.sh down /tmp/devnet
```

**This is not Demeter and not a public network.** No hosted Ogmios has been asked, and the network has two pools, an epoch of 90 seconds and a handful of accounts.

### Variables

`tools/devnet.sh up` and `env` print them.

| Variable | Meaning |
| --- | --- |
| `SPO_TEST_NODE_SOCKET` | the socket of a cardano-node |
| `SPO_TEST_OGMIOS_URL` | an Ogmios; the only one that may be another machine (the network guard lets the tests dial it and nothing else) |
| `SPO_TEST_OGMIOS_KEY` | its key, if it wants one |
| `SPO_TEST_NETWORK_MAGIC` | default 2 (preview; the private network has the same) |
| `SPO_TEST_FAUCET_SKEY` | a funded payment key |
| `SPO_TEST_SHELLEY_GENESIS`, `SPO_TEST_BYRON_GENESIS` | the genesis files, which every command is given |
| `SPO_TEST_DEVNET_STATE` | the state directory of `devnet.sh`. The journeys spend, register and cut the network in two: they run only where this is set |
| `SPO_TEST_BINARY` | an `spo` to test instead of one built from the source |

The script takes the node, cardano-cli and Ogmios from one Docker Hub image by the authors of Ogmios, pinned by digest. Where Docker Hub refuses (HTTP 429, a rate limit), `DEVNET_IMAGE` names another image with `cardano-node`, `cardano-cli`, `ogmios`, `jq` and a shell, and the public networks' files in `/config`; the runs below used one put together from the two GitHub release archives. Nothing is built from source.

The default image has cardano-node 11.0.1. For the node and the cardano-cli of the [release set](../reference/release-set.md), put the two binaries of the cardano-node release archive (checked against the checksum file of the release) over those of the default image, and name the result in `DEVNET_IMAGE`:

```dockerfile
FROM cardanosolutions/cardano-node-ogmios:v7.0.0_11.0.1@sha256:4f5f5cd36634a0c52d40514621f8362a549dbae5e00e589a36628f63adf248e8
COPY --chmod=0755 bin/cardano-node /usr/local/bin/cardano-node
COPY --chmod=0755 bin/cardano-cli /usr/local/bin/cardano-cli
```

The journeys build their `spo` with one variable set otherwise (`spo/test/loopbackbin`): the pool's metadata is served from this machine, and the program as released reads it over https from a public address only. With `SPO_TEST_BINARY` the pool journey therefore stops at the registration.

The guardrails journey needs a network that can foresee the 100000 slots a transaction is given: `DEVNET_K=20000 tools/devnet.sh up DIR`, with `SPO_TEST_GUARDRAILS=1`. With the default network it is skipped, and with that one no rewards are paid, so the pool journey needs the default.

### Against Demeter

The reads, the refusal of a transaction that is none, and following the chain over a WebSocket, against a hosted Ogmios. Nothing is spent. This has not been run:

```sh
cd spo && SPO_TEST_OGMIOS_URL=https://... SPO_TEST_OGMIOS_KEY=... SPO_TEST_NETWORK_MAGIC=2 \
  go test -count=1 -v -run 'TestTheAdaptersReadTheChain/ogmios|TestOgmiosFollows' ./test/devnet/
```

What may differ there: the key in the `dmtr-api-key` header or in the host name; the status and body of a missing, wrong or rate-limited key; an endpoint that takes HTTP `POST` but no WebSocket (`--wait-confirmations` above 1 is then refused before anything is built); requests that reach different Ogmios behind one URL, whose tips differ; an Ogmios older than 7.0.0 ([ogmios-unconfirmed](./ogmios-unconfirmed.md) has the versions each query needs).

### Results, 2026-12-22

cardano-node 11.0.1 (`97036a66`), cardano-cli of the same release, Ogmios v7.0.0 (`b3a830a1`), protocol version 10.0. The node's archive has the checksum its release publishes; Ogmios publishes none, so its archive was not checked. No older node or Ogmios was run.

| Test | Result | What it did |
| --- | --- | --- |
| `TestTheAdaptersReadTheChain` | passed, node and Ogmios | Every read, and a submission of bytes that are no transaction |
| `TestTheAdaptersAgree` | passed | Both adapters give the same parameters, pools, accounts, counters and committee; cardano-cli agrees on the parameters |
| `TestOgmiosFollows` | passed | The chain over a WebSocket |
| `TestASecondSubmissionIsNotARejection` | passed, node and Ogmios | One transaction submitted twice, from the mempool and from a block |
| `TestJourneyMoney` | passed, node and Ogmios | ADA and a native token (minted, sent, burned), submitted through each, waited for to a depth of 3 |
| `TestJourneyRewards` | passed | Register, delegate, wait for real rewards, claim them, deregister |
| `TestJourneyPool` | passed | A pool with two owners on three computers: registration, a pool vote, an update without a second deposit, retirement, the deposit back. The cold key and the co-owner sign by file |
| `TestJourneyGovernance` | passed | A DRep registers, votes, is counted and retires; information and no-confidence actions |
| `TestJourneyGuardrails` | passed, on a network of its own (`DEVNET_K=20000`) | A treasury withdrawal and a parameter change with a Plutus guardrails script that always succeeds, evaluated by Ogmios |
| `TestRollback` | passed | The network is cut in two; a transaction with 2 confirmations is rolled back, and both adapters then say that they do not know it |

### Results, 2026-12-23, with the node of the release set

cardano-node 11.2.4 and its cardano-cli 11.7.0.0, from the release archive of cardano-node (the checksum its release publishes), over the default image; Ogmios v7.0.0 (`b3a830a1`) as before; protocol version 10.0. In one microVM with 2 CPUs and 8 GiB. Three runs: the whole package twice, then three journeys again.

| Test | Result |
| --- | --- |
| `TestTheAdaptersReadTheChain`, `TestOgmiosFollows`, `TestASecondSubmissionIsNotARejection` | passed in both whole runs |
| `TestTheAdaptersAgree` | passed, once the test read the genesis of this cardano-cli (below) |
| `TestJourneyMoney` | passed in two runs of three, node and Ogmios. In one run the node half lost a transaction (below); the Ogmios half passed |
| `TestJourneyRewards`, `TestJourneyGovernance` | passed |
| `TestJourneyPool` | passed twice, once the binary could read the metadata (below). The pool is registered with the relay `IP:192.0.2.7:3001`, and cardano-cli reads `"IPv4": "192.0.2.7"` back from the node's ledger: the address is on chain in network order (register BLK1) |
| `TestRollback` | passed in two runs of three; in one the two halves did not become one chain within 3 minutes, after the half with the transaction had won four times |
| `TestJourneyGuardrails` | not run with this node |

What the runs found, all in the tests and none in the program:

* **cardano-cli 11.7.0.0 writes the pools and the stake of a new genesis elsewhere**: `staking` is empty, and they are under `extraConfig.stakePools` and `extraConfig.stakeCredentials`. The tests read both places. `spo` reads neither.
* **The pool journey could not register**: since review nine the program reads pool metadata over https from a public address only, and the journey serves it from this machine. The journeys' binary is built with that one variable set otherwise (`spo/test/loopbackbin`).
* **A transaction can be lost on this network, and a journey that sent it then fails.** Both producers made a block in slot 28; the node that had the transaction in its block switched to the other's, which did not hold it, and a node does not put the transactions of a block it leaves back into its mempool. `spo` said what was true ("in the mempool, in no block yet", then "has not seen it") and ended its wait after 5 minutes. With two producers and an active-slot coefficient of 0.5, both lead the same slot about once in twelve. Seen once in three runs; whether it is more frequent than with cardano-node 11.0.1 was not measured. Run the journey again.

### On a real ledger, only on stand-ins, not tried

| | Exercised on a real ledger (this private network) | Only on stand-ins | Not tried |
| --- | --- | --- | --- |
| Reads | Tip, parameters, UTxO, accounts, pools, counters, DReps, committee, constitution, actions, votes | Koios; replies of a node before 11.0.1 | The size and speed of a public network, above all the live governance state on mainnet (DEV-1) |
| Payments | ADA; native tokens minted, sent and burned under a policy of one key; submission through the node and through Ogmios | Hardware wallets, multi-signature wallets | |
| Stake | Register, delegate to a pool, vote delegation, reward claim, deregister, the refusal to deregister an account that an open action pays back to | | |
| Pool | Register, update, retire, deposit return, co-owner and cold key by file, operational certificate issued | Signing through a session, a relay or a mailbox; hardware owner keys | A block made with a certificate `spo` issued |
| Governance | DRep register and retire; information, no-confidence, treasury and parameter actions; votes of a DRep and a pool | Hard-fork, committee and constitution actions; committee votes and hot keys | An action ratified and enacted |
| Scripts | A guardrails script that always succeeds | | The guardrails script of a public network; evaluation on preview, whose horizon is shorter than a transaction's validity (DEV-5) |
| Confirmation | Depth from blocks, over the node socket and the WebSocket; a rollback | | A rollback on a public network |
| Ogmios | 7.0.0, self-hosted, without a key | Keys, rate limits, faulty answers | Demeter, and any other hosted one; 6.x |

### Findings

All are fixed, and each has a test that runs without a node, most on the bytes the real node sent.

* **The node adapter could not read the constitution, the committee or the ratify state.** gouroboros v0.219.0 expected another shape than the node sends; v0.227.3 reads them (SPO-Xchain-INV-747).
* **An action or a vote of this epoch was missing.** The node's list of proposals, and Ogmios', is a snapshot of the epoch's start. The node adapter reads the live state now; Ogmios has none, so an action it does not list is unknown (INV-746), and the tally says that its votes are of the epoch's start (OUT-751).
* **`stake deregister` did not see an action submitted in the same epoch**, whose deposit would have gone to the treasury. It reads the live state now; where only an old list exists, the summary says so (OUT-752).
* **The node adapter called a transaction "rejected" that was in a block already.** Whoever pays again then pays twice. The outcome is unknown now, as it was over Ogmios (INV-753).
* **An idle account read as "not registered" over Ogmios.** Ogmios leaves out an account that delegates to nobody (INV-748). With Ogmios alone, `stake register` therefore needs `--allow-unverified`.
* **A committee term without an end** read as a very large epoch (INV-749).
* **The node's parameters lacked cost models and execution prices**, so an action with a script could not be built from them (INV-750).
* **Two providers "disagreed" about a transaction that one had only in its mempool.** It is pending.
* **A ballot that waited for signatures advised `spo pool register`.** (SPO-Xparty-OUT-886)

What to know, and no fault of `spo`:

* A cardano-node does not put the transactions of a block it left back into its mempool. After a rollback the payment has to be made again.
* It hangs up on bytes it cannot decode, so the outcome of such a submission is "not known".


## Koios, live, on preprod

The first run of the released binary against the public Koios of a public network: by hand, 2026-12-23, in a container with 2 CPUs and 4 GiB, a workspace in light mode with throw-away keys. No node. It had two parts: reads, keys and files while the address had no funds, and then [transactions](#transactions-on-preprod) once the faucet had paid it.

| What | Result |
| --- | --- |
| `init --network preprod --mode light`, two wallets with stake keys, a pool's cold, VRF and KES keys, DRep keys | made |
| `pool opcert issue` for the new pool | refused in light mode: Koios does not know a pool that is not registered. Issued with `--offline` (counter 0, KES period 1098, which is the slot of that hour divided by 129600). The refusal now names that way |
| `pool import NAME POOL-ID --single-source` of a live pool | read from Koios; its metadata fetched over https from the host its registration names |
| `pool status`, `pool opcert counter` of a live pool | read (counter 6, next 7) |
| `stake status` of a live account | registered, deposit, rewards, pool, vote delegation |
| `drep status`, `vote tally` of an open info action, `tx status` of a transaction in a block | read; the tally shows an info action as upstream does (SPO-24c-INV-005) |
| `vote create` on an open action | the anchor document came from an IPFS gateway, its hash matched, and it is unsigned: refused, then written with `--anchor-unverified` |
| `pool descriptor new`, `stake delegation-cert`, `pool cert generate` | written |
| `wallet send`, `stake register` with no funds | refused: no funds on the source address |

What it found, both fixed with a recorded answer and a test:

* **A new stake key could not be registered in light mode.** Koios answers `[]` for a stake address that was never in a transaction, and one element with `"status":"not registered"` only for one the chain has seen. The answers recorded on preview in November were of the second kind, the upstream note said the first never happens, and the reader took `[]` for "Koios gave no answer": `stake register` refused unless `--allow-unverified` was passed. `[]` is now "not registered", as upstream reads it (SPO-Clight-OUT-007).
* **`pool status` through Koios said "not stated by the source" for pledge and cost**, and showed no margin, reward address or metadata, though Koios states them. They are read now, for display.

### Transactions on preprod

The same day, from a microVM with 2 CPUs and 4 GiB, with the binary that has the two fixes. Thirteen transactions, each built natively, signed in the workspace, sent through Koios' submit endpoint and waited for with `--wait`; every one was in a block within two minutes, and the state was read back from Koios afterwards. Ids are of preprod.

| Command | Transaction | Read back |
| --- | --- | --- |
| `wallet send owner pay 25000000 --message …` | `5b579205…7f10ed` | 25 ADA at the destination |
| `stake register owner owner` | `ff96f0fb…0061b2` | registered, deposit 2 ADA |
| `drep register soakdrep owner --first-registration` | `b9e2083e…e49ea6` | registered, deposit 500 ADA, expires epoch 353 |
| `stake delegate owner POOL-ID --single-source` | `3f874670…20aec9` | delegated to the live pool |
| `stake vote-delegate owner DREP-ID` | `7da8b360…b5bbb9` | vote delegated to the DRep |
| `vote submit owner FILE` (DRep, yes, on an open info action) | `a221fd8e…948e4a` | Koios lists the vote |
| `pool register soak owner --first-registration --single-source` | `ba086816…274354` | registered: pledge, cost, margin, reward address, metadata URL and hash as sent |
| `stake register pay pay`, then `stake deregister pay pay --single-source` | `662e3196…c5d51d`, `5aff1419…e99ea3` | not registered; the deposit is back |
| `vote submit owner FILE` (the pool, no, same action; signed by the cold key) | `c26cd610…428ca0` | in a block |
| `pool register soak owner --single-source` (margin 0.03 to 0.05) | `201a0939…78cc0f` | re-registration, no deposit |
| `pool retire soak owner` | `0fd50c4b…1d6f60` | retiring at epoch 334 |
| `drep retire soakdrep owner --single-source` | `00822881…e7837a` | not registered; 500 ADA back |

Between them: `pool opcert check` gave OK against the chain (no block made, so counter 0), and a KES rotation issued a second certificate with the counter the chain requires.

The pool's metadata was 155 bytes on a public paste service; the registration fetched it and compared its hash before anything was signed. Pool registration and retirement take no `--yes` and are asked at a terminal, so they ran on a pseudo-terminal that answered the questions.

What the transactions showed:

* **Koios lists a new pool late.** `/pool_updates` has the registration as soon as its block is in, but `/pool_info` and `/pool_list` answered `[]` for between six and nine and a half minutes after it. In that time `pool status`, `pool opcert counter` and `pool opcert check` say "unknown: koios does not know this pool", which is true and reads like a failure. Not changed.
* **A pool imported without its keys is not accepted by name in `stake delegate`**: the pool word is an id or a pool whose cold verification key is here (SPO-05b-IF-003). The refusal used to name a missing file; it now says that such a pool is named by its id.
* **The counter refusal** "the chain requires operational certificate counter 0, not 1" now names `--counter`.
* **Every command that rests on one provider asks for `--single-source`**, and `drep register` asks for `--first-registration`, since Koios cannot tell a DRep that never existed from one it does not know. With only Koios configured that is one refusal per command before it goes through. A second provider would remove it.
* `status` lists an imported pool that has no keys here under "Needs attention", with `pool kes generate` as the next step. That is advice for a pool one operates; for one that is only watched it is noise. Not changed.

### Two operators, Calidus, an action and tokens on preprod

Later the same day, in the same microVM, eight more transactions. A second workspace stood for a second operator; files went between the two by hand, as they would on a carried medium. A tailnet session between two machines was not part of it ([Networks](#networks) covers that).

| What | Transaction | Read back |
| --- | --- | --- |
| **A signature from another operator.** The first workspace took in the second's public stake key (`stake import-key`, the four groups typed at the terminal), built `stake register carol owner --collect`, wrote the witness file; the second showed and signed it (`tx witness sign`, asked at the terminal); the first imported the witness and sent | `46d727d4…3cae50` | the second operator's stake key is registered |
| **A shared wallet, 2 of 2**, of one key in each workspace: paid into, then `wallet shared send --collect`, the second member's witness by file, `tx witness send` | `862fdd29…4bc0cd` (in), `f9233665…44bb77` (out) | 5 ADA at the destination |
| **Calidus**: `pool calidus new`, `pool calidus register-metadata` signed by the pool's cold key, on chain with `wallet send … --metadata-record` | `68337d2d…811bb7` | Koios lists the key for the pool |
| **A governance action of one's own**: `action create info` with an anchor document on a paste service, `action submit` (deposit 1000 ADA) | `aeeaa6e8…a5716f` | the action is open until epoch 339; the stake account shows its deposit |
| **Tokens**: `policy new`, `asset mint` of 1000, `wallet send-assets` of 250, `asset burn` of 750 | `d123af4c…17dd98`, `31201f1c…438b86`, `5cb79f5e…0b2bc5` | 250 at the destination, the record says mint 1000 and burn 750 |

What these showed:

* **The Koios `pool_calidus_keys` answer has the shape its reader was written to** from the documentation, with two more members (`registered`, `bytes`). A live row is recorded and tested; the reader is no longer unconfirmed.
* `pool calidus status POOL` says "no Calidus key is registered" for a pool that is **retiring**: the filter `pool_status=eq.registered` is upstream's (SPO-15-EXT-007), and Koios lists such a pool as `retiring`. The key was on chain and Koios had it. Not changed.
* Importing another operator's public key, signing a carried transaction, sending a collected one, and a payment out of a shared wallet are asked at a terminal and take no `--yes`, like pool registration.

Still not done on a public network: a rewards claim (nothing was earned yet), the return of a pool deposit and of an action's deposit, a hardware-wallet signature, a signature collected over a tailnet session, a governance action with a guardrails script (script evaluation), and a token-registry entry. Nothing was done on mainnet.

## Networks

`tools/netlab.sh up` builds a small internet of Linux network namespaces on one machine, and `TestNetlab…` runs the real binary in it: each operator on a host of their own, with their own home and workspace, and the group's own [private relay](../how-to/run-a-private-relay.md) on a public address. This is **verified against network namespaces, not between machines** (issue #44).

```sh
cd spo
SPO_NETLAB=1 go test -p 1 -count=1 -v -timeout 60m -run TestNetlab ./cmd/spo/
```

It needs Linux, root, `ip` (iproute2), `nft` (nftables) and Python 3.12 or later, and is skipped without `SPO_NETLAB`. `SPO_PROCS_BIN` names a binary to test instead of building one. The tests remove the lab when they end; after a crash run `tools/netlab.sh down`. `tools/netlab.sh --help` lists the commands to move a host, drop UDP, slow a line or cut it.

| Host | Its network |
| --- | --- |
| relay, dave | public addresses |
| alice, bob | each behind a router that keeps one port for all destinations; both have the private address 192.168.1.10 |
| carol | behind a router that gives a new random port for each destination |
| erin | behind a router that drops all UDP |
| (cafe) | an empty network to move to |

Every router drops what comes in unasked. The slow line has 150 ms each way and loses 2 % of the packets.

Results on 2026-12-22 with the gRPC wire (feature tip 572d438c), on one 4-core machine, several journeys at a time, each in a lab of its own:

| Journey | Result | What was seen |
| --- | --- | --- |
| `TwoHomes` | passed | Direct both ways. After alice moved to another network with the session open, a message and its receipt took 3 to 9 s, and bob never saw her offline. While the relay was away, direct messages went on. When bob lost UDP, messages went through the relay; what was written while that relay was away arrived 7 to 16 s after it came back |
| `FourNetworks` | passed | alice and carol reach dave directly. Between carol's port-randomising NAT and alice's, and wherever erin takes part, everything goes through the relay |
| `ServiceMode` | passed | Mail waits in the outbox for a device that was never online, and is delivered 1 to 2 s after its `spo serve` starts, on a public address and behind a NAT |
| `CoOwnerSigns` | passed | A co-owner in carol's network signs a pool registration made in alice's, which is submitted to the chain stand-in |
| `BadLine` | passed | Direct, then through the relay, with 150 ms each way and 2 % loss. A line that is cut reads "offline" after 44 s, and the mail that waited arrives about 4 s after the line is back |
| `Revoked` | passed | The revoked peer sees the end after 2 to 3 s, directly and through the relay, and nothing it sends later is taken |
| `Holder` | passed | alice and carol are not online together; dave holds the message, the answer and the receipt |

No packet went to an address outside the lab in any of them.

All seven had also passed with the wire before gRPC, with much the same times. `TwoHomes` was run three times more with each binary (gRPC as of 0ee88b14) to compare them: mail after the relay restart took 6.6 to 6.8 s with gRPC and 7.1 to 8.8 s before it.

**The bound on small frames (SPO-Xpeerlink-SEC-865) was never near.** The journeys were run with a binary that also noted the allowance of each connection, because a session shows such an end only as "offline". Of 10000 small frames at once, no connection of a session, a service or `relay check` had used more than 6, and none was refused. That held for 160 queued messages of 3.5 KB between three operators, one of them on the slow line, and after a relay restart. `spo party serve` is not in the lab.

At the end of each test, a packet to any address outside the lab, a name server included, is a failure: the operators named one relay and nothing else. The way that messages take is not reported by the tunnel; the tests read it from byte counters.

### Findings

* **A revoked peer read "online" for about 40 s.** Ours, fixed. The reset of its connection could be lost when the engine closed right after it, and the peer then waited for its own silence limit of 45 s. In the lab the peer behind the relay noticed after 42.5 s with the old code and after 3 to 4 s with the new (SPO-Xpeerlink-OUT-780). A reset that the line itself loses still costs up to 45 s (concern NET1).
* **The tunnel sends probes to a peer's private addresses.** That is how it finds a peer on the same LAN. When the peer is elsewhere, the probe goes to whatever has that address in the operator's own network, or is dropped by the router. It is encrypted for the peer (concern NET2).

### What only real machines show

Carrier-grade NAT, IPv6, real MTU limits and middleboxes, other vendors' NAT behaviour, the default public relay map, clocks that differ, and computers that sleep. To run the same journeys on real machines, follow [Run a private relay](../how-to/run-a-private-relay.md) on a host with a public address, then on two computers in different networks:

```sh
spo relay check          # each: is this device admitted, and are the calls of its peers
spo session              # both, left open; then, in another terminal of each:
spo message NAME "hello" # the session of the other prints it, and this one its receipt
```

Then move one computer to another network with the session open, restart the relay, stop one session and write to it, start it again as `spo serve`, and revoke the peer while it is connected.
