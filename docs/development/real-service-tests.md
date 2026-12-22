# Tests against real services

Most tests of `spo` use stand-ins inside the test process. The tests on this page talk to a real service, or to an emulator of one, that you name in environment variables. Without the variables they skip and say which one is missing.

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

## S3 (backup and mailbox)

| Variable | Meaning |
| --- | --- |
| `SPO_TEST_S3_ENDPOINT` | `https://host[:port]`, or `http://` to a loopback address |
| `SPO_TEST_S3_ACCESS_KEY`, `SPO_TEST_S3_SECRET_KEY` | the access key and its secret |
| `SPO_TEST_S3_BUCKET` | a bucket for tests |
| `SPO_TEST_S3_REGION` | the region to sign for (default `us-east-1`) |

The tests are named `TestRealS3…`. The helpers of each service (`spo/test/s3real`, `spo/test/realsvc`) list any optional variables.

## In CI

The `services` job of [`go.yml`](../../.github/workflows/go.yml) runs them against Vault in dev mode, Vault binaries of two releases, MinIO built from its source tag, and the KMS and STS emulator `spo/test/realsvc/moto_kms.py`. It runs the `Real` tests of every package that imports one of the helpers, and fails when none of `TestRealS3…` or `TestRealVault…` passed.

None of this is AWS or a production Vault.

## Hardware wallets

There is no opt-in test here. The released `cardano-hw-cli` reaches a Ledger over USB only, so an emulator cannot stand in without building the tool and the app from source. What ran once on the real Ledger app, what only the stand-in has seen, and what to try on a device are in the [device checklist](./hardware-device-checklist.md#what-ran-on-real-firmware).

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

Results on 2026-12-22, on one 4-core machine, several journeys at a time, each in a lab of its own:

| Journey | Result | What was seen |
| --- | --- | --- |
| `TwoHomes` | passed | Direct both ways. After alice moved to another network with the session open, a message and its receipt took 3 to 4 s, and bob never saw her offline. While the relay was away, direct messages went on. When bob lost UDP, messages went through the relay; what was written while that relay was away arrived 7 s after it came back |
| `FourNetworks` | passed | alice and carol reach dave directly. Between carol's port-randomising NAT and alice's, and wherever erin takes part, everything goes through the relay |
| `ServiceMode` | passed | Mail waits in the outbox for a device that was never online, and is delivered 1 to 2 s after its `spo serve` starts, on a public address and behind a NAT |
| `CoOwnerSigns` | passed | A co-owner in carol's network signs a pool registration made in alice's, which is submitted to the chain stand-in |
| `BadLine` | passed | Direct, then through the relay, with 150 ms each way and 2 % loss. A line that is cut reads "offline" after 44 s, and the mail that waited arrives about 3 s after the line is back |
| `Revoked` | passed | The revoked peer sees the end after 2 to 4 s, directly and through the relay, and nothing it sends later is taken |
| `Holder` | passed | alice and carol are not online together; dave holds the message, the answer and the receipt |

No packet went to an address outside the lab in any of them.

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
