# Proofs for the upstream reports

Each report in [blinklabs-upstream.md](../blinklabs-upstream.md) and [upstream-tailcat-reports.md](../upstream-tailcat-reports.md) says that a library does something. This folder holds what shows it: the programs, the exact commands, the versions, and the output of each command as it was on 2026-12-24. Two of the proofs use the public test network of Cardano, preprod.

Nothing here needs a key, a wallet or funds. Everything was run in a container or a virtual machine with 2 CPUs and 4 GiB, never on a workstation directly.

| Report | Tracked in | Folder | Uses preprod |
| --- | --- | --- | --- |
| gouroboros reads numbers of a native script that the network refuses | issue 87 | [blinklabs](./blinklabs) | Yes |
| bursa does not verify a hashed message as other signers write it | issue 88 | [blinklabs](./blinklabs) | No |
| bursa reads an operational certificate in several encodings and cannot write one | issue 89 | [blinklabs](./blinklabs) | Yes |
| tailcat prints a pre-shared key when a debug switch is set | issue 90 | [tailcat](./tailcat) | No |

A fix for each of the four is written on a branch of the owner's fork of the library, with a page there that walks through the problem and the fix. The two report files above list the branches.

## Versions

| Tool | Version |
| --- | --- |
| Go | `go1.27.4 linux/amd64` (the image `golang:1.27-bookworm`) |
| Docker | 29.10.2 |
| `github.com/blinklabs-io/gouroboros` | v0.227.3 |
| `github.com/blinklabs-io/bursa` | v0.32.0 |
| `golang.org/x/crypto` | v0.62.0 |
| `github.com/tailscale/tailcat` | `main` at `4b79d11c8ee9` (pseudo-version `v0.8.1-0.20261212033556-4b79d11c8ee9`) |
| `tailscale.com` | `v1.107.0-pre.0.20261201224323-cd4f62139953` |
| Koios, the service that answers for preprod | API v1 at `https://preprod.koios.rest/api/v1`; preprod was in epoch 333, block 5,566,761. The service does not say which node version is behind it |
| `age`, only to make the certificate file | 1.4.0 |

The libraries are pinned in [blinklabs/go.mod](./blinklabs/go.mod) and [tailcat/go.mod](./tailcat/go.mod), with the checksums beside them.

## How to run a command

Every command below is run inside this container, started from the root of the repository. The folder is mounted read-only; the container is removed when you leave it.

```sh
docker run --rm -it --cpus 2 --memory 4g \
  -v "$PWD/docs/development/upstream-proofs":/proofs:ro -w /proofs/blinklabs \
  golang:1.27-bookworm bash
```

The first Go command downloads the libraries (about a minute).

## Issue 87: numbers in a native script

**The terms.** A *native script* is a small rule written as data: "this key must sign", "not before slot 250". A token's policy id is the hash of the script's bytes. *CBOR* is the binary format Cardano writes everything in. CBOR has several kinds of item: an integer is one kind, a *simple value* (a small code such as true, false or "number 5 of the simple values") is another, and a *tag* is a label put around another item.

**The claim.** Where a native script must hold an integer, gouroboros also reads a simple value or a tagged integer as that integer. The network does not. A program built on the library can therefore show a person a script that no node accepts.

### Step 1: the library alone

```sh
go test -count=1 -run TestNativeScriptIntegerForms -v .
```

The test is [nativescript_test.go](./blinklabs/nativescript_test.go). Three of the five scripts hold an odd item where an integer belongs. Every one decodes without an error:

```
control: [0, h'00..00']                              8200581c00000000 -> err = <nil>
type 0 as simple value 0: [simple(0), h'00..00']     82e0581c00000000 -> err = <nil>
control: [4, 5]                                      820405 -> err = <nil>
slot 5 as simple value 5: [4, simple(5)]             8204e5 -> err = <nil>
slot 250 inside tag 256: [4, 256(250)]               8204d9010018fa -> err = <nil>
cbor.Decode(e5) into uint64: value 5, err = <nil>
--- PASS: TestNativeScriptIntegerForms (0.00s)
```

### Step 2: the same scripts on preprod

Six transactions are kept in [blinklabs/tx](./blinklabs/tx), as the bytes that were sent. Each mints one token under one script. Three scripts are the odd ones, and three are *controls*: the same script with the integer written plainly, to show that nothing else about the transaction is wrong. The program [nsproof](./blinklabs/nsproof/main.go) built and sent them; its command `send` sends a kept file again and needs no key.

```sh
go run ./nsproof send tx/1-slot-as-simple-value.hex
```

```
file           tx/1-slot-as-simple-value.hex, 273 bytes
gouroboros     whole transaction: err = <nil>
transaction    ff90b42eb58db63d7f8e3a41c5f6a44a796ff5974fe95070453f690841c96b2d
native script  8204e5, decoded as *common.NativeScriptInvalidBefore
preprod        HTTP 400: {"contents":{"contents":["DecoderErrorDeserialiseFailure \"Shelley Tx\" (DeserialiseFailure 1 \"Size mismatch when decoding Record RecD.\\nExpected 4, but found 3.\")","DecoderErrorDeserialiseFailure \"Shelley Tx\" (DeserialiseFailure 1 \"Size mismatch when decoding Record RecD.\\nExpected 4, but found 3.\")","DecoderErrorDeserialiseFailure \"Shelley Tx\" (DeserialiseFailure 1 \"Size mismatch when decoding Record RecD.\\nExpected 4, but found 3.\")","DecoderErrorDeserialiseFailure \"Shelley Tx\" (DeserialiseFailure 42 \"expected list len or indef\")","DecoderErrorDeserialiseFailure \"Shelley Tx\" (DeserialiseFailure 270 \"expected word\")","DecoderErrorDeserialiseFailure \"Shelley Tx\" (DeserialiseFailure 270 \"expected word\")"],"tag":"TxCmdTxReadError"},"tag":"TxSubmitFail"}
```

How to read the answer:

* The library read the whole transaction and named the script a time lock ("invalid before").
* The network refused it while reading it (`TxCmdTxReadError`), before any rule about funds or signatures.
* The service tries the transaction format of each era of Cardano in turn, oldest first, and lists one error for each. The last two are the current formats. They say `DeserialiseFailure 270 "expected word"`: at byte 270 an integer ("word") was expected. Byte 270 of this transaction is `e5`, the simple value.

The other two odd scripts give the same answer, each at its own odd byte:

| File | Script | gouroboros | Preprod |
| --- | --- | --- | --- |
| `tx/1-slot-as-simple-value.hex` | `8204e5`, `[4, simple(5)]` | reads it | refused: `DeserialiseFailure 270 "expected word"` (byte 270 is `e5`) |
| `tx/3-slot-inside-tag.hex` | `8204d9010018fa`, `[4, 256(250)]` | reads it | refused: `DeserialiseFailure 270 "expected word"` (byte 270 is `d9`, the start of the tag) |
| `tx/5-type-as-simple-value.hex` | `82e0581c…`, `[simple(0), key hash]` | reads it, as "this key must sign" | refused: `DeserialiseFailure 303 "expected word"` (byte 303 is `e0`) |

### Step 3: the controls

```sh
go run ./nsproof send tx/2-control-slot-5.hex
```

```
file           tx/2-control-slot-5.hex, 307 bytes
gouroboros     whole transaction: err = <nil>
transaction    7d563a4348cc9a8266ab525c7969cf0790f79b7b3e2997c1e5931d7eca920265
native script  820405, decoded as *common.NativeScriptInvalidBefore
preprod        HTTP 400: {"contents":{"contents":{"contents":{"era":"ShelleyBasedEraConway","error":["ConwayMempoolFailure \"All inputs are spent. Transaction has probably already been included\""],"kind":"ShelleyTxValidationError"},"tag":"TxValidationErrorInCardanoMode"},"tag":"TxCmdTxSubmitValidationError"},"tag":"TxSubmitFail"}
```

This answer is of another kind. The network read the transaction and understood it; it refuses it now only because it accepted the same transaction before, on 2026-12-24, and the coin it spends is gone. The three controls are on the chain:

```sh
curl -s -X POST https://preprod.koios.rest/api/v1/tx_info -H 'Content-Type: application/json' \
  -d '{"_tx_hashes":["1c5ba6677a69c09ce1471288a4f91d978de138eabcec230fecb664f203938bec","7d563a4348cc9a8266ab525c7969cf0790f79b7b3e2997c1e5931d7eca920265","ee15ac4736cadfe5aa392f3a1bd287fece8153010a3d01bbdb9c68a37c2cdfbe"],"_assets":true,"_scripts":true}'
```

Of the answer (the image has no `jq`; these are the fields that matter):

| File | Script | Transaction | Block | Token minted under |
| --- | --- | --- | --- | --- |
| `tx/4-control-slot-250.hex` | `820418fa`, `[4, 250]` | `1c5ba667…03938bec` | 5,566,720 | `5e0f1f91…d66f990c` |
| `tx/2-control-slot-5.hex` | `820405`, `[4, 5]` | `7d563a43…ca920265` | 5,566,731 | `7789659c…42f042d6` |
| `tx/6-control-type-0.hex` | `8200581c…`, `[0, key hash]` | `ee15ac47…7c2cdfbe` | 5,566,734 | `c56aee57…50b76511` |

The policy id is the hash of the script, so a token under it shows that the network took that script. For the second and third, Koios also lists the script as it read it: `{"slot":5,"type":"after"}` and `{"type":"sig","keyHash":"f2e7cbd5…2769e1"}`. For the first it lists none; the token is there all the same.

The three refused transactions are not on the chain: `/tx_status` answers `"num_confirmations": null` for each.

### What the first run looked like

[blinklabs/nsproof.log](./blinklabs/nsproof.log) is the log of the run that made the transactions, unedited. Two things in it are faults of the service and say nothing about a transaction:

* Two controls show `TxCmdTxSubmitConnectionError` ("Network.Socket.connect … does not exist"). The service could not reach its own node. The program printed "REFUSED" for these; it now tries again on that error, and the second run in the log sent both.
* Three attempts end with "has 0 UTxOs, want 1". One of the service's servers was behind and did not know the address yet. The program now asks again.

[blinklabs/replay.log](./blinklabs/replay.log) is the output of steps 2 and 3 for all six files.

### To make new transactions (optional, costs test ada)

`nsproof key` makes a key and prints its address; send it 12 test ada; `nsproof run` builds and sends the six cases, 0.25 test ada of fee for each one accepted. It writes `key.seed` and `tx-N.hex` where it is run, so build it and run it in a folder that can be written:

```sh
go build -o /tmp/nsproof ./nsproof && mkdir /tmp/run && cd /tmp/run
/tmp/nsproof key
/tmp/nsproof run
```

## Issue 89: an operational certificate

**The terms.** A pool has a *cold key*, kept offline, and a *KES key*, a hot key on the block producer that signs blocks and is replaced often. The *operational certificate* is the cold key's statement "this KES key may sign for my pool, from this period on, and this is certificate number N". It is a CBOR file of four parts and the cold public key.

**The claim, in two parts.** bursa reads a certificate from several different byte encodings as if they were the same file, and it has no function that writes one. A program that reads a certificate with bursa and must write it again has to write the bytes itself, and nothing in the library says which bytes are the right ones.

### Step 1: the library alone

```sh
go test -count=1 -run TestOpCertNonCanonical -v .
```

The test is [opcert_test.go](./blinklabs/opcert_test.go), with a made-up certificate:

```
canonical                accepted: counter 5, period 10
counter 5 as 18 05       accepted: counter 5, period 10
period 10 as 19 00 0a    accepted: counter 5, period 10
indefinite outer array   accepted: counter 5, period 10
indefinite inner array   accepted: counter 5, period 10
--- PASS: TestOpCertNonCanonical (0.00s)
```

### Step 2: the certificate of a pool on preprod

[blinklabs/soak.node.cert](./blinklabs/soak.node.cert) is the operational certificate of the pool `pool1626w5skrspgdgcdh7hutseqvedmzr0rejc8utunryq87k5kzads`, which is registered on preprod. It holds public keys and a signature, no secret. It was taken out of the test workspace like this (not needed to repeat the proof):

```sh
age-keygen -pq=false -o age.id && age-keygen -y -o age.rcpt age.id
spo node export soak --recipient age.rcpt --out nodeout --no-tpm-identity --reason "read the certificate for a check"
age -d -i age.id -o node.cert nodeout/node.cert.age
tail -n +3 node.cert > soak.node.cert     # the first two lines are spo's own header
```

The program [ocproof](./blinklabs/ocproof/main.go) reads it:

```sh
go run ./ocproof soak.node.cert pool1626w5skrspgdgcdh7hutseqvedmzr0rejc8utunryq87k5kzads
```

```
file              NodeOperationalCertificate, 140 bytes of CBOR, sha256 5649f60edefbbc673b7979cc0bf781a843c69c8fc0792dc4e5026d5ed38adbde
bursa reads it    counter 0, KES period 1098, KES key 43915ce20bbf…, cold key 8161a7210ead…
cold signature    valid: true
pool id           d2b4ea42c38050d461b7f5f8b8640ccb7621bc79960fc5f263200feb (blake2b-224 of the cold key in the certificate)
preprod (Koios)   pool1626w5skrspgdgcdh7hutseqvedmzr0rejc8utunryq87k5kzads is retiring, id d2b4ea42c38050d461b7f5f8b8640ccb7621bc79960fc5f263200feb: same pool: true

written by hand   the parts bursa returned, encoded by the caller, are the file's bytes: true

encoding                 bytes  same bytes bursa      same fields signature
as in the file           140    true       reads it   true        valid: true
counter in 8 bytes       148    false      reads it   true        valid: true
KES period in 8 bytes    146    false      reads it   true        valid: true
indefinite outer array   141    false      reads it   true        valid: true
indefinite inner array   141    false      reads it   true        valid: true
```

How to read it:

* **It is a real certificate.** The hash of the cold key in the file is the id under which preprod knows the pool (the program asks Koios), and the cold key's signature over the KES key, the counter and the period is valid.
* **No encoder.** bursa gives back the five parts. To get the 140 bytes of the file again, the program had to encode them itself (the line "written by hand"). It took the layout from the file, not from the library.
* **Five files, one certificate.** The four other encodings are other bytes (other lengths, so another hash of the file). bursa reads each without a word, returns the same parts, and the signature is valid for each, because the signature covers the parts and not the bytes of the file.

### What preprod cannot show here

An operational certificate is never part of a transaction. The block producer reads it from a file and puts its parts into the header of each block it makes. Whether `cardano-node` or `cardano-cli` accepts the four other encodings can only be seen by giving such a file to one of them, and this repository runs no node. That part is unproven. The report does not depend on it: it is about a reader that treats different files as the same and a library that leaves the writing to its user.

## Issue 88: a hashed message

**The terms.** CIP-8 is the format in which a wallet signs a text message. With `hashed: true` the wallet signs the hash of the message, as a hardware wallet does when the message is too long for its screen.

```sh
go test -count=1 -run TestVerifyHashedMessage -v .
```

The test is [hashed_test.go](./blinklabs/hashed_test.go). The control is a message bursa signed itself. The other is the same key and message in the hashed form that `cardano-signer` writes (the hash in the payload field; the standard does not say what that field holds, and bursa's own hardware-wallet path writes the message there), with a valid signature; whatever is given as the expected message, bursa says the signature is not valid, and gives no error:

```
control, hashed=false, written by SignDataWith: ok = true, err = <nil>
hashed=true, expected = the message:  ok = false, err = <nil>
hashed=true, expected = its hash:     ok = false, err = <nil>
hashed=true, expected = nil:          ok = false, err = <nil>
--- PASS: TestVerifyHashedMessage (0.00s)
```

## Issue 90: the debug switch of tailcat

**The terms.** Two tailcat programs that share a secret (the *pre-shared key*) find each other with it. `TS_DEBUG_ADDR` is an environment variable for debugging.

Start the container in the other folder (`-w /proofs/tailcat`). The test is [repro_test.go](./tailcat/repro_test.go). It runs its own relay inside the test and nothing leaves the machine. The first Go command takes a few minutes: it compiles Tailscale.

```sh
TS_DEBUG_ADDR=1 go test -count=1 -run TestDebugAddr -v .
```

```
global logger: 3 lines starting "tailcat address:"; pre-shared key in hex present: true
the server's own Logf: pre-shared key or address present: false
--- PASS: TestDebugAddr (0.00s)
```

With the switch set, the library writes the pre-shared key to the program's standard log, where a log collector would take it, and not to the log function the caller gave it.

The same file holds the test for the forged "meowed" answer, which upstream already has an open pull request for:

```sh
go test -count=1 -run TestForgedMeowed -v .
```

```
Ping with no server running: err = context deadline exceeded
DialTCPPort once the server is up: err = <nil>
Ping with no server running: err = <nil>
DialTCPPort once the server is up: err = context deadline exceeded
--- PASS: TestForgedMeowed (26.03s)
    --- PASS: TestForgedMeowed/forged=false (11.01s)
    --- PASS: TestForgedMeowed/forged=true (15.02s)
```

The first two lines are without the forgery: no answer while no server runs, and a connection once it does. The last two are with it: a forged answer makes the client believe a server is there, and the real connection then fails.
