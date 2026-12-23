# Your first collaboration: register a pool with two owners

In this tutorial two operators, Alice and Bob, register one stake pool on the preview test network. Alice builds the transaction. Bob owns part of the pledge, and his stake key never leaves his computer. Their computers talk to each other directly: no account, no server.

You need two people, or two computers and a little imagination, and about an hour, most of it waiting for blocks. Everything here is on **preview**: the ADA is worth nothing.

> The commands and their output come from runs of the real program. The two sides ran on one computer with a private relay and a stand-in for the chain, not yet on two machines behind two routers. If yours do not find each other, [step 7](#7-meet) says what to do.

`$` is a command. Every command asks for your workspace passphrase; the tutorial leaves that line out.

## 1. Both: install and look around

```console
$ nix profile install --accept-flake-config github:mochipool/workbench#spo
$ mkdir pool && cd pool
$ spo | cat
There is no workspace in this directory. Make one:

  spo init --network preview --mode light     a test network, over Koios
  ...
```

`spo` with nothing after it, at a terminal, opens the [TUI](../reference/spo-tui.md): a menu that in an empty directory starts with `init`, and everything below can be typed there as forms. The commands are shown here as you would type them in a shell; in a pipe or a script `spo` alone prints what to type. Take its first suggestion:

```console
$ spo init --network preview --mode light
Provider: koios at https://preview.koios.rest/api/v1
...
Use koios for this workspace? [y/N] y
New passphrase:
Repeat the passphrase:
RECOVERY KEY. Write it down on paper now and keep it somewhere safe ...

    EK76-IAXW-XVDZ-....

To confirm, type the LAST group of the recovery key (4 characters):
Recovery key confirmed.
```

Do write it down. The file `workspace.spo` now holds everything you make, sealed.

## 2. Both: a wallet

Alice:

```console
$ spo wallet new apay --stake
Created wallet apay.
Payment address addr_test1qpha...
Stake address   stake_test1uqxr...
```

Bob does the same with the name `bpay`.

Ask the [preview faucet](https://docs.cardano.org/cardano-testnets/tools/faucet) for test ADA to both payment addresses. Alice needs a little over 600: 500 for the pool deposit, which comes back when the pool retires, and her pledge. Bob needs a few for his deposit and fee. Look with `spo address apay` until it is there.

## 3. Both: put your stake address on the chain

A pool can only have owners whose stake address the chain knows. Alice:

```console
$ spo stake register apay.staking apay
```

Bob: `spo stake register bpay.staking bpay`. Read the summary, answer `y`, and wait for `confirmed`. If you skip this, `spo pool register` in step 10 stops and names the address that is not on the chain.

## 4. Both: an identity for this computer

```console
$ spo party init --label alice
Created the party identity of this workspace.
  label        "alice"
  fingerprint  5bm6-ocem-okbl-ldca-ajtu-lmer-izcy-kmm6
  tailcat node key 02f76981be07...
```

Bob uses `--label bob`. The fingerprint is not secret. It is what the other one checks.

## 5. Alice: the keys of the pool

```console
$ spo pool keys generate quartz
Cold-key passphrase (the sub-key that opens cold keys; not the workspace passphrase):
...
Pool id (bech32) pool1rnnhtjltc7s5mymey6q48hag03kp8x4lmf6xfcaldzfn28ya2re
$ spo pool vrf generate quartz
```

Tell Bob the pool id. (For a pool that matters, the cold key belongs on a computer without a network. See [Without a connection](../how-to/collaborate-with-a-peer.md#without-a-connection).)

## 6. One card each way, and call each other

Each of you makes one file, a **link card**. It holds your identity, the address your computer can be reached at, and nothing secret of your keys. Send it any way you like. Somebody on the way could swap it, and that is what the phone call is for: **read the fingerprint aloud, do not send it.** The card is not encrypted, so whoever sees it learns the address; that lets nobody in.

Alice:

```console
$ spo party card export alice.card
```

Bob's card also carries the **public** half of his stake key, which Alice needs to name him as an owner:

```console
$ spo party card export bob.card --stake-key bpay
```

Bob takes in Alice's card. He says what Alice may ask him for, and nothing more: signatures with his stake key, for this one pool. He types the first four groups of her fingerprint, which she **reads to him**.

```console
$ spo party enroll alice.card --as alice --role coordinator --key-role stake --pool pool1rnnhtj...
Enrolling "alice"
  roles       [coordinator]
  scope       key roles [stake], pools [pool1rnnhtj...], unscoped false
The other operator reads you the FIRST 4 groups over a separate channel ...
Type the first 4 groups: 5bm6-ocem-okbl-ldca
Enrolled alice.
```

Alice takes in Bob's card and types the groups that **Bob** reads to her:

```console
$ spo party enroll bob.card --as bob --role signer
  the card holds: link address yes; wallet proof none; public stake keys bpay
Type the first 4 groups: e5v4-ifjd-sirj-pzou
Enrolled bob.
Imported the link card of bob: this device can reach it and admits it.
The card offers the public stake key bpay. ...
```

The cards are good for 7 days.

## 7. Meet

Both, in a second terminal in the same directory:

```console
$ spo session
Session of "alice" (5bm6-ocem-...). Ctrl-C ends it.
  bob has not been online yet
Outbox: 0 waiting (spo outbox). Inbox: 0 unread, 0 for your decision (spo inbox).
2026-12-22 06:24:34  bob is online
```

Leave it open. Say hello from the first terminal:

```console
$ spo message bob "hello from the other side"
```

It appears in Bob's session. If you do not see each other within a minute: are both sessions open? Did both of you import the other's card (`spo party card list`)? Failing that, everything below also travels as files.

## 8. Alice: take in Bob's stake key

The pool's certificate names the owners by their stake keys. Bob's **public** key came with his card. When he made the card, it printed four groups of the key's address (`spo stake export-key bpay bpay.vkey` prints them again). With Bob on the phone:

```console
$ spo stake import-key bpay bob.card
From the link card of bob, whose signature was checked.
The public stake key of bpay; its address ends in ...h4zt
The owner reads you FOUR groups of the stake address over the phone (spo stake export-key prints them there), not from a message that came with the file.
Type the four groups: pf3y 7k2q x9da w0mc
Stored the public stake key of bpay. Its signing key is not here.
  stake address  stake_test1upf3y...
```

The wrong groups store nothing. A swapped key would make a stranger an owner of your pool. (Without a card, Bob sends the file that `spo stake export-key bpay bpay.vkey` writes.)

## 9. Alice: describe the pool

```console
$ spo stake delegation-cert quartz apay
$ spo stake delegation-cert quartz bpay
$ spo pool descriptor new quartz --owner apay --owner bpay:bob --reward apay \
    --pledge 100000000 --cost 340000000 --margin 0.05 --relay DNS:relay.example.org:3001 \
    --meta-name Quartz --meta-description "Our first pool" --meta-ticker QRTZ \
    --meta-homepage https://example.org --meta-url https://example.org/quartz.json
$ spo pool cert generate quartz
Publish the metadata at the poolMetaUrl before registering: spo pool metadata show quartz
```

`bpay:bob` says: the owner `bpay` signs on the device you enrolled as `bob`. Amounts are in lovelace, a millionth of an ADA. Use an address of your own for `--meta-url`, at most 64 characters, and put there exactly what this prints:

```console
$ spo pool metadata show quartz > quartz.json
```

## 10. Alice: build, sign your part, ask Bob

```console
$ spo pool register quartz apay --allow-pending --first-registration --valid-for 5d
Pool registration: first registration (pays the pool deposit), before the witnesses are collected
  ...
  deposit      500.000000 ADA (500000000 lovelace) (paid)
  valid until  slot 105577941, 2026-12-27 10:05 UTC (4 days left)
  signatures
    quartz.node                  pool-cold  this workspace
    apay                         payment    this workspace
    apay.staking                 stake      this workspace
    bpay.staking                 stake      signs elsewhere (bob)
Build this transaction and collect its witnesses? Nothing is signed or sent yet. [y/N] y
Witness collection 1797922347 (PoolRegistration) is open: waiting for 1 signature(s).
```

`--allow-pending`: Bob's signature may come later. `--first-registration`: Koios cannot say that a pool does *not* exist, so you say it. With Ogmios or a node you would not have to. `--valid-for 5d`: how long you two have, at most 7 days; without it about 27 hours. Until the transaction is sent, pay nothing else from `apay`: it spends all that `apay` holds.

```console
$ spo party request queue quartz --purpose "register quartz, as we agreed"
1 request(s) sealed into the outbox. ...
The transaction is valid until slot 105577941, 2026-12-27 10:05 UTC (4 days left). ...
```

Your session sends it, and `spo outbox` shows how long it still waits.

**The cold key on a computer without a network.** Then the list above says `NOT in this workspace` beside `quartz.node`, and its signature travels in the offline transfer file. Alice puts the request in and carries the file over:

```console
$ spo offline new
$ spo offline witness add quartz quartz.node
```

On the computer with the cold key, in the directory that the file was copied to, she reads the same review that Bob reads below, answers it, and carries the file back:

```console
$ spo offline witness list
$ spo offline witness sign --key quartz.node
```

Back on the first computer the signature is checked against the stored transaction and put in:

```console
$ spo offline witness import
```

## 11. Bob: read, then sign

Your session said `request ... from alice is pending`.

```console
$ spo inbox
Waiting for your decision (1):
  signing request 35160899 from alice, stake key, valid until slot 105577941, 2026-12-27 10:05 UTC (4 days left): spo party review 35160899
$ spo party review 35160899
BEFORE YOU SIGN (worked out from the transaction itself)
!! the rewards of ALL owners, yours too, go to an address that is not yours:
   stake_test1uqxr.... So do the pool's fees, 340.000000 ADA an epoch and 5.00% of the rest
!! 1 of the 2 owner(s) are not you: 0c31...
!! the owners promise a pledge of 100.000000 ADA together: below it the pool pays nobody
!! it delegates all the stake of your key to the pool pool1rnnhtj...
...
Whose money moves (worked out here, from your own keys and your own view of the chain)
  ...
  NET              0.000000 ADA (0 lovelace) leaves you
  ...
cert 1  pool-registration
  operator pool1rnnhtj...
  pledge 100.000000 ADA; cost 340.000000 ADA; margin 1/20
  reward stake_test1uqxr... (not yours)
  owner d15d7655... (this key)
```

This is your computer's reading of the transaction, not Alice's description of it. The `!!` lines come first: each is something that your signature gives away, and here each is what you agreed to. Check four things: nothing leaves you, the pool id is the one she told you, `this key` is an owner, and the pledge, margin and reward address are what you agreed. **The rewards of the owners go to the reward address, here Alice's.**

```console
$ spo party approve 35160899
Sign this transaction? [y/N] y
Type the workspace passphrase again to sign ...
Signed. The response to "alice" is queued for the coordinator ...
```

Not what you agreed? `spo party refuse 35160899`, and call her.

**The same in the TUI.** Bob's session runs in it (`s`), and the status line reads `session ON · 1 TO DECIDE`. `2` is the inbox:

```
Inbox  1 of 2
> ! 4 days left       alice           signing request 35160899 for a stake key
```

`enter` shows the review from its top, where the warnings are. `a` approves; the question stands below the whole review, and a `y` typed before you have paged to it is not taken:

```
[rows 1-15 of 107] $ spo party approve -- 35160899...
BEFORE YOU SIGN (worked out from the transaction itself)
!! the rewards of ALL owners, yours too, go to an address that is not yours:
...
NET 0.000000 ADA leaves you; request 35160899 body 8dca14ef. Sign this
  transaction? [y/N]
> y_
Read it all first: 88 rows below were not on the screen yet (pgdn). Then answer
again.
```

`pgdn` to the question, `enter`, and the passphrase. Alice's activity then says `finish it with spo pool register quartz apay`; `n` there opens that form.

To write to each other: `4`, `enter` on the peer.

```
Conversation with bob · ONLINE
2026-12-22 10:47  you  [delivered]
  - signing request
2026-12-22 10:49  bob
  - signature: the signature is in place
2026-12-22 10:49  you  [delivered]
  | thanks, submitting it now

> _
```

## 12. Alice: send it

Your session says `The collection is complete`. Run the registration again:

```console
$ spo pool register quartz apay
  deposit      500.000000 ADA (500000000 lovelace) (paid)
  change       addr_test1vq...  99.803743 ADA (99803743 lovelace)
  fee          0.196257 ADA (196257 lovelace)
  LEAVES       500.196257 ADA (500196257 lovelace) leaves apay in all
  valid until  slot 105577941, 2026-12-27 10:05 UTC (4 days left)
    bpay.staking                 stake      remote party "bob"  [signed]
Submitted transaction 996f70a7... through koios preview.
  confirmed
Recorded the registration of pool quartz in its descriptor.
```

Your pool is registered, with two owners, and no key moved.

## What next

* End the sessions with Ctrl-C. What you queue for each other waits until you meet again.
* Make a sealed copy of your workspace: `spo store backup FILE`, on another disk.
* The pool earns nothing without a block producer: see [Rotate KES keys](../how-to/rotate-kes-keys.md) for the keys a node needs.
* [Collaborate with a peer](../how-to/collaborate-with-a-peer.md) has the short form of all this, and what to do when a device is lost.
* [The user journeys](../explanation/user-journeys.md) says what can go wrong in each, and what is not there yet.
