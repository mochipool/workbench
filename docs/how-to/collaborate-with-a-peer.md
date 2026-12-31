# Collaborate with a peer

Work with another operator, each on your own computer: send messages, ask for a signature, approve one. Your devices talk to each other directly. When they find no direct way, a relay passes the encrypted packets on: a public one, or [your own](./run-a-private-relay.md). There is no server that holds your mail, and what you send to a peer who is away waits in your outbox until you are both online.

New to this? Do [Your first collaboration](../tutorials/first-collaboration.md) once.

> **Not confirmed between separate machines.** This is tested on one computer, with each operator in a process of its own, also behind simulated NAT routers ([what that covers](../development/real-service-tests.md#networks), issue #44). If two devices do not find each other, use the files of [the last section](#without-a-connection).

## Before you begin

* Both of you have a sealed workspace (`spo init`) in light or online mode.
* You can speak over another channel that you trust, such as a phone call.

## 1. Meet once

Below, Alice builds the transactions and Bob owns a stake key.

1. Both make an identity: `spo party init --label "alice"` (and `"bob"`). If it says `FILE ONLY`, the workspace is in offline mode and cannot open sessions; in light or online mode `spo party rotate --tailcat` adds what is missing.
2. Alice: `spo party card export alice.card`. Bob: `spo party card export bob.card --stake-key bpay` (the flag shares the public half of a stake key; leave it out if Alice does not need it). Each gives the other the file.
3. Bob: `spo party enroll alice.card --as alice --role coordinator --key-role stake --pool POOLID`. He types the first four groups of the fingerprint, which Alice **reads to him over the phone**. This step is what makes everything after it safe.
4. Alice: `spo party enroll bob.card --as bob --role signer`, and types the groups that Bob reads to her.

A card carries your identity, the address of your device, your standing wallet proof if you made one (`spo party bind`), and the stake keys you named. With `--for NAME`, for somebody enrolled already, the address is encrypted to them. See [Wallet proof](../reference/spo-cli.md#wallet-proof).

## 2. Open a session

```console
$ spo session
Session of "alice" (q3tm-...). Ctrl-C ends it.
  bob has not been online yet
Outbox: 1 waiting (spo outbox). Inbox: 0 unread, 0 for your decision (spo inbox).
```

Leave it open and work in another terminal. It says who comes and goes, delivers what waits, and shows messages as they arrive. A device that should stay reachable without you runs `spo serve` instead: see [Run as a service](./run-as-a-service.md).

### Or stay in one terminal

Run `spo` with no arguments. It opens the [terminal UI](../reference/spo-tui.md), where the session runs in the background while you work.

1. Press `s` and type your passphrase. The bottom line says `session ON` and how many peers are online.
2. Press `4` for your peers, and `m` on one to write to them.
3. Press `2` for the inbox. `enter` on a signing request shows its review; there, `a` approves and `r` refuses.
4. Press `3` to see whether they have what you sent, and `1` to go back to the commands.
5. Press `s` to stop the session, or `q` to quit.

A session keeps the workspace open. The terminal UI [locks](../reference/spo-tui.md#screen-lock) after 15 idle minutes, or at once with `ctrl+l`, and stops the session unless you set otherwise. A session in a plain terminal does not lock: stop it before you leave the computer.

## 3. Send a message

```console
$ spo message bob "the registration is ready for you"
Queued 1f0c22ab, a message for bob, until 2027-01-21 09:12 UTC.
    waiting: bob has not been online since 2026-12-21 18:40 UTC
```

Bob reads it in his session, or later with `spo inbox` and `spo inbox read ID`.

A message is only text. If one asks you to do something with a key, check it over the phone first: whoever has your peer's unlocked computer can write in their name.

## 4. Ask for a signature and answer

Before the first time, Alice needs the **public** half of Bob's stake key. It comes with his card (step 1): Alice runs `spo stake import-key bpay bob.card` (without a card, Bob writes it with `spo stake export-key bpay bpay.vkey`), and types the four groups that Bob reads to her over the phone; `card export` and `stake export-key` print them on his side. In the pool descriptor the owner is `bpay:bob`: his account, a colon, and **the name she enrolled his device under**. With `bpay:external` there is nobody to send the request to; `spo pool witness assign POOL bpay bob` changes that while the signature is still open, and nothing that was signed is lost.

1. Alice: `spo pool register POOL PAYER --allow-pending --valid-for 5d` (and `--first-registration` for a new pool when Koios is the only provider), then `spo party request queue POOL --purpose "register POOL"`.
2. Bob sees `signing request ... from alice` in `spo inbox`. He runs `spo party review ID`, and then `spo party approve ID` or `spo party refuse ID`. When several wait, `spo party approve` without an ID shows them one after the other and opens the workspace once; each still takes its own yes and passphrase. In online mode he adds `--own-snapshot FILE`, his own view of the chain, to these and to `spo session`. Without any view of his own his device refuses every request that comes over the network, and Alice is **not** told: his session says so, and Alice sends it again with `spo party request queue POOL --renew`. When only his chain provider fails at that moment nothing is lost: the request stays as `arrived, not yet checked`, on both screens, and is checked again.
3. The answer goes back by itself. Alice's session says that the collection is complete, and she runs `spo pool register POOL PAYER` again to finish.

### Check the ticker before anyone signs

`spo` asks no ticker-protection service unless you name one: the review of `spo pool register` then says that the ticker was not checked. To have it checked, add to `config.toml` a service you trust (the answers it must give are in the [config.toml reference](../reference/config-toml.md)):

```toml
[tickers]
url = "https://tickers.example.org/check"
```

It is sent the ticker and nothing else. If it reports the ticker as another pool's, you are asked whether to go on all the same: the chain does not enforce tickers. If it does not answer, the review says so and the registration goes on.

## 5. See what became of what you sent

`spo outbox` says for each item what your device knows:

| You read | It means |
| --- | --- |
| `delivered to bob's device at T` | Bob's device has it. It does not say that Bob read it. |
| `arrived on bob's device, not yet checked: ...` | Bob has it, and his device could not look at the chain. It checks again by itself; ask nothing twice. |
| `waiting: bob has not been online since T` | It goes at the next moment you are both online. |
| `waiting: bob's device did not acknowledge it at T; it is sent again` | It may have arrived. A repeat does no harm. |
| `waiting: held by hank's device for bob since T; no word yet that bob has it` | [A holder](#when-you-are-never-online-together) keeps a copy. It is not delivered yet. |
| `expired at T: it was not delivered to bob, and it is not sent any more` | Queue it again if it still matters. |
| `waiting for a file: ...` | It cannot go over the network. See the next section. |

A signing request never waits longer than its transaction is valid. For a pool registration that is about 27 hours, or what you say with `--valid-for 5d`, at most 7 days. Until it is sent, pay nothing else from the paying address: the transaction spends all it holds. Everything else waits at most 30 days.

## When you are never online together

First choice: one of you runs `spo serve` on a machine that stays on. If neither can, a third operator whose device is on often can hold the mail between you. Below that is Hank, who is enrolled with both and has exchanged link cards with both.

1. Alice: `spo party hold allow hank --for bob`.
2. Bob: `spo party hold allow hank --for alice`.
3. Hank: `spo party hold offer alice bob`, and he leaves `spo serve` running.

The order does not matter. The devices tell each other in the next sessions; `spo party hold list` says `active` when all three have agreed. Nothing else changes: you go on using `spo message` and `spo party request queue`.

Before you agree, know what Hank's device sees: who of you writes to whom, when, and how large each envelope is. It cannot read them. If your identity key ever leaks, a holder that kept copies could.

To let Hank hold for everybody you have enrolled, use `--for-all` in place of `--for bob`: it lists the pairs first. `spo party hold deny hank --for bob` ends it for you, and `spo party hold withdraw alice bob` for Hank.

## Without a connection

Everything also travels as files, which is the only way for an air-gapped machine:

1. `spo outbox export DIR` writes what waits. Carry the files.
2. The other side: `spo inbox import DIR`, and `spo outbox export` for the answer.

If a file was lost, `spo outbox retry ID` makes the item wait again. To stop something that still waits: `spo outbox remove ID`. It says whether the peer may have it already.

A pool **cold key** never signs over a network. When it is on a computer without one **and a co-owner is a peer**, the online computer builds the registration, asks the peer over a session, and asks the cold key by file:

1. Cold: `spo pool export-key POOL pool.vkey`. Online: `spo pool import-key POOL pool.vkey`, and compare the pool ids.
2. Online: descriptor, certificates and `spo pool register POOL PAYER --allow-pending --valid-for 5d`, then `spo party request queue POOL`. It says `by-file` for the cold key and queues nothing for it.
3. Online: `spo pool witness export POOL POOL.node reg.witness`. Cold: `spo pool witness sign reg.witness --key POOL.node`; read the `!!` lines and compare the reward address with your own. Online: `spo pool witness import POOL reg.witness`.
4. When the peer has answered too: `spo pool register POOL PAYER`.

Or carry the request in `offlineTransfer.json` in step 3, with everything else that goes to the cold computer. Online: `spo offline new`, then `spo offline witness add POOL`. Cold: `spo offline witness list`, then `spo offline witness sign --key POOL.node`. Online again: `spo offline witness import`. The same commands carry the signatures of a transaction built with `--collect NAME`, for example a retirement or a vote.

A **DRep, committee or policy key, or a paying wallet**, on another computer works the same way, with `--collect NAME`. For a DRep:

1. Key's computer: `spo drep export-key REP rep.vkey`. Yours: `spo drep import-key REP rep.vkey`, and compare the DRep ids.
2. Yours: `spo drep register REP PAYER --collect newrep`, then `spo tx witness export newrep REP.drep rep.witness`.
3. Key's computer: `spo tx witness sign rep.witness --key REP.drep`. Read every `!!` line before the answer.
4. Yours: `spo tx witness import newrep rep.witness`, then `spo tx witness send newrep`.

When all keys are on the cold computer, carry the transaction in `offlineTransfer.json` instead:

1. Online: `spo offline new`, then `spo offline add NAME --address ADDR` with the address that pays (the keys are on the other computer, so give the address itself).
2. Carry the file. On the cold computer: `spo pool cert generate POOL`, `spo pool register POOL PAYER`.
3. Carry it back. Online: `spo offline execute`.

## Money that you hold together

A shared wallet pays only when M of its N members sign.

1. Everybody: `spo wallet export-key MINE mine.vkey`, and give the file to the others.
2. Everybody: `spo wallet shared new coop --required 2 --member MINE --member bob=bob.vkey --member carol=carol.vkey --stake`. All use the same keys, the same number and the same `--stake`. **Read the whole address to each other over the phone.**
3. Members who are enrolled peers let each other ask. Bob, for the one who proposes: `spo party scope alice --key-role payment --shared-wallet coop` (his own name for the wallet). The command replaces the whole scope, so repeat what Alice had before. Do not add `--unscoped` for this: it gives rights over his stake key. Alice can then ask for payments out of that wallet and for nothing else of his payment key.
4. Alice proposes: `spo wallet shared send coop ADDRESS 5000000 --collect rent` (tokens with `--asset ID=AMOUNT`). It asks all members, or those that `--signer` names; the first two signatures are enough, hers included.
5. Alice, for each member: `spo tx witness assign rent bob bob` (the member's name in the wallet, then the peer's name). Then `spo party request queue rent`, and `spo session` on both sides.
6. Bob: `spo party approve ID`. Before the question he reads his own name for the wallet, what leaves it, where each part goes and what returns. No is `spo party refuse ID`. If his device refuses the request by itself, Alice is not told; his session and `spo party events` say why.
7. When enough have signed, Alice's session says so: `spo tx witness send rent`.

By file, for a member without a connection: `spo tx witness export rent bob rent.witness`; Bob signs with `spo tx witness sign rent.witness --key HIS-WALLET`; then `spo tx witness import rent rent.witness`.

Delegation goes by file only, and names exactly the members who sign: `spo wallet shared delegate coop --pool POOL --drep always-abstain --signer MINE --signer bob --collect stake`.

## When something changes

* **You renew your wallet proof:** `spo party bind ...`, then `spo party proof send`. Each peer confirms it with `spo party proof accept NAME` and the groups you read to them.
* **A peer's wallet proof ends soon:** `spo party list` and the session say so 14 days ahead. `spo party proof ask` asks for a newer one; the peer finds the question in `spo inbox`.
* **You cannot use your wallet key any more:** `spo party proof revoke --by-device` withdraws your proof with this device's own key. Your peers' devices show it as revoked by the device. Bind another wallet with `spo party bind`.
* **You replace your identity:** open sessions on both sides, stop yours, and run `spo party rotate --link`. Peers that are online get the announcement at once; for the others it waits for a file. Each peer confirms with `spo party rotation accept NAME`.
* **Your device, or a copy of its workspace, may be in other hands:** replace the tunnel's key as well: `spo party rotate --tailcat --link`. The announcement brings each peer your new address, so nobody needs a new link card. Until a peer has accepted, whoever has the old key can still get in the way of you there, though he can read and say nothing: read the new fingerprint to each peer the same day.
* **You lose a device.** `spo lost` prints the steps for your workspace, in order, with your wallets, pools and peers by name. Run it before you need it and keep the page with your backup.
* **A peer loses a device:** `spo party revoke NAME`. What waits for it is dropped, and nothing is sent to it or accepted from it any more. `spo lost --peer NAME` says what else to do.
