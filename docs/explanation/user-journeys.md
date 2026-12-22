# User journeys

`spo` is one program on your own computer. You can work alone with it, and whenever you like meet another operator and work together, without a service between you. [ADR 0016](./adr/README.md) names ten journeys that this has to support. This page says for each what it is for, how it goes, what can go wrong, and what is **not there yet**.

Every journey has a test that types the real commands, from an empty directory to the outcome. In those tests a stand-in answers for the chain, the bucket and the security key, and all peers run on one computer with a private relay. **Nobody has yet confirmed that two machines behind two routers find each other, or any of this with a real device.** What the runs turned up, in the bluntest form, is in the [findings](../development/journey-findings.md).

The tests are in `spo/cmd/spo/journeys_e2e_test.go`. What each journey is like in the TUI, and what stopped an operator there, is in the [TUI findings](../development/tui-journey-findings.md).

## 1. Start alone

**Goal:** one program, an empty directory, and a pool, with no peer and no account anywhere.

**Steps:** `spo` says what to type. `spo init` makes the sealed workspace and shows the recovery key once. Then a wallet, the pool's keys, its description, its certificate, `spo pool register`.

**What can go wrong**

* You are in the wrong directory: `no workspace in . (workspace.spo not found); create one with: spo init --network <name>`.
* You mistype a command: `unknown command "lst" for "spo wallet"`, and nothing ran.
* You choose offline mode (`init` asks, and it is the answer without a terminal): no provider is asked anything, and sessions with peers are impossible.
* In light mode a first registration stops with `the pool state is unknown`, because Koios cannot say that a pool does not exist. `--first-registration` says it for this one question. Ogmios and a node can answer it, and need no flag.

`spo list` says what the workspace holds.

**In the TUI:** wholly. An empty directory offers `init`, which asks the network and the mode; `n` on its output opens `wallet new` and the other next steps.

**Test:** `TestJourney01StartAlone`

## 2. Meet a peer

**Goal:** your computer knows the other operator's computer, for certain, and what it may ask of you.

**Steps:** one link card each way and a phone call. Each reads the first four groups of a fingerprint aloud, the other types them. A card may travel any way: it holds no key, and a swapped one does not survive the phone call. It carries the identity, the link address, the wallet proof if one stands (`spo party bind`), and with `--stake-key` the public stake keys an owner shares.

**What can go wrong**

* The groups do not match: nobody is enrolled. The program shows you only the last four, so that you cannot type what is on the screen.
* Somebody sends the groups in the same message as the file. Then they prove nothing, and the program cannot notice.
* A card is older than 7 days, or missing: `there is no link card of alice here, so the two devices cannot connect yet`, with the command.
* The identity was made in offline mode: `FILE ONLY`. `spo party rotate --tailcat` adds what a session needs; every peer then accepts the new identity.
* A card sent without `--for` shows your link address to whoever sees it. That admits nobody.

**In the TUI:** wholly, with one card each way as files. `e` on the peers screen writes your card, `a` adds theirs, and the four groups are typed into the command's question, never filled in.

**Test:** `TestJourney02MeetAPeer`

## 3. Open a session

**Goal:** both are there; what waits goes over.

**Steps:** `spo session` on both sides, in a second terminal. It shows who comes and goes, what arrives and what was delivered. Everything else you do in the first terminal.

**What can go wrong**

* The other one is not there: `bob has not been online yet`. What you send waits.
* A peer writes something meant to confuse your terminal: control characters are refused when written and when received.
* Your workspace is in a bucket: the session holds it, and nothing that writes works beside it (journey 7).

**Not yet:** one unlock for the session and the commands beside it.

**In the TUI:** wholly. `s` starts the session in the background; the status line says whether it is up, who is online, and when the relay is not reached.

**Test:** `TestJourney03OpenASession`

## 4. Ask and answer

**Goal:** a transaction that needs two operators, such as a pool with two owners. Nobody's key moves.

**Steps:** the co-owner gives the public half of the stake key (in the link card, `spo party card export --stake-key`, or with `spo stake export-key`), and reads four groups of its address over the phone, which the coordinator types (`spo stake import-key`). The coordinator builds, signs its part, and asks: `spo party request queue`. The other reads `spo party review`, and approves or refuses. The answer comes back by itself, and the coordinator runs `spo pool register` again to send it. The [tutorial](../tutorials/first-collaboration.md) does it step by step.

**What can go wrong**

* The transaction is not what was agreed. The review is worked out from the bytes and from your own view of the chain. What the coordinator wrote is labelled `its claim only`. It begins with `!!` lines, one for each thing that your signature gives away: rewards that go to somebody else, stake that is delegated, a field of a pool that changes. Read each of them, and look at the pool id and at what leaves you.
* You refuse: the coordinator reads `declined by bob`. Your reason stays with you.
* The owner was entered as `external`, or the peer cannot sign after all: `spo pool witness assign POOL OWNER PARTY` asks somebody else. The transaction and the other signatures stay, and the one asked before reads that the request was withdrawn.
* Your chain provider fails at the moment the request comes. Your computer cannot tell whose money moves yet, so it keeps the request as `arrived, not yet checked` and looks again. Nothing can be approved until it could look. The other side reads the same words.
* An input of the transaction is spent or does not exist. Your computer refuses, and **the other side is not told**; your session says how to have it sent again.
* An owner's stake address is not on the chain: the ledger would refuse the finished transaction. `pool register` looks before it builds anything, and names the owner and the command (`spo stake register NAME.staking PAYER`, on the computer that holds the key). When your provider gives no answer, the summary lists the owner under `NOT CHECKED`: ask on the phone.

**The cold key** may be on a computer without a network: [journey 8](#8-the-cold-key).

**In the TUI:** wholly. The request waits at the top of the inbox; `enter` shows the review from its warnings, `a` approves after all of it was on the screen. The coordinator's activity names the finishing command and `n` opens it. The inbox entry of the returned signature does not name it yet.

**Tests:** `TestJourney04AskAndAnswer`, `TestJourney04PeerDeclinesAndWrongWitness`, `TestJourney04ProviderFailsAtDelivery`

## 5. The peer is offline

**Goal:** you do your part now, the other does theirs when they come.

**Steps:** nothing special. What you send waits in the outbox, sealed for the other, and `spo outbox` shows the time that is left. When you are both in a session it goes, once.

**What can go wrong**

* They never come: `expired at T: it was not delivered to bob, and it is not sent any more`. A session that is open says it, and the next one you open counts it.
* The line broke halfway: `did not acknowledge it`. It is sent again, and a repeat does nothing.

A pool registration waits as long as its transaction is valid: about 27 hours, or what you gave `pool register --valid-for`, at most 7 days. Until it is sent, pay nothing else from the paying address.

**In the TUI:** wholly. A conversation and the outbox show `waiting` with the reason, then `delivered`.

**Test:** `TestJourney05PeerOffline`

## 6. Always reachable

**Goal:** a computer that stays on takes in what peers send while you are away.

**Steps:** `spo serve`, under systemd or in a terminal that stays. Later, `spo inbox` on the same computer.

**What can go wrong**

* It restarted in the night: it waits for a passphrase. There is no unattended unlock, on purpose.
* Somebody reads the log: it names who came and what kind of thing arrived, never the text.
* Somebody controls the computer: the open workspace is in its memory. Do not keep pool or wallet keys there.
* It cannot sign. A request waits for you.

**Not yet:** a run on a real host with systemd.

**In the TUI:** beside `spo serve` it opens the lists without a second link and says the session runs in another program. Starting `spo serve` itself on a server is a shell's and systemd's job.

**Test:** `TestJourney06AlwaysReachable`

## 7. Any computer

**Goal:** your workspace is in your own bucket, and you work from whichever computer you are at.

**Steps:** `spo store move s3://...` on the first; it prints the `spo store attach ... --head ...` for the next. Identity, inbox and outbox come along, so a message read on one computer is read on the other.

**What can go wrong**

* Two computers write at once: the second waits, and names the first (`in use from "desk"`).
* The bucket's owner puts an old state back: the head from the first computer reveals it, if you give it.
* A session is open: it is the one writer, and `spo message` or `spo party approve` beside it waits 2 minutes and stops. End the session, answer, open it again.

**Not yet:** journeys 3 to 6 in comfort on a bucket workspace. This is the largest gap on this page. Also a run against a real bucket with a real security key.

**In the TUI:** `store move` and `store attach` are forms, and the lists of a bucket workspace open read-only. The command for the next computer is printed, and `n` does not offer it: copy it by hand. This journey has been tested with a stand-in bucket through the TUI's driver, not by hand in a terminal.

**Test:** `TestJourney07AnyComputer`

## 8. The cold key

**Goal:** the pool's cold key stays on a computer without a network.

**Steps:** the online computer writes the chain's state to a file (`spo offline new`, `spo offline add NAME --address ADDR`). Carry it, build and sign on the cold one, carry it back, `spo offline execute`.

**With a co-owner who is a peer:** the online computer takes in the public cold key (`spo pool export-key`, `spo pool import-key`), builds the registration with `--allow-pending`, asks the peer over a session, and gives the cold computer one file: `spo pool witness export POOL POOL.node FILE`, there `spo pool witness sign FILE --key POOL.node`, back `spo pool witness import`. Or it goes in the transfer file: `spo offline witness add POOL`, there `spo offline witness sign --key POOL.node`, back `spo offline witness import`. Step by step: [without a connection](../how-to/collaborate-with-a-peer.md#without-a-connection).

**What can go wrong**

* The snapshot is old and the money was spent: `execute` compares with the chain and stops.
* The published metadata is not what was signed, to the byte: it stops, and names `spo pool metadata show POOL > FILE`, which writes the exact file.
* In light mode the chain's parameters come from the file that the upstream scripts use (uptime.live), also when Koios is configured. When that host is down there is no snapshot.
* Somebody asks for a cold-key signature over a session: refused where it is sent, and again where it arrives.

**Not yet:** a real hardware wallet: `TestHardwareColdKeyAndOpCert` and `TestPoolRegistrationWithALedgerColdKeyElsewhere` use a stand-in, and the [device checklist](../development/hardware-device-checklist.md) says what to confirm.

**In the TUI:** the envelopes are written with `outbox export` and read with `inbox import`, both forms with a file picker, on each computer. Carrying the file is yours. The snapshot and the cold-key witness are forms too; they were not walked by hand in the TUI.

**Tests:** `TestJourney08ColdKeyByFile`, `TestJourney08ColdKeyAndCoOwner`

## 9. Check a peer

**Goal:** ask the other computer, now, to show that it controls the wallet it claims.

**Steps:** `spo party challenge bob`. Bob reads the question and answers with `spo party prove alice --key WALLET`. A wallet with several keys needs enough of them; `spo party cosign` adds one from another computer.

**What can go wrong**

* Too few keys signed: `partly proven, 1 of 2`. That is not proof.
* The proof is good now and says nothing about tomorrow. `party show` says when it was checked.
* `a software key, by the peer's own word`: the kind of key is a claim, and is shown as one.

**Not yet:** a proof of what kind of device holds the key.

**In the TUI:** wholly. `c` on the peers screen asks; the other side opens the question from the inbox and gives `--key` (the form does not suggest a wallet); the peers screen then shows the proof and the wallet's type.

**Test:** `TestJourney09CheckAPeer`

## 10. Lose a device

**Goal:** a lost or stolen computer is shut out.

**Steps:** a peer's: `spo party revoke NAME`. Your own: from another computer of yours, `spo party proof revoke --key NAME --of LOSTDEVICE` tells the peers that your wallet does not vouch for it. **Then phone them**, because only their own `party revoke` shuts it out. To replace an identity you still have: `spo party rotate --link`, and each peer accepts the new one with the phone and four groups.

**What can go wrong**

* The thief was faster. Until the revoke, their messages are your peer's messages, as far as any program can tell.
* The thief knows the passphrase. Then the keys are theirs too: move the funds, and register the pool anew.
* You had one computer and no backup. Then nothing here helps. `spo store backup FILE`, today.
* The two computers shared one bucket workspace. Then they are one device to everybody: rotate the unlock policy and the identity.

`spo lost` prints, for your workspace, what to do, in which order, and whom to phone; `spo lost --peer NAME` for a peer's loss. Run it before you need it.

**In the TUI:** `x` on the peers screen revokes. `lost` is a form and `n` on its output opens the commands it names, except the ones that move money, which you fill in yourself. The phone call is yours.

**Tests:** `TestJourney10LoseADevice`, `TestJourney10LostOwnDevice`

## Beyond the first ten

These work with the same peers and files. Their tests are in `spo/cmd/spo/collect_e2e_test.go`.

### 11. Change the pool together

**Goal:** a pool with two owners changes its pledge, its cost or a relay.

**Steps:** `spo pool descriptor set POOL poolPledge=...`, `spo pool cert generate`, publish the metadata again if it changed, and then journey 4 from `spo pool register POOL PAYER --allow-pending` on. No second deposit is paid.

**What can go wrong**

* You forget the new certificate: `descriptor set` says that it must be made again.
* The co-owner did not expect the change. The review begins with each field that changes, old and new, against the pool as the co-owner's own provider has it.

**Test:** `TestJourneyPoolUpdateWithACoOwner`

### 12. Vote or retire with the cold key elsewhere

**Goal:** the pool votes on a governance action, or retires. The cold key stays where it is and the co-owners know.

**Steps:** `spo vote submit PAYER VOTE-FILE --collect ballot`, or `spo pool retire POOL PAYER --collect goodbye`. `spo tx witness tell ballot bob` tells the co-owner what it does. Then one file: `spo tx witness export ballot POOL.node FILE`, on the cold computer `spo tx witness sign FILE --key POOL.node`, back `spo tx witness import ballot FILE`, and `spo tx witness send ballot`.

**What can go wrong**

* Somebody tries to ask for the cold key over a session: refused, and nothing is queued.
* The file was changed on the way, or is another vote. The cold computer shows what the transaction does, worked out from its bytes. Read the pool id, the action and the answer.
* The transaction expired while the file travelled. Give it up with `spo tx witness clear`, and build it again; the vote file or certificate is still there.

**Not yet:** a co-owner's agreement is not needed by the ledger, and `spo` does not collect it: `tell` informs. A DRep or committee key cannot sign this way.

**Test:** `TestJourneyCollectVoteRetireDelegate`

### 13. Move a co-owner's stake

**Goal:** a co-owner's stake is delegated to the pool, or their rewards are withdrawn, and somebody else builds it and pays the fee.

**Steps:** `spo stake delegate OWNER POOL-ID --payer PAYER --collect move` (or `spo wallet claim-rewards ... --collect`), `spo tx witness assign move OWNER bob`, `spo party request queue move`. Bob reviews and approves in a session, and `spo tx witness send move` sends it.

**What can go wrong**

* The rewards go to somebody else. The review's first lines say what is withdrawn from the owner's account, and `NET` says what comes back to them. Compare the two.
* The key is on a computer without a network: leave the slot unassigned and carry a file.

**Test:** `TestJourneyCollectVoteRetireDelegate` (the delegation)

### 14. Pay from a shared wallet

**Goal:** two of three people must agree before money leaves.

**Steps:** each writes a public key (`spo wallet export-key`), each makes the wallet from the same keys (`spo wallet shared new`), and all compare the address over the phone. One builds the payment with `spo wallet shared send ... --collect rent`; the second signs the witness file, and the first sends it.

**What can go wrong**

* Two members see two addresses: a key or the number of signatures differs. Send no money there.
* A member who was not named as signer signs: refused. Build the payment again with the right names.
* Too many keys are lost: the money stays there for ever. Choose M smaller than N.

**Not yet:** signing over a session, tokens, and staking what the wallet holds.

**Test:** `TestJourneySharedWalletPayment`
