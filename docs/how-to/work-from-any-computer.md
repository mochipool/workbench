# Work from any computer: keep the workspace in your own bucket

`spo` can keep your sealed workspace in an S3-compatible bucket that you own, so that you open the same workspace from any computer you trust. Reference: [`store location`, `store attach`, `store move`](../reference/spo-cli.md#store-location-store-attach-store-move-store-checkpoint). Background: [ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md) decision 6. Spec: [Xstate](../../spec/extensions/Xstate.md).

**This has never been run against AWS, Cloudflare R2 or Google Cloud Storage** (issue #13). It passed on SeaweedFS and LocalStack, both on the same machine ([results](../development/real-service-tests.md)). The server must honour conditional writes: Garage 2.1.0 does not, and `spo` refuses it. Take a backup first (`spo store backup FILE`), and try it with a throw-away workspace.

## What the bucket learns

Only sealed bytes leave your computer: the workspace file as it is on disk. The bucket's operator can see its size, when it changes, the workspace id and the device names you chose. Names, keys and settings are not visible.

## Before you start

* **The workspace must be under the `hardware` or `strict` policy.** With a `standard` one, whoever can read the bucket could guess your passphrase offline, so `spo` refuses it. Rotate first: [slots, policy and rotation](./slots-policy-and-rotation.md).
* **Credentials** are the ones of the [backup sink](./back-up-to-a-sink.md#credentials): short-lived, from the environment or a web identity, never stored by `spo`. `AWS_REGION`, `AWS_ENDPOINT_URL` and `AWS_CA_BUNDLE` work the same way.
* **The bucket.** Use a prefix for this workspace alone. Allow your role `s3:GetObject`, `s3:PutObject` and `s3:DeleteObject` on the prefix and `s3:ListBucket` on the bucket. Deny `s3:DeleteObject` on `<prefix>/state`, `<prefix>/lease` and `<prefix>/session`; `spo` never deletes them. Do not set a lifecycle rule on the prefix. Do not use the bucket of your backups: that one must refuse deletes.
* **Versioning** is your choice. With it, a deleted object can be brought back, and old sealed copies stay readable to whoever holds the bucket, with the unlock factors they had then. After a rotation because a factor was lost, delete the old versions.
* Your authenticator works on each computer you want to use.

## Move the workspace

```bash
spo -C ~/pool store backup ~/before-move.spo
spo -C ~/pool store move s3://my-bucket/pool --device desk
```

`spo` checks that the bucket honours conditional writes, opens and verifies the workspace, stores a sealed copy, reads it back, and only then takes the local file out of use, changes `config.toml` and deletes the file. That file is a sealed copy that opens with today's factors and that no later rotation reaches; to keep it all the same, as `workspace.spo.moved-<sequence>`, give `--keep-old`. If the move is interrupted, run the same command again: it finishes it. `--device` is the name others see while this computer works on the workspace; without it no name is sent.

It prints the command for the next computer, with the current head.

## Set up another computer

```bash
spo -C ~/pool store attach s3://my-bucket/pool --network mainnet --head 42:9f3c...
```

This opens the workspace once, read-only, writes `config.toml` and records the state it saw. Everything else works as before. `config.toml` is not in the bucket: it names the servers and the unlock backend this computer talks to, so whoever controls the bucket must not choose it. Set your provider here again (`spo provider set ...`). If the workspace opens with a Vault or KMS factor, write `config.toml` with that section before you attach.

**Use `--head`.** A computer that has never seen the workspace cannot tell whether the bucket gives it the newest state or an old one. With `--head` it refuses a state that does not contain the one you name. Without it, compare the sequence it prints with `spo store location` on a computer you already use. From then on every computer notices by itself when it is shown something older than it has seen.

## Sign the state (recommended)

A head has to be copied again after every change. A signature by your [checkpoint key](./back-up-to-a-sink.md#the-checkpoint-key-and-the-long-lived-pin) does not:

```bash
spo -C ~/pool workspace checkpoint-key enroll --checkpoint-device /dev/hidraw3   # once; prints the pin
spo -C ~/pool store checkpoint --checkpoint-device /dev/hidraw3                  # a PIN and a touch
spo -C ~/laptop store attach s3://my-bucket/pool --network mainnet --pin <workspace id>:ck:<key hash>:<sequence>
```

The signature is kept in the bucket, beside the state. From then on:

* every computer refuses a state there that does not contain the signed one, also a computer that never saw the workspace;
* a new computer that has the pin knows that the signature is yours. Keep the pin with the recovery key, not in the bucket. The sequence at its end is optional: with it, an older signature is refused too.

Sign again after a change that must not be lost: a rotation, a new operational certificate, a removed peer. What was changed after the last signature is protected by the records of your computers only.

**What it does not show.** A bucket that puts back the state and an older signature together deceives a computer that has never seen the newer state. To compare two computers at any time, run `spo store verify` on one and give the head it prints to the other: `spo store verify --head 42:9f3c...`. If neither contains the other's head, the bucket showed them two different histories: stop, and restore from a backup you trust.

## Two computers at once

One computer writes at a time. A command that changes the workspace holds it while it runs:

* A second one that wants to write waits up to 2 minutes and names the first. If it is still held, the command stops and nothing is changed. A command that waits for you, at a review or a passphrase, holds the workspace too.
* Commands that only read (`pool status`, `store verify`, `store slots`, ...) work meanwhile and say that they show the last stored state.
* A computer that crashed or lost its connection is passed over after about a minute. If it comes back, it cannot store anything any more.

### With a session open

Leave `spo session` or `spo serve` running on one computer and work beside it, there or on any other:

* `spo message`, `spo party approve` and every other command work as they do alone. Each asks for your authenticator, as always. If the session is storing something at that moment, the command waits a few seconds.
* What you queue on the laptop goes out through the session on the desk, within seconds.
* While a command has the workspace, the session takes in nothing: what a peer sends stays on the peer's device and comes a little later. The peer reads `delivered` only when your bucket has it.
* One session runs per workspace. A second one, on any computer, is refused and names the first: `already running at "desk"`. `spo store location` says where it runs. After a crash the place is free in about a minute.
* A session ends by itself, and says why, when the workspace was moved away or its keys were changed (`workspace rotate`). Start it again.
* A session makes a request to the bucket every few seconds, and stores what arrives in batches: one upload of the whole sealed file for up to 64 envelopes.

## When something goes wrong

| Message | What it means and what to do |
| --- | --- |
| the change was NOT stored | The workspace is as it was. If the command also submitted a transaction or wrote a file, that did happen and is not recorded: check it, then run `spo tx settle` or repeat the step. |
| the write may or may not have been stored | The bucket did not answer. Run `spo store verify` and look before you repeat anything. |
| the location gave an older state | The bucket served something older than this computer saw, or a different history. Run the command again; compare with another computer. Use `--accept-rollback` only if you put the older state there on purpose. |
| the location names an older state than the newest sealed copy it holds | The pointer in the bucket was put back, or an old one was served. Nothing was changed or deleted. Run again; if it stays so, restore the newest version of the object `state` (versioned bucket), or restore a backup. |
| the location gave an older state than the signed checkpoint | The same as above, noticed by the signature. `--accept-rollback` also removes the signature; sign again with `spo store checkpoint`. |
| the signed checkpoint is damaged | Something else than your signature is there. Restore the object `checkpoint` (versioned bucket), or compare the state with another computer and then accept it once. |
| has no signed checkpoint that the pin accepts | Nobody signed yet, another key signed, or the signature is older than the pin asks. Compare with `spo workspace checkpoint-key show` on a computer that works. |
| it does not honour conditional writes | The bucket took a change it had to refuse, so two computers could overwrite each other's work. Nothing was changed. Move the workspace to another place. |
| N sealed copies that its pointer does not name | Seen on a computer that opens the workspace for the first time. They are leftovers of interrupted changes, or the bucket gave you an older state. Compare the sequence with another computer. This computer deletes none of them. |
| the workspace was moved away | Somebody ran `store move`. Attach to the new place. |

## What stays on the computer

`config.toml` and a small file `store-<id>.head` (the workspace id, a sequence number and a checksum), plus whatever you had written out yourself: `offlineTransfer.json`, exports, party folders, a file set aside by a move. While a command runs, a sealed copy is in a private directory under `$TMPDIR`; it is removed when the command ends, and one left by a killed process is removed by the next command. There is no cache, so nothing opens without a connection to the bucket.

To leave nothing at all, delete the directory. You then lose the record that notices an old state, so keep the head somewhere.

## Bring it back

```bash
spo -C ~/pool store move ~/pool
```

The bucket keeps the last sealed copy, marked as moved away; no computer opens it any more. Delete the prefix if you want it gone.

`init`, `store restore`, `store convert` and `workspace migrate` work on a workspace in a directory only: bring it back, run them, move it again. Each says so, with the commands, when you run it on a bucket.
