# Work from any computer: keep the workspace in your own bucket

`spo` can keep your sealed workspace in an S3-compatible bucket that you own, so that you open the same workspace from any computer you trust. Reference: [`store location`, `store attach`, `store move`](../reference/spo-cli.md#store-location-store-attach-store-move). Background: [ADR 0016](../explanation/adr/0016-one-binary-peer-mail.md) decision 6. Spec: [Xstate](../../spec/extensions/Xstate.md).

**This has never been run against a real bucket** (issue #13). It was tested against an in-process stand-in only. Take a backup first (`spo store backup FILE`), and try it with a throw-away workspace.

## What the bucket learns

Only sealed bytes leave your computer: the workspace file as it is on disk. The bucket's operator can see its size, when it changes, the workspace id and the device names you chose. Names, keys and settings are not visible.

## Before you start

* **The workspace must be under the `hardware` or `strict` policy.** With a `standard` one, whoever can read the bucket could guess your passphrase offline, so `spo` refuses it. Rotate first: [slots, policy and rotation](./slots-policy-and-rotation.md).
* **Credentials** are the ones of the [backup sink](./back-up-to-a-sink.md#credentials): short-lived, from the environment or a web identity, never stored by `spo`. `AWS_REGION`, `AWS_ENDPOINT_URL` and `AWS_CA_BUNDLE` work the same way.
* **The bucket.** Use a prefix for this workspace alone. Allow your role `s3:GetObject`, `s3:PutObject` and `s3:DeleteObject` on the prefix and `s3:ListBucket` on the bucket. Deny `s3:DeleteObject` on `<prefix>/state` and `<prefix>/lease`; `spo` never deletes them. Do not set a lifecycle rule on the prefix. Do not use the bucket of your backups: that one must refuse deletes.
* **Versioning** is your choice. With it, a deleted object can be brought back, and old sealed copies stay readable to whoever holds the bucket, with the unlock factors they had then. After a rotation because a factor was lost, delete the old versions.
* Your authenticator works on each computer you want to use.

## Move the workspace

```bash
spo -C ~/pool store backup ~/before-move.spo
spo -C ~/pool store move s3://my-bucket/pool --device desk
```

`spo` checks that the bucket honours conditional writes, opens and verifies the workspace, stores a sealed copy, reads it back, and only then renames the local file to `workspace.spo.moved-<sequence>`. Delete that file when you no longer want it. `--device` is the name others see while this computer works on the workspace; without it no name is sent.

It prints the command for the next computer, with the current head.

## Set up another computer

```bash
spo -C ~/pool store attach s3://my-bucket/pool --network mainnet --head 42:9f3c...
```

This opens the workspace once, read-only, writes `spo.toml` and records the state it saw. Everything else works as before. `spo.toml` is not in the bucket: it names the servers and the unlock backend this computer talks to, so whoever controls the bucket must not choose it. Set your provider here again (`spo provider set ...`). If the workspace opens with a Vault or KMS factor, write `spo.toml` with that section before you attach.

**Use `--head`.** A computer that has never seen the workspace cannot tell whether the bucket gives it the newest state or an old one. With `--head` it refuses a state that does not contain the one you name. Without it, compare the sequence it prints with `spo store location` on a computer you already use. From then on every computer notices by itself when it is shown something older than it has seen.

## Two computers at once

One computer writes at a time. A command that changes the workspace holds it while it runs:

* A second one that wants to write waits up to 2 minutes and names the first. If it is still held, the command stops and nothing is changed.
* Commands that only read (`pool status`, `store verify`, `store slots`, ...) work meanwhile and say that they show the last stored state.
* A computer that crashed or lost its connection is passed over after about a minute. If it comes back, it cannot store anything any more.
* `spo session` and `spo serve` hold the workspace **for as long as they run**. Nothing that writes works meanwhile, on this computer or another: no `spo message`, no `spo party approve`. Read what came, end the session with Ctrl-C, answer, and open it again. If you work with peers every day, keep that workspace in a file.

## When something goes wrong

| Message | What it means and what to do |
| --- | --- |
| the change was NOT stored | The workspace is as it was. If the command also submitted a transaction or wrote a file, that did happen and is not recorded: check it, then run `spo tx settle` or repeat the step. |
| the write may or may not have been stored | The bucket did not answer. Run `spo store verify` and look before you repeat anything. |
| the location gave an older state | The bucket served something older than this computer saw, or a different history. Run the command again; compare with another computer. Use `--accept-rollback` only if you put the older state there on purpose. |
| the location names an older state than the newest sealed copy it holds | The pointer in the bucket was put back, or an old one was served. Nothing was changed or deleted. Run again; if it stays so, restore the newest version of the object `state` (versioned bucket), or restore a backup. |
| the workspace was moved away | Somebody ran `store move`. Attach to the new place. |

## What stays on the computer

`spo.toml` and a small file `store-<id>.head` (the workspace id, a sequence number and a checksum), plus whatever you had written out yourself: `offlineTransfer.json`, exports, party folders, a file set aside by a move. While a command runs, a sealed copy is in a private directory under `$TMPDIR`; it is removed when the command ends, and one left by a killed process is removed by the next command. There is no cache, so nothing opens without a connection to the bucket.

To leave nothing at all, delete the directory. You then lose the record that notices an old state, so keep the head somewhere.

## Bring it back

```bash
spo -C ~/pool store move ~/pool
```

The bucket keeps the last sealed copy, marked as moved away; no computer opens it any more. Delete the prefix if you want it gone.

`init`, `store restore`, `store convert` and `workspace migrate` work on a workspace in a directory only: bring it back, run them, move it again.
