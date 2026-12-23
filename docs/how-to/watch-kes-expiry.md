# Watch KES expiry

A block producer stops making blocks when the KES key in its operational certificate expires. On mainnet that happens about 93 days after the certificate's start period. This guide sets up a check that says in advance, through `spo status --check`, when the key of any pool in the workspace is close to expiry, and what to run next.

## What the check reads

`spo status` reads the workspace and changes nothing. It does not contact the chain or any provider. It works out when each pool's KES key expires from two things: the expiry period that `spo pool opcert issue` recorded, and the network's genesis values. Those are built in for mainnet, preprod and preview; for a private network, pass `--shelley-genesis FILE`. A pool whose certificate was not issued in this workspace has no expiry record and shows as `unknown`. The check treats that like an urgent key, because the workspace cannot tell you the key is safe.

Try it by hand first:

```sh
spo -C /srv/pool status
```

It prints `Needs attention:` with each pool that is not ok and the next command (`spo pool kes generate NAME`, or `spo pool opcert issue NAME` when a new KES key waits for its certificate). If nothing needs attention it prints `Nothing needs attention.`. Then it shows every pool, the transactions that wait for confirmation, the mail that waits and how the workspace is held. The [spo CLI reference](../reference/spo-cli.md#status) explains each line.

## The exit status

With `--check`, the exit status gives the worst KES severity of the pools:

| Exit | Meaning | What to do |
| --- | --- | --- |
| `0` | Every key has more than `--soon-days` (default 14) days left, or there is no pool | Nothing |
| `30` | A key expires within `--soon-days` | Plan a rotation: [Rotate KES keys](./rotate-kes-keys.md) |
| `31` | A key expires within `--urgent-days` (default 3), has expired, or its expiry is unknown | Rotate now, or find out why the workspace cannot tell |
| anything else | The check itself failed: the workspace could not be opened, a flag was wrong, or another program holds the workspace | Look at the message on standard error |

Pending transactions and mail are in the output but do not change the exit status. If you want a wider margin, change the thresholds, for example `--soon-days 21 --urgent-days 7`. `--urgent-days` must be less than `--soon-days`.

## Run it on a schedule

A scheduled job has nobody at the keyboard, so it has to get the workspace passphrase from a file descriptor (`--passphrase-fd N`). `spo` has no other way to read it unattended, on purpose.

**Before you schedule it:** whoever can run the job, or read its passphrase, can open the workspace. They can read every record, sign with any key it holds, and do anything else `spo` can do with it. The check only reads, but the passphrase it is given opens everything. Keep the passphrase where only the account that runs the job can read it (a secret store or the system keyring, not a file next to the workspace). Only schedule the job on a machine you trust as much as the one you sign on. If the workspace holds cold keys on an air-gapped machine, do not schedule the check there: run it by hand whenever you use that machine, and note the expiry date it prints in your calendar.

A [Vault or KMS slot](./unlock-with-vault-or-kms.md) narrows this: the job needs both the backend token and the slot's passphrase, so revoking the token cuts the job off without changing your own passphrase.

Example with cron, with the passphrase in the login keyring of the account that runs the job (`secret-tool` from libsecret; use your own secret store's command in its place):

```sh
# crontab -e of the account that owns the workspace: every day at 07:15
15 7 * * * /usr/local/bin/spo -C /srv/pool --passphrase-fd 3 status --check 3< <(secret-tool lookup spo pool) > /var/tmp/spo-status.txt 2>&1; code=$?; [ "$code" -ne 0 ] && mail -s "spo status: exit $code" you@example.org < /var/tmp/spo-status.txt
```

cron runs this line with `/bin/sh`, which may not support `<(...)`. Put the line in a small script that starts with `#!/bin/bash` and call the script from cron. Replace the `mail` part with however you want to be told: a chat webhook, a monitoring agent that reads the exit status, or a file a dashboard picks up.

For a monitoring system, `--format json` gives an object whose shape is fixed (version 1, described in the [reference](../reference/spo-cli.md#status)). The fields to read are `worst`, `pools[].severity`, `pools[].daysLeft` and `pools[].expiresAt`.

## In the TUI

While `spo desk` or a session holds the workspace open, its data view shows the same KES rows and the count of transactions that wait, with the commands to run. That view reads nothing new until a command has used the workspace, or for five minutes. You do not need a scheduled job to see it there.
