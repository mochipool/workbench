# Run as a service

Keep a device reachable, so that peers can deliver to it while you are away: `spo serve` is `spo session` without anybody at the keyboard. This page runs it under systemd.

> **Not confirmed on a real machine.** The command is tested; the unit below has not been run on a host with systemd here (issue #44).

## What it can and cannot do

| It does | It never does |
| --- | --- |
| Receive envelopes of enrolled peers into the sealed inbox, and acknowledge them | Approve or sign anything |
| Refuse what fails a check (unknown or revoked sender, a request outside its scope, a cold key) | Send anything that you did not queue, except the refusal of a request that fails a check and the notice that a collection of yours has ended |
| Deliver what waits in the outbox when a peer comes online | Print the text of a message: its output usually lands in a log |
| Hold sealed mail between two peers, only if you ran `spo party hold offer` for them ([Holder peers](../reference/spo-cli.md#holder-peers)) | Read what it holds |
| Say in its log who came, what arrived and what expired | Open the workspace without you |

**There is no unattended unlock.** After each start the service waits until an operator gives the passphrase, and there is no option that reads it from a file, because a passphrase beside the workspace protects nothing. While the service runs, the opened workspace is in its memory: whoever controls the machine then can read what the workspace holds. Use a machine that you trust as much as the one you sign on, or a workspace that has no pool or wallet keys and only passes messages.

## Before you begin

* Peers are enrolled and link cards are exchanged: [Collaborate with a peer](./collaborate-with-a-peer.md).
* `spo session` works on this machine.
* The workspace belongs to an account of its own (`spo` below).

## With systemd

Write `/etc/systemd/system/spo-serve.service`:

```ini
[Unit]
Description=spo peer mail
Wants=network-online.target
After=network-online.target

[Service]
Type=exec
# As root: ask an operator for the passphrase. It travels in a pipe to spo and is
# never in a file, an argument or the environment. spo itself runs as user spo.
ExecStart=/bin/bash -c 'exec 3< <(exec systemd-ask-password --timeout=0 "Passphrase of the spo workspace:"); exec setpriv --reuid=spo --regid=spo --init-groups /usr/local/bin/spo -C /var/lib/spo --passphrase-fd 3 serve'
# A restart could not open the workspace by itself.
Restart=no
LimitMEMLOCK=64M
LimitCORE=0
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

`ProtectHome` hides `/home`: keep the workspace outside it, or remove the line.

Then:

1. `sudo systemctl daemon-reload && sudo systemctl enable --now spo-serve`.
2. Answer the question, now and after each reboot: `sudo systemd-tty-ask-password-agent`.
3. Check it: `journalctl -u spo-serve` shows `Serving as "..."`.

A wrong answer ends the service, and it does not start again by itself (each new start needs you anyway). Read the reason in `journalctl -u spo-serve`, then `sudo systemctl start spo-serve` and answer again. After a reboot nobody can reach this device until you have answered; what peers send meanwhile waits in their outbox, or with a [holder](../reference/spo-cli.md#holder-peers).

Add `--own-snapshot FILE` after `serve` in online mode, or signing requests are refused when they arrive.

`systemctl stop` ends it cleanly. An exit status other than 0 after a stop means that the tunnel did not close or the link failed; the last line of the log says which.

### With a security key

For a workspace that opens with a security key, ask for its PIN in place of the passphrase, and touch the key when it blinks after you answer:

```ini
ExecStart=/bin/bash -c 'exec 3< <(exec systemd-ask-password --timeout=0 "PIN of the security key for spo:"); exec setpriv --reuid=spo --regid=spo --init-groups /usr/local/bin/spo -C /var/lib/spo --unlock fido2 --fido2-pin-fd 3 serve'
```

The key has to be in this machine, and the account `spo` needs access to its `/dev/hidraw` device (udev usually gives that to the user who is logged in at the machine only, so add a rule). With more than one key plugged in, name one with `--fido2-device`. The touch is asked for in the log. After the start you can take the key out: a running service does not ask again.

## Without systemd

Run it in a terminal that stays: `tmux new -s spo spo -C DIR serve`, type the passphrase, and detach. A workspace that opens with a security key or with a Vault or KMS slot is started the same way (`--unlock fido2`, `--unlock backend`).

## Read what arrived

On the same machine, while the service runs: `spo inbox`, `spo party review ID`, `spo party approve ID`, `spo message NAME TEXT`. Each asks for the passphrase itself, and what it queues goes out within seconds. With a workspace in a [bucket](./work-from-any-computer.md#with-a-session-open) this works from every computer.

`spo serve`, `spo session`, and the older `spo party serve` and `spo party connect` exclude each other: one of them runs per workspace. With a workspace in a bucket, one `spo serve` or `spo session` runs over all computers.
