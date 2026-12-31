# Run as a service

Keep a device reachable, so that peers can deliver to it while you are away: `spo serve` is `spo session` without anybody at the keyboard. This page runs it under systemd, in tmux or under launchd.

## What it can and cannot do

| It does | It never does |
| --- | --- |
| Receive envelopes of enrolled peers into the sealed inbox, and acknowledge them | Approve or sign anything |
| Refuse what fails a check (unknown or revoked sender, a request outside its scope, a cold key) | Send anything that you did not queue, except the refusal of a request that fails a check and the notice that a collection of yours has ended |
| Deliver what waits in the outbox when a peer comes online | Print the text of a message: its output usually lands in a log |
| Hold sealed mail between two peers, only if you ran `spo party hold offer` for them ([Holder peers](../reference/spo-cli.md#holder-peers)) | Read what it holds |
| Say in its log who came, what arrived and what expired | Open the workspace without you |

**There is no unattended unlock.** After each start the service waits until an operator gives the passphrase (or the PIN and a touch of a security key), and there is no option that reads it from a file, because a passphrase beside the workspace protects nothing. While the service runs, the opened workspace is in its memory: whoever controls the machine then can read what the workspace holds. Use a machine that you trust as much as the one you sign on, or a workspace that has no pool or wallet keys and only passes messages.

## Before you begin

* Peers are enrolled and link cards are exchanged: [Collaborate with a peer](./collaborate-with-a-peer.md).
* `spo session` works on this machine.
* `spo` is installed at `/usr/local/bin/spo`: [Install spo](./install-spo.md).
* The workspace belongs to an account of its own (`spo` below), in `/var/lib/spo`.

## Two honest ways to run it

Every start needs a person. Choose who is asked:

| Way | You start it | It asks | After a reboot |
| --- | --- | --- | --- |
| [systemd](#with-systemd) | at boot, by systemd | through `systemd-ask-password`, answered at a terminal of the machine | the unit waits for your answer |
| [tmux](#inside-tmux) | by hand | in the terminal you start it in | nothing runs until you log in and start it |

## While it waits for you, and while it is down

Nothing is received. A peer's `spo` keeps each item in its own outbox and delivers it when your device comes online while their `spo session` or `spo serve` runs, so nothing is lost by a short wait. An item does not wait for ever: a signing request at most 7 days, and never past its transaction's own end; anything else at most 30 days. Then it expires at the sender, is not sent any more, and the sender's `spo outbox` says so. A [holder peer](../reference/spo-cli.md#holder-peers), if you all set one up, takes the item while you are away and hands it over later; it expires at the same time.

`systemctl` shows a unit that waits for the passphrase as `activating` or `active`, and it has not logged `Serving as` yet. Watch for that line, not for the unit state.

## Check before you are asked

```sh
spo -C /var/lib/spo serve --check
```

It reads `config.toml`, checks what the mode needs and that the workspace is where the settings say (for a bucket, one request to it), and exits. It unlocks nothing and serves nothing, so it cannot tell whether the passphrase is right or whether this device has a tailcat node key (`spo party show` does). Give it the same chain flags as `serve`.

## With systemd

> **Not run on a host.** The unit passes `systemd-analyze verify` and scores 1.8 ("OK") in `systemd-analyze security --offline=true` (systemd 255). It has never been started by systemd, so a restriction may turn out to be too tight (issue #44).

The files are [`tools/systemd/spo-serve.service`](../../tools/systemd/spo-serve.service) and [`tools/systemd/spo.sysusers.conf`](../../tools/systemd/spo.sysusers.conf).

1. Make the account and its directory, and put the workspace there:

   ```sh
   sudo install -m644 tools/systemd/spo.sysusers.conf /etc/sysusers.d/spo.conf
   sudo systemd-sysusers
   sudo install -d -m700 -o spo -g spo /var/lib/spo
   ```

   Create or move the workspace as that account, so that `HOME` and the file owner are the service's: `sudo -u spo env HOME=/var/lib/spo spo -C /var/lib/spo ...`.

2. Install the unit. A release binary needs nothing else, except for a workspace that a security key unlocks: that needs a [tool manifest](./install-spo.md#the-external-tools), so uncomment `SPO_TOOLCHAIN` in the unit.

   ```sh
   sudo install -m644 tools/systemd/spo-serve.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now spo-serve
   ```

3. Answer the question, now and after each reboot: `sudo systemd-tty-ask-password-agent`.
4. Check it: `journalctl -u spo-serve` shows `Serving as "..."`.

Add `--own-snapshot FILE` after `serve` in online mode, or signing requests are refused when they arrive. The file must be readable by `spo` and outside `/home`.

The unit runs `spo` as `spo` with no capability, a read-only file system except its state directory, no devices, no `/home`, a system call filter and no writable executable memory. One shell runs as root for as long as it takes to ask for the passphrase and then becomes `spo`; `CAP_SETUID` and `CAP_SETGID` are there for that step. For a security key the unit needs [two changes](#with-a-security-key).

A wrong answer ends the service, and it does not start again by itself (each new start needs you anyway). Read the reason in `journalctl -u spo-serve`, then `sudo systemctl start spo-serve` and answer again.

`systemctl stop` ends it cleanly. An exit status other than 0 after a stop means that the tunnel did not close or the link failed; the last line of the log says which.

### With a security key

For a workspace that opens with a security key, the unit asks for its PIN in place of the passphrase and may use devices. Make a drop-in with `sudo systemctl edit spo-serve`:

```ini
[Service]
PrivateDevices=no
ExecStart=
ExecStart=!/bin/bash -c 'exec 3< <(exec systemd-ask-password --timeout=0 "PIN of the security key for spo:"); exec setpriv --reuid=spo --regid=spo --init-groups --inh-caps=-all /usr/local/bin/spo -C /var/lib/spo --unlock fido2 --fido2-pin-fd 3 serve'
```

Answer with the PIN and touch the key when it blinks; the log asks for the touch. The key has to be in this machine, and the account `spo` needs access to its `/dev/hidraw` device (udev usually gives that to the user who is logged in at the machine only, so add a rule for a group of `spo`). `spo` reaches the key through the libfido2 tools, so a release binary needs its tool manifest here. With more than one key plugged in, name one with `--fido2-device`. After the start you can take the key out: a running service does not ask again.

## Inside tmux

```sh
tmux new -s spo spo -C DIR serve
```

Type the passphrase and detach (`Ctrl-b d`). `tmux attach -t spo` shows the log, which is kept nowhere else. A workspace that opens with a security key or with a Vault or KMS slot is started the same way (`--unlock fido2`, `--unlock backend`). Nothing hardens this process beyond what `spo` does itself (no core dumps, locked memory).

## On macOS, with launchd

> **Not tested.** The file has never run on a Mac.

[`tools/launchd/spo-serve.plist`](../../tools/launchd/spo-serve.plist) is a LaunchAgent: it starts when you log in, runs `serve --check` and then shows a dialog that asks for the passphrase. Replace `YOU`, adjust the paths (`spo` at `/usr/local/bin/spo`, the workspace at `~/spo`), copy it to `~/Library/LaunchAgents/org.spo.serve.plist` and run `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.spo.serve.plist`. It cannot start before somebody logs in. tmux works on macOS too.

## Without a public relay

`spo serve` keeps *your device* reachable. The packets of two devices that find no direct way still pass a relay, by default a public one. To run that yourselves too, with the same binary, see [Run a private relay](./run-a-private-relay.md).

## Read what arrived

On the same machine, while the service runs: `spo inbox`, `spo party review ID`, `spo party approve ID`, `spo message NAME TEXT`. Each asks for the passphrase itself, and what it queues goes out within seconds. With a workspace in a [bucket](./work-from-any-computer.md#with-a-session-open) this works from every computer.

`spo serve`, `spo session`, and the older `spo party serve` and `spo party connect` exclude each other: one of them runs per workspace. With a workspace in a bucket, one `spo serve` or `spo session` runs over all computers.
