# spo TUI

The TUI is the place to work in: a full-screen terminal UI over the same commands as [the CLI](./spo-cli.md), in which a session with your peers can run in the background. The design is in [ADR 0009](../explanation/adr/0009-tui.md). Every command is the command line's, with its refusals, confirmations and audit records. A command added to the CLI appears in the TUI.

## Start

```
spo [-C DIR]
spo [-C DIR] [--accept-rollback] tui
```

`spo` alone opens the TUI when a person is at a terminal. In a script or a pipe, or with `TERM` unset or `dumb`, it prints its help and nothing else.

The global options apply to the whole session. `--passphrase-fd` is refused: the TUI asks for the passphrase when a command needs it. `spo tui` needs a terminal on standard input and output of at least 40 columns by 10 rows; a smaller terminal shows only a notice (keys still work, so a prompt can be cancelled with `ctrl+c`) until it is resized.

The header shows the workspace directory, the network and mode from `spo.toml`, and whether the workspace is sealed. Nothing is opened to show it. The passphrase is asked for only when a command asks. The workspace is open only while that command runs, or while a [session](#session) runs or the lists are open. In a directory with no workspace the menu says so, and starts with `init` and `store attach`.

In a narrow terminal the workspace path is shortened from the left, so that how the workspace is open stays readable. While a session runs or the lists are open, the header also shows whether the workspace is open for writing or read-only, and where it is. The line above the keys at the bottom shows whether a session runs, how many peers are online, and how much is unread or waits for your decision.

## Screens

**Menu.** The commands, grouped as in `spo --help`. Entries with `>` are groups.

| Key | Action |
| --- | --- |
| `up` `down`, `k` `j` | Move. `PgUp`, `PgDn`, `g`, `G` jump. |
| `enter`, `right`, `l` | Open a group, or the form of a command. |
| `esc`, `left`, `h`, `backspace` | Up one level. |
| `1` to `5` | The commands, the [inbox, outbox, peers and activity](#inbox-outbox-peers-activity). |
| `s` | Start or stop the [session](#session). |
| `o` | Open or close the lists without a connection. |
| `/` | Search every command and list by name and description. `esc` ends it. |
| `q`, `ctrl+c` | Quit. |

**Form.** Generated from the command's usage line and flags. Required arguments are marked; flags show their default as a hint and their usage text when focused. The command line the form stands for is shown under it. Only what you change is passed.

| Key | Action |
| --- | --- |
| `tab`, `down` / `shift+tab`, `up` | Next, previous field. |
| `space` | Switch a yes/no field. |
| `enter` | Next field. In a repeatable field it adds the value; `backspace` on an empty one removes the last. On `[ Run ]` it runs. |
| `ctrl+r` | Run. |
| `ctrl+u` | Clear the field. |
| `esc` | Back to the menu; secret fields are wiped. |

### Names, files and exclusions

These are driven by metadata on the commands (see [ADR 0009](../explanation/adr/0009-tui.md)), not by TUI code.

* **Name completion.** A field that names a workspace object (a wallet, pool, stake key, policy, asset, DRep, committee key, voting key, Calidus key or party) shows the matching names under it. `tab` completes to the common prefix, then steps through the candidates; with no candidate or an exact match it moves to the next field. Names only: no record content is read for this. The wallet proofs of a peer (`party show`, `party list`, `party challenge`, `party prove`, `party cosign`) are forms like every other command, and print the same words as the command line.
* **Sealed workspaces.** Listing names needs the workspace open. The TUI does not open it to draw a form: with a sealed workspace the field says `names are sealed`, and `ctrl+n` asks for the passphrase once, in a hidden modal, lists the names, closes the workspace and forgets the passphrase. The names stay in memory until a command is run (it may change them) or the TUI ends.
* **File picker.** `ctrl+o` on a field that takes a path opens a keyboard picker that starts in the workspace directory. `up` `down` `enter` move and open, `left` goes up, `.` (`ctrl+a` when typing a new file name) shows or hides hidden entries, `s` chooses the current directory when a directory is wanted, `esc` cancels. A field that takes a new file also takes a typed name. Where the command names an extension, other files are not listed. A symbolic link is listed with its target (`name -> target`); it is followed or chosen only on a second `enter`, after the target was shown. The picker lists names; it never opens or reads a file.
* **Exclusions.** Where a command declares flags mutually exclusive, required together, or one required (cobra's `MarkFlags...`), the form marks the flags: a field that conflicts with one already given is greyed (`not with --x`) and takes no input until the other is cleared, a flag that needs a partner says `needed with --x`, and `Run` is refused with the reason before the command starts. Cobra still validates when the command runs.

### Guided import

`workspace import` has a guided flow, opened with `ctrl+g` on its form. It builds the same request the command line builds; it holds no import logic (the screens show what the command's own `--dry-run --format json` prints). Spec: [Xmulti](../../spec/extensions/Xmulti.md), IF-003.

1. **Folders.** `a` types a path, `o` or `ctrl+o` opens the picker (directories only; `s` chooses the folder shown), `d` removes the folder under the cursor, `+` and `-` set the depth (0 to 4), `enter` reads the folders. More than one folder can be added.
2. **Owners found**, per folder, with their kind and whether they would be imported or why not (`[-]` cannot be selected). Nothing is selected at first. `space` toggles, `a` selects every owner that can be imported, `n` none, `r` gives the owner another name, `enter` asks the command for the plan.
3. **Summary.** The owners with the name each is stored under, every change to a pool descriptor (pool, field, old to new), and the equivalent `spo workspace import ...` command line. `enter` or `y` runs the import (disabled while the plan would fail), `m` asks for a path and has the command write the manifest of the choices to a new file, `esc` goes back. When two selected owners would be stored under one name the command refuses the selection and the flow asks for a new name for one of them.

The passphrase, and the password of upstream-encrypted keys, are asked in the same hidden modals as for any command (the passphrase once for the plan and again for the import: each is a separate command run). The two runs do not share an opened workspace: the TUI keeps neither the passphrase nor an open session between commands (the workspace is open only while a command runs), so reusing one would mean the TUI holding the passphrase or the session, which it does not do.

**Run.** The command's output streams into a scrolling pane, with its questions answered in a modal. When it returns, the pane shows `done` or `spo: <error>`, exactly the message the CLI prints. `esc` goes back to the menu, `e` back to the form with your values, `up` `down` `PgUp` `PgDn` scroll, `q` quits.

## Session

`s`, or *Start the session* in the menu, runs [`spo session`](./spo-cli.md#mail-session-inbox-outbox-messages) in the background of the TUI. It asks for the passphrase or the authenticator on the activity screen. When it is up the status line says `session ON`, and you go on working. `s` again stops it after a yes. To start it with an option, open `session` in the menu.

Only one program can run the link of a workspace. If `spo session` or `spo serve` already runs elsewhere, the TUI says so and opens the lists without a second link; what you queue is sent by the other program. `o` opens the same lists with no link at all. For a workspace in a bucket the lists are read-only.

**Commands beside a session.** Every form still works, one command at a time. They use the workspace that the session holds; it is not opened twice.

| Command | Beside a session |
| --- | --- |
| Reading and answering mail: `inbox`, `outbox`, `message`, `party list`, `show`, `events`, `requests`, `review`, `refuse`, `rotation list` | Asks for no passphrase again. |
| `party approve` | Shows the review, asks yes or no, then asks for the passphrase or the authenticator. |
| What replaces the workspace file, its keys or its place, or runs a link: `init`, `store move`, `store verify`, `store restore`, `workspace rotate`, `party rotate`, `serve` and the like | Refused before it asks anything. Stop the session first. |
| Everything else | Asks for the passphrase or the authenticator, as it does alone. |

Quitting asks first, then stops the session and waits up to 20 seconds for the connection and the workspace to close.

## Screen lock

The screen locks after 15 minutes without a key press, and at once with `ctrl+l` from any screen or question. The idle time is wall-clock time, so a computer that slept is locked when it wakes; the first key after the idle time only locks.

The locked screen shows nothing of the workspace: no name, path, list, activity, output, form or question. No key and no paste reaches anything, so nothing can be read, sent, approved, refused or run. `enter` asks for the workspace's credential (the passphrase, or what `--unlock` says); after a wrong one the next attempt waits a little longer each time, at most 5 seconds. `esc` gives an attempt up, `q` or `ctrl+c` quits.

What was typed into a secret field or a question and not yet given to the command is dropped. A command that was running stays as it was, hidden, until you unlock.

| `[tui]` in [`spo.toml`](./spo-toml.md) | Effect |
| --- | --- |
| `idle_lock = 15` | Minutes without a key press. `0` turns the idle lock off; the TUI warns when it opens. `ctrl+l` still locks. |
| `locked_session = "stop"` (default) | Locking ends the session and the lists, so no open keys and no live link stay behind an unattended screen. Nothing is lost: what your peers send waits with them until your next session, which you start with `s`. |
| `locked_session = "keep"` | The session keeps running behind the lock: it receives, and delivers what you had queued. Choose it on a computer only you can reach, where being reachable matters more. |

The lock protects a screen and a keyboard. It does not protect against a program that can read the memory of your processes. A workspace in the upstream layout has no credential and is not locked.

## Inbox, outbox, peers, activity

`up` and `down` move, `enter` opens, `esc` goes back. The lists refresh by themselves and only read: opening one marks nothing as read and asks no provider for anything.

| Screen | Shows | Keys |
| --- | --- | --- |
| `2` Inbox | What waits for your decision, then what is unread, then the rest. | `enter` opens an entry, or the review of a signing request. `r` writes to the sender. `d` opens the form that deletes the entry. |
| `3` Outbox | Each item with its [status](../../spec/extensions/Xmail.md) and the time it has left. | `enter` shows it. `t` opens the form that sends it again. |
| `4` Peers | Online or last seen, wallet proof, wallet type. | `enter` shows the party. `m` writes a message. `h` looks up the ada handle, after a question: it tells the chain provider the peer's address. |
| `5` Activity | What the session did (UTC), at most 500 lines. Never the text of a message. | `enter` answers a question of the session. `ctrl+c` stops one that is starting. |

**Approve from the inbox.** `enter` on a signing request shows its full review. There, `a` runs `party approve` for that request and `r` opens the form of `party refuse`, which asks for a reason. The approval shows the review again and asks. What arrives meanwhile changes only the lists and the status line: it never takes the focus or changes the request you are deciding on.

## Prompts and secrets

* A passphrase or confirmation the command asks for appears in a modal with the command's own text, for example `Passphrase: ` or `Sign and submit this transaction? [y/N] `. Typing is hidden for a secret. `enter` answers. A confirmation's default is the command's: an empty answer is its default (no).
* `esc` or `ctrl+c` at a prompt cancels the command, with the same effect as the CLI's cancel. While a command runs, they cancel it too; a second `ctrl+c` quits.
* Options that name a file descriptor of a secret (`--password-fd`, `--mnemonic-in-fd`, `--token-fd`, `--message-passphrase-fd`, `--protection-key-fd`, `--new-passphrase-fd`, `--recovery-key-in-fd`) appear as masked fields. A value you type is sent to the command on a private pipe and wiped; leave it empty and the command asks itself. You never type a descriptor number.
* Options that write a secret to a descriptor (`--recovery-key-fd`) are not offered. The command shows the secret once instead, and the output is cleared from the screen's memory when you leave it. The pane says so while it is shown.
* The TUI uses the alternate screen: nothing of it stays in the terminal's scrollback. It turns on neither mouse reporting nor a debug log, and restores the terminal on exit and on a crash. Pasted text goes into the field like typed text.
* Everything drawn is stripped of terminal control sequences, carriage returns, bidirectional controls and invisible characters, so a peer name or on-chain text cannot move the cursor, restyle the screen or reorder text.

## What it deliberately does not do

* It has no workflow of its own and no command the CLI lacks.
* It does not open the workspace to draw a screen. Without a session it keeps nothing between commands.
* It runs one command at a time in the foreground, beside the session. While a command runs you see its output, not the lists.
* It does not offer file-descriptor options as numbers, and does not read the passphrase from `--passphrase-fd`.
* It keeps no cache beyond the session's name list (see above), and nothing of it is written anywhere.
* It has no mouse support and no themes. Its only settings are `[tui]` of `spo.toml`.
