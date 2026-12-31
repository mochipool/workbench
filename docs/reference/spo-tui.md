# spo TUI

The TUI is the place to work in: a full-screen terminal UI over the same commands as [the CLI](./spo-cli.md), in which a session with your peers can run in the background. The design is in [ADR 0009](../explanation/adr/0009-tui.md). Every command is the command line's, with its refusals, confirmations and audit records. A command added to the CLI appears in the TUI.

## Start

```
spo [-C DIR]
spo [-C DIR] [--accept-rollback] tui
```

`spo` alone opens the TUI when a person is at a terminal. In a script or a pipe, or with `TERM` unset or `dumb`, it prints its help and nothing else.

The global options apply to the whole session. `--passphrase-fd` is refused: the TUI asks for the passphrase when a command needs it. `spo tui` needs a terminal on standard input and output of at least 40 columns by 10 rows; a smaller terminal shows only a notice (keys still work, so a prompt can be cancelled with `ctrl+c`) until it is resized.

The header shows the workspace directory, the network and mode from `config.toml`, and whether the workspace is sealed. Nothing is opened to show it. The passphrase is asked for only when a command asks. The workspace is open only while that command runs, or while a [session](#session) runs or the lists are open. In a directory with no workspace the menu says so, and starts with `init` and `store attach`; `init` asks for the network and the mode it was not given.

In a narrow terminal the workspace path is shortened from the left, so that how the workspace is open stays readable. While a session runs or the lists are open, the header also shows whether the workspace is open for writing or read-only, and where it is. The line above the keys at the bottom shows whether a session runs, then how much waits for your decision, how much is unread and how many peers are online. It also says when the session cannot listen for your peers (`RELAY NOT REACHED`) and when a command runs, waits for an answer or has finished behind the screen you are on.

Every screen is drawn in the same frame: the header, a tab bar of the places (`1` Home; with a session `2` Inbox, `3` Outbox, `4` Peers, `5` Activity; `6` Run while a command runs or has finished) with what waits in each, the screen itself, the status line, and one line of the keys that work there. From 30 rows a rule sets the screen apart. The network is a badge in the header; `MAINNET` is in capitals and in the warning colour.

`?` opens the help on any screen where keys are not text: the keys of the screen you are on first, then those of every other screen. `up`, `down`, `PgUp` and `PgDn` scroll it; any other key closes it. The line of keys at the bottom and the help are drawn from the same table of keys, so what one says the other says. The line the cursor is on is marked (`>` without colour, a bar with it) as well as by its colour or reversed video: no state is told by colour alone.

### Look

The TUI has three themes: `dark`, `light` and `mono`, set by `[tui] theme` in [`config.toml`](./config-toml.md). With `auto`, the default, it asks the terminal its background colour once, when `spo tui` starts (no other command asks the terminal anything), and takes `light` for a light background and `dark` otherwise, also when the terminal does not answer. `NO_COLOR` set to anything makes it `mono`: no colour, only bold, faint and reverse video, the cursor marked with `>`. Colours are reduced to what the terminal shows (256 colours, 16, or none when the output is not a terminal); every text colour has a contrast of 4.5:1 or more on its background. The frames and marks are Unicode, or ASCII where the locale is not UTF-8 or `[tui] glyphs = "ascii"`. A spinner turns while a command or a session works; `[tui] motion = "off"` stills it.

Text that comes from outside (a peer's name and words, an inbox title, a field value, a command's output) is cleaned of control sequences before it is coloured. What a peer wrote is drawn in a colour of its own, behind a `|` bar on every row.

## Screens

**Home.** The home opens on a block headed `Needs attention`, above the contexts. It is drawn from what the open workspace says (the overview of [`spo status`](spo-cli.md#status)) and from the lists, and has one row for each thing that waits:

* each pool whose KES key is not ok, worst first, with a badge with its word: `EXPIRED`, `UNKNOWN`, `URGENT`, `SOON`. The row names the pool, the key and when it ends (`hurry: KES key 003 expires in 2 days (2026-12-25)`), and says `the stored date` when the date is the one `pool opcert issue` stored rather than one worked out from the genesis values; for an unknown key it says why;
* `WAITING`: the transactions that wait for confirmation, with the oldest;
* `TO DECIDE`: the decisions that wait in the inbox; `UNREAD`: the unread messages.

When nothing waits the block is one row, `[OK] Nothing needs attention.`. Without an open workspace it is one row, `[NOT OPEN] Open the workspace: s starts the session, or enter runs spo status`; `spo status` asks for the credential and shows the whole overview. When the overview was read more than ten minutes before, the heading says `as of HH:MM UTC`.

Each row is an entry: move to it and press `enter`. On a pool it opens the workflow that renews its KES keys; on the transactions the form of `spo tx settle`, which asks your chain provider only when you run it. Nothing of these runs until you run it. On the decisions or the mail it shows the inbox; on `OK` or `NOT OPEN` it runs `spo status`, which only reads. What arrives does not move the cursor off the row it is on. From 100 columns the pane beside the menu says the facts of the row (the key, the expiry, the days left, the command enter opens).

A pool whose KES key has expired or is urgent is also a badge in the status bar, next to the session's, on every screen: `KES URGENT: hurry`, `KES EXPIRED: old`.

**Contexts.** Under that block the home offers five contexts: `Set up a pool`, `Look after a pool`, `Money`, `Vote`, `Workspace and people`. Each opens on its workflows, for example `Register a new pool`, `Bring in a pool from its folders`, `Renew the KES keys` or `Change the pool's settings`. In a directory with no workspace the home shows only the ways to a workspace.

**Workflow.** A workflow opens the workspace, asks what it needs in plain words (amounts in ada, shares in percent) and runs its steps in order, showing how far it is. Before each step it checks what the workflow and the step need, and says in words what is missing. The workspace passphrase is asked once; the passphrase of the cold keys and the approval of a transaction are asked by each step that needs them. `enter` goes on, `e` changes the answers, `x` passes over a step that may be skipped, `a` accepts what a refusal asked you to take on, `esc` leaves. Started again, a workflow goes on where it stopped.

**Commands.** Every single command is found with `/`. With nothing typed the search lists them as a tree, grouped as in `spo --help`. Entries with `>` (`›` with Unicode glyphs) are groups; the line above the list shows the groups you are in. At 100 columns and more a pane beside the list says what the entry under the cursor is: the usage, the description and the flags of a command, those a run needs first (`Required flags`), or the commands of a group with their descriptions.

| Key | Action |
| --- | --- |
| `up` `down`, `k` `j` | Move. `PgUp`, `PgDn`, `g`, `G` jump. |
| `enter`, `right`, `l` | Open a group, or the form of a command. |
| `esc`, `left`, `h`, `backspace` | Up one level. |
| `1` to `5` | The home, the [inbox, outbox, peers and activity](#inbox-outbox-peers-activity). |
| `6` | Back to the command that runs or has just finished. |
| `?` | The keys. |
| `s` | Start or stop the [session](#session). |
| `o` | Open or close the lists without a connection. |
| `/`, `ctrl+k` | Search every command, workflow and list (below). |
| `q`, `ctrl+c` | Quit. |

**Search.** `/` or `ctrl+k` opens a box over the menu. Type part of a command: its letters in order are enough (`plr` finds `pool register`). A command named what you typed comes first, then those whose name starts with it, then those whose name holds the letters, then those whose description does; letters at the start of a word and letters together count more. The letters that matched are marked. `up` `down` choose, `enter` opens the result and ends the search, `esc` or `backspace` on an empty search closes it.

**Form.** Generated from the command's usage line and flags, and drawn as a panel titled with the command and its short text. The required arguments come first, each marked `* required`; the flags follow under a divider that counts them, `Optional (n)`. Flags show their default as a hint. The field with the cursor shows a cursor, its usage text, the flags it goes with or against, and `ctrl+o` when it takes a path. Under the panel, always in sight, is the command line the form stands for (a secret is never in it). `[ Run ]` says in words why it cannot run yet (`cannot run yet: 1 required field is empty`); after a run was refused, each required field that is still empty says `* required: empty`. Only what you change is passed.

```
╭─ spo pool register ────────────────────────────────────────────╮
│ Register                                                       │
│                                                                │
│   pool      quartz                                  * required │
│ > payer     apay_                                   * required │
│                                                                │
│   [ Run ]  enter or ctrl+r runs it                             │
╰────────────────────────────────────────────────────────────────╯
── Command ───────────────────────────────────────────────────────
$ spo pool register -- quartz apay
```

| Key | Action |
| --- | --- |
| `tab`, `down` / `shift+tab`, `up` | Next, previous field. |
| `space` | Switch a yes/no field. |
| `enter` | Next field. In a repeatable field it adds the value; `backspace` on an empty one removes the last. On `[ Run ]` it runs. |
| `ctrl+r` | Run. |
| `ctrl+u` | Clear the field. |
| `esc` | Back to the menu; secret fields are wiped. |

A form longer than the terminal scrolls to the field with the cursor and says how many rows are above and below; the reason a form does not run stays in sight. Opening a command from the search ends the search.

### Names, files and exclusions

These are driven by metadata on the commands (see [ADR 0009](../explanation/adr/0009-tui.md)), not by TUI code.

* **Name completion.** A field that names a workspace object (a wallet, pool, stake key, policy, asset, DRep, committee key, voting key, Calidus key or party) shows the matching names under it as a short list: the letters you typed are marked, the name `tab` stepped to is in brackets, at most five are shown and the rest counted (`+3 more`). `tab` completes to the common prefix, then steps through the candidates; with no candidate or an exact match it moves to the next field. Names only: no record content is read for this. The wallet proofs of a peer (`party show`, `party list`, `party challenge`, `party prove`, `party cosign`) are forms like every other command, and print the same words as the command line.
* **Sealed workspaces.** Listing names needs the workspace open. The TUI does not open it to draw a form: with a sealed workspace the field says `names are sealed`, and `ctrl+n` asks for the passphrase once, in a hidden modal, lists the names, closes the workspace and forgets the passphrase. The names stay in memory until a command is run (it may change them) or the TUI ends.
* **File picker.** `ctrl+o` on a field that takes a path opens a keyboard picker that starts in the directory already typed in the field, else in the workspace directory. It is a panel titled with what it chooses (`choose a file (.json)`), the directory as a breadcrumb (`/ › home › op › pools`), and each entry with its kind as a word: `up`, `dir`, `file`, `link`. `up` `down` `enter` move and open, `left` goes up, `.` (`ctrl+a` when typing a new file name) shows or hides hidden entries, `s` chooses the current directory when a directory is wanted, `esc` cancels. A field that takes a new file also takes a typed name. Where the command names an extension, other files are not listed. A symbolic link is listed with its target (`name -> target`); it is followed or chosen only on a second `enter`, after the target was shown. The picker lists names; it never opens or reads a file.
* **Exclusions.** Where a command declares flags mutually exclusive, required together, or one required (cobra's `MarkFlags...`), the form marks the flags: a field that conflicts with one already given is greyed (`not with --x`) and takes no input until the other is cleared, a flag that needs a partner says `needed with --x`, and `Run` is refused with the reason before the command starts. Cobra still validates when the command runs.

### Guided import

`workspace import` has a guided flow, opened with `ctrl+g` on its form. It builds the same request the command line builds; it holds no import logic (the screens show what the command's own `--dry-run --format json` prints). Each step starts with where it is, `Step 2 of 4: choose what to import`; the fourth step is the import itself, in the run view. Spec: [Xmulti](../../spec/extensions/Xmulti.md), IF-003.

1. **Folders.** `a` types a path, `o` or `ctrl+o` opens the picker (directories only; `s` chooses the folder shown), `d` removes the folder under the cursor, `+` and `-` set the depth (0 to 4), `enter` reads the folders. More than one folder can be added.
2. **Owners found**, per folder, with their kind and whether they would be imported or, on a row of its own, why not (`[-]` cannot be selected). Nothing is selected at first. `space` toggles, `a` selects every owner that can be imported, `n` none, `r` gives the owner another name, `enter` asks the command for the plan.
3. **Summary.** The owners with the name each is stored under, every change to a pool descriptor (pool, field, old to new), and, under the panel, the equivalent `spo workspace import ...` command line, broken only where the terminal ends. `enter` or `y` runs the import (disabled while the plan would fail), `m` asks for a path and has the command write the manifest of the choices to a new file, `esc` goes back. When two selected owners would be stored under one name the command refuses the selection and the flow asks for a new name for one of them.

The passphrase, and the password of upstream-encrypted keys, are asked in the same hidden modals as for any command (the passphrase once for the plan and again for the import: each is a separate command run). The two runs do not share an opened workspace: the TUI keeps neither the passphrase nor an open session between commands (the workspace is open only while a command runs), so reusing one would mean the TUI holding the passphrase or the session, which it does not do.

**Run.** The command's output streams into a scrolling pane under a head row: the state as a word (`running`, `asks`, `done`, `cancelled`, `failed · exit 1`), the command line after `$`, and which rows are on the screen (`[rows 23-41 of 41]`). Output that does not fit has a scroll bar beside it. Long lines break at spaces. A question of the command is drawn under the output, never over it (see [Prompts and secrets](#prompts-and-secrets)). When it returns, the pane shows `done` or the error in the danger tone, the whole message the CLI prints, every line of it; after a form, it says that `e` runs it again.

While a request under review was not all on the screen, a banner says how much was (`Read to the end before you can approve: 27 of 123 rows seen.`) and a thin bar under it shows the same; once every row was drawn, the banner says `Read to the end: all 123 rows were on the screen.` Neither the head, the banner, the bar nor the question counts as a row read.

| Key | While it runs | When it has finished |
| --- | --- | --- |
| `up` `down` `PgUp` `PgDn` | Scroll. | Scroll. |
| `1` to `5` | Go to the lists; the command goes on, `6` comes back. Not while it asks something. | Leave the output for the list. |
| `esc` | Cancel the command. | Back to where you came from. |
| `n` | | The [next steps](#next-steps) the output names. |
| `e` | | Back to the form with your values. |

A second command does not start while one runs. A command that fails may have been about to ask something, so what is typed then does nothing: from the first key that means nothing there, only `enter` and `esc` are keys. The same holds after a session that failed to start.

### Next steps

`spo` names what to do next: `Next: spo wallet new NAME --stake`, `finish it with spo pool register quartz apay`. `n`, on the activity list or on a finished command, lists those commands, each with what it does (the short text of the command), the first under the cursor; `enter` opens the form of one, filled with the names the text gives. Words in capitals are left for you. Nothing runs before you run it. The list is closed: no command that signs on its own, sends money or removes something is offered, and no line that shows a peer's words is read.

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

| `[tui]` in [`config.toml`](./config-toml.md) | Effect |
| --- | --- |
| `idle_lock = 15` | Minutes without a key press. `0` turns the idle lock off; the TUI warns when it opens. `ctrl+l` still locks. |
| `locked_session = "stop"` (default) | Locking ends the session and the lists, so no open keys and no live link stay behind an unattended screen. Nothing is lost: what your peers send waits with them until your next session, which you start with `s`. |
| `locked_session = "keep"` | The session keeps running behind the lock: it receives, and delivers what you had queued. Choose it on a computer only you can reach, where being reachable matters more. |

The lock protects a screen and a keyboard. It does not protect against a program that can read the memory of your processes. A workspace in the upstream layout has no credential and is not locked.

## Inbox, outbox, peers, activity

`up` and `down` move, `PgUp` `PgDn` `home` `end` jump, `enter` opens, `esc` goes back. The title says where the cursor is (`Inbox  3 of 640`), and a scroll bar stands beside the rows when they do not fit. A list carries at most 5000 lines and says how many more there are. The lists refresh by themselves and only read: a refresh marks nothing as read and asks no provider for anything.

The lists are columns under a heading row. The state of a line is a badge with its word, never a colour alone: `! TO DECIDE` and `* UNREAD` in the inbox, with the marks the tab counts with; `DELIVERED`, `WAITING`, `HELD`, `SENT`, `EXPIRED`, `REFUSED`, `WITHDRAWN` or `IN A FILE` in the outbox; `ONLINE` or `offline` for a peer. From 100 columns the list is on the left and a preview of the line under the cursor on the right: a message with its conversation, a peer with what is known of it and the conversation, an item of the outbox with its status and its times, a signing request with its facts. The preview changes nothing: it marks nothing read and opens no review; that is what `enter` does. Below 100 columns the facts of the line are under the list. An empty list says what would fill it and the key that gets there, such as `No mail. Start the session (s) to receive what your peers sent.`

| Screen | Shows | Keys |
| --- | --- | --- |
| `2` Inbox | What waits for your decision, then what is unread, then the rest. | `enter` opens the conversation for a message, the review for a signing request, else the entry. `r` writes to the sender. `d` opens the form that deletes the entry. |
| `3` Outbox | Each item with its [status](../../spec/extensions/Xmail.md) and the time it has left. | `enter` shows it. `t` opens the form that sends it again. There is no command that takes an item out of the outbox; it expires. |
| `4` Peers | Online or last seen, wallet proof and wallet type, and for a peer that cannot be reached what to do about it. The ADA Handle appears only after you looked it up. | `enter` or `m` opens the conversation. `i` shows the party. `c` asks for a wallet proof. `x` revokes. `v` shows their card, with `cards = "on"`. `e` writes your link card, `a` adds a peer from theirs. `h` looks up the ADA Handle, after a question: it tells the chain provider the peer's address. |
| `5` Activity | What the session did (UTC), at most 500 lines, a repeated complaint once with its count. Never the text of a message. | `enter` answers a question of the session. `n` lists the next steps. `ctrl+c` stops a session that is starting. |

### Conversation

One peer, both directions, oldest first. Each thing has a label, the peer's name or `you`, with its time; what you sent is set in further than what the peer sent, so the two sides differ by place as well as by name. Every row of a text stands behind a `|` bar, so that it cannot look like a line of the program, and a long one wraps under its own bar. What you sent carries its state: `[waiting]`, `[held]`, `[delivered]`, `[expired]`, `[declined]`, `[withdrawn]`, `[in a file]` or `[sent, not acknowledged]`, and until it is delivered a sentence that says why. What is new from the peer has a `NEW` badge.

```
Conversation with bob · ONLINE
        you · 2026-12-22 10:47 [delivered]
        - signing request

        you · 2026-12-22 10:47 [delivered]
        | please look at the request

  bob · 2026-12-22 10:49
  - signature: the signature is in place

        you · 2026-12-22 10:49 [waiting]
        | thanks, submitting it now
          waiting: bob is online and it is sent next
── write to bob · enter sends · esc keeps the line ──────────────
> _
```

Type a line and press `enter`: it runs `spo message`. `up` `down` `PgUp` `PgDn` read further back, `esc` goes back and keeps the unsent line. Opening a conversation marks what is unread from that peer as read. What arrives does not move the line you are typing. The text of messages sent by an earlier version was not kept and is shown as such. At most the newest 500 lines are shown.

### Reviewing a request

`enter` on a signing request runs `party review` and shows it from the top, where `BEFORE YOU SIGN` and the `!!` lines are. `a` runs `party approve` for that request, `r` opens the form of `party refuse`, which asks for a reason. The approval shows the review again, from its top, and takes `yes` only after every row has been on the screen: page down to the question. Then it asks for the passphrase or the authenticator, and that prompt is the approval. So a small terminal can approve: 80 by 24 is enough. What arrives meanwhile changes only the lists and the status line.

```
[asks] $ spo party approve -- 10ef4e29...                    [rows 1-14 of 107]
▲ Read to the end before you can approve: 14 of 107 rows seen. pgdn reads on.
━━━━━━━━─────────────────────────────────────────────────── 14 of 107 rows seen
BEFORE YOU SIGN                                                               ┃
...                                                                           │
── Question from the command ───────────────────────── [MAINNET: real funds] ──
NET 0.000000 ADA leaves you; request 10ef4e29 body 8dca14ef. Sign this
transaction? [y/N]
> y_                                                  enter answer · esc cancel
```

The first row says how the run stands (`asks`), the command line, and which rows are in view. The banner and the bar under it say how much of the review was on the screen; they turn to "all 107 rows were on the screen. You can answer." at the end. An answer given before that is not passed on: the screen says how many rows are still below. The question's title carries the network, on mainnet with the words `real funds`.

## Prompts and secrets

* A passphrase or confirmation the command asks for appears under the output, below a rule titled `Question from the command`, with the command's own text, for example `Passphrase: ` or `Sign and submit this transaction? [y/N] `, broken into as many rows as it needs and never cut. A question that signs or approves names the network on its rule: `MAINNET: real funds` on mainnet, the network's name on any other. For a secret the rule says `Secret · hidden: not shown, not even its length`, and what you type shows as the same six dots whatever its length (in a form's secret field too). `enter` answers. A confirmation's default is the command's: an empty answer is its default (no).
* `esc` or `ctrl+c` at a prompt cancels the command, with the same effect as the CLI's cancel. While a command runs, they cancel it too; a second `ctrl+c` quits.
* Options that name a file descriptor of a secret (`--password-fd`, `--mnemonic-in-fd`, `--token-fd`, `--message-passphrase-fd`, `--protection-key-fd`, `--new-passphrase-fd`, `--recovery-key-in-fd`) appear as masked fields. A value you type is sent to the command on a private pipe and wiped; leave it empty and the command asks itself. You never type a descriptor number.
* Options that write a secret to a descriptor (`--recovery-key-fd`) are not offered. The command shows the secret once instead, and the output is cleared from the screen's memory when you leave it. The pane says so while it is shown.
* The TUI uses the alternate screen: nothing of it stays in the terminal's scrollback. It turns on neither mouse reporting nor a debug log, and restores the terminal on exit and on a crash. Pasted text goes into the field like typed text.
* Everything drawn is stripped of terminal control sequences, carriage returns, bidirectional controls and invisible characters, so a peer name or on-chain text cannot move the cursor, restyle the screen or reorder text.

## What it deliberately does not do

* It has no workflow of its own and no command the CLI lacks.
* It does not open the workspace to draw a screen. Without a session it keeps nothing between commands.
* It runs one command at a time in the foreground, beside the session.
* It does not offer file-descriptor options as numbers, and does not read the passphrase from `--passphrase-fd`.
* It keeps no cache beyond the session's name list (see above), and nothing of it is written anywhere.
* It has no mouse support and no clipboard: nothing on the screen or typed into it is handed to another program. Its only settings are `[tui]` of `config.toml`.
