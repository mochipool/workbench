# The ten journeys in the TUI: findings

The journeys of [ADR 0016](../explanation/adr/README.md) walked with the real binary in an 80 by 24 pseudo-terminal (2026-12-22), with a private relay and a stand-in for the chain. Each row was seen on the screen. No two real machines, no real bucket, no hardware key and no cold computer were used.

**Severity:** *blocker* stops the journey or exposes a secret; *major* sends the operator to a shell, loses their place or leaves them not knowing what happens next; *minor* is the rest.

## Fixed

| Id | Journey | Severity | What happened | Fix |
| --- | --- | --- | --- | --- |
| T-01 | 4 | blocker | The review and the approval opened at their end: `BEFORE YOU SIGN` had scrolled away. | Both are shown from the top; `yes` only after every row was on the screen. |
| T-02 | 4 | blocker | At 80 by 24 the approval was refused: "this request needs a terminal at least 33 rows tall". | The TUI says that it pages; the rows limit is for terminals that cannot. |
| T-03 | 1, 2, 4 | blocker | A form longer than the screen hid its fields, `[ Run ]` and the reason it did not run. A passphrase was typed into a field that shows what is typed. | The form scrolls to the cursor; the reason stays. |
| T-04 | 1, 2 | blocker | After a command opened from `/`, the search stayed. What was typed next, a passphrase included, appeared in clear in the search box. | Opening a command ends the search. |
| T-05 | 3, 9 | blocker | A session or command that failed before asking for the passphrase left the keys live: typing it opened screens, and its `s` stopped the session. | From the first key that means nothing there, only `enter` and `esc` are keys; `s` no longer acts on finished output. |
| T-06 | 3, 5 | major | No conversation: sent text could not be seen, and writing went through a generic form where `enter` "adds a value". | A conversation per peer, both ways, with delivery state and a line to write in. |
| T-07 | 1, 4, 7, 10 | major | Output named shell commands, with no way to act on them. | `n` lists them and opens their forms. |
| T-08 | 3, 4 | major | While a command ran or its output was shown, no list could be reached. | `1` to `5` lead there, `6` back. |
| T-09 | 4, 8 | major | A review opened from the inbox ignored the chain options the session was started with (`--own-snapshot`, genesis). | The session passes them on (they were collected and dropped). |
| T-10 | 1, 4 | major | A command's refusal was cut to one line. | Shown whole. |
| T-11 | 9 | major | `i` on a peer said "this line does not fit the command party show"; `h` asked, then looked nothing up. | They use the flags `party show` has. |
| T-12 | 1 | minor | `init` without `--network` was an error. | Asked, at a terminal. |
| T-13 | all | minor | Output wrapped inside words. | Breaks at spaces. |
| T-14 | 3 | minor | The same relay complaint filled the activity, under a status line that said `session ON`. | One line with a count, and `RELAY NOT REACHED`. |
| T-15 | all | minor | The header cut the mode at 80 columns; the key lines were cut; there was no list of keys; the selection was shown by reversed video only. | Shorter lines, `?`, a `>` marker. |
| T-16 | 2, 9, 10 | minor | The peers screen offered no card, no add, no proof request and no revoke. | `e`, `a`, `c`, `x`. |
| T-17 | all | minor | Lists stopped at 500 lines. | Up to 5000 with paging and a position, and a count of the rest. |
| T-18 | 8 | minor | The file picker started in the workspace, not in the directory already typed. | Starts in the typed one. |

## Minor items, closed or carried

| Id | Journey | What happened | State | Commit |
| --- | --- | --- | --- | --- |
| T-20 | 4 | A returned signature did not say what finishes the job | Closed: the inbox entry names the command | 03e0aec |
| T-21 | 9 | A wallet-proof question suggested no wallet | Closed: the bound wallet key is offered | 03e0aec |
| T-22 | 1 | An empty passphrase ended with `secret: buffer destroyed` | Closed: it says the answer was empty | 03e0aec |
| T-23 | 1, 10 | Long instructions were shown at their end | Closed: shown from the top | 03e0aec |
| T-24 | 8 | `inbox import` named the sender by fingerprint | Closed: the peer's name | 03e0aec |
| T-25 | 3 | Nothing removed an item from the outbox | Closed: `spo outbox remove`, `d` in the TUI | d7e9ede |
| T-26 | 7 | The `store attach` line is copied by hand | Carried: it goes to another computer | |

## Not walked by hand

Journey 6's `spo serve` under systemd, journey 7's `store move` and `store attach` (covered through the TUI's driver with a stand-in bucket), journey 8's snapshot and cold-key witness, and journey 10 from a second computer of one's own.
