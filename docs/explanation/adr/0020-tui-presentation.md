# ADR 0020: The presentation of the TUI

Status: accepted, 2026-12-22. Amends [ADR 0009](./0009-tui.md) where it says the TUI uses no part of `bubbles`; everything else in ADR 0009 holds. Requirements: SPO-Xmail-IF-700 to IF-710, IF-720 to IF-726, SEC-700 to SEC-707 and SEC-720 to SEC-722 in [`spec/extensions/Xmail.md`](../../../spec/extensions/Xmail.md).

## Context

ADR 0009 made the TUI a second driver of the command tree: a menu, forms and runs generated from cobra metadata, with no workflow of its own. It drew in bold, faint and reverse video only. Its keys were written three times: once in each handler, once in a help line per view, and once in a help text. They drifted apart. Findings T-03 and T-04 of the [journey review](../../development/tui-journey-findings.md) were keys that one place took and another did not mention.

The owner asked for a TUI with an exceptional experience, built on the charm suite. Four concrete wants are the design goals: a workspace on mainnet that looks different from one on a test network, a search that finds `pool register` from `preg`, a menu that says what a command does before it is opened, and a screen that can be read on a light terminal.

The TUI handles secrets and signing approvals, and it shows text that peers wrote. So the look must not weaken what ADR 0009 and the security reviews hold:

* What comes from outside is cleaned before it is drawn (SPO-Xmail-SEC-013).
* A review of a signing request counts only the rows that were on the screen (SEC-015).
* A typed secret is never drawn or kept.
* Only `spo tui` touches the terminal; `spo version` must not hang under `script(1)` (ADR 0009, alternative 7).

## Decision

1. **Two packages draw; the TUI composes.** `adapters/tui/theme` holds the semantic tokens and the palettes. `adapters/tui/ui` holds pure functions over the theme: the frame, the tabs, badges, banners, rows, panels, a dialog over dimmed content, the scroll position, the line of keys, and width-correct truncation and wrapping. Both import only lipgloss, x/ansi, colorprofile and the standard library. Neither holds state or sees a key. *Why:* the screens that phase 2 restyles need one small API, and a pure function of (theme, text, width) is tested without a program.

2. **Semantic tokens and three themes: dark, light and mono.** A screen asks for `Muted`, `Warn` or `Peer`, never for a colour. Every text token has a contrast of at least 4.5:1 on the backgrounds of its theme, the selection included; a test measures this (WCAG AA). Mono uses no colour, only bold, faint and reverse video, and keeps the `>` mark. The TUI built without settings is mono, so the tests of the screens read as before. *Why:* one table to review for contrast, and a terminal or a person without colour loses nothing.

3. **The theme is chosen once, when the TUI starts.** `NO_COLOR` makes it mono. Otherwise `[tui] theme` names it. `auto`, the default, asks the terminal its background colour with `tea.RequestBackgroundColor` from the model's `Init`: never from an `init` and never for another command. Without an answer it stays dark. Colours are reduced by bubbletea's renderer to the profile `colorprofile` detects; with no colour (`Ascii`, `NoTTY`) the theme becomes mono. *Why:* the v1 problem was a query from `init`. Here the query belongs to the one command that owns the terminal, and a test sees that `spo version` and a CLI command send no query.

4. **Glyphs and motion are settings too.** `[tui] glyphs` is `auto` (ASCII when the locale is not UTF-8), `unicode` or `ascii`. `[tui] motion = "off"` replaces the spinner with a still mark. The spinner ticks only while a command or a session works. *Why:* a console over a serial line, or a screen reader, should not get box drawing or a redraw ten times a second.

5. **One frame.** Every screen but the lock and the small-terminal notice has a header, a tab bar, the body, a status line and a line of keys. Below 30 rows the frame takes four rows; from 30 rows, two rules more. `bodyHeight` and the size a command's terminal reports both come from `ui.BodyRows`. *Why:* the review gate (T-01, T-02) counts rows of the body, so the body size has one source, and it is the old one below 30 rows.

6. **The keys are defined once, with `bubbles/key`.** `keymap.go` holds a binding for every key of every screen and the help items of each screen. Handlers match keys with `k.is(binding)`. The line of keys and the `?` help are drawn from the same items. `helpText` and the help strings of the views are gone. A test parses the package: it fails when a handler matches a binding that the help of its screen does not list, and when a handler compares a key with a literal. *Why:* T-03 and T-04 were exactly this drift.

7. **The search is our own scorer.** It is a subsequence match over the command path and its short text, with bonuses for word starts and runs and a cost for gaps. Ties are broken by tiers: a command named what was typed, then a prefix, then a match in the name, then one only in the description (and that one only with few runs). The matched letters are marked. Opening a result ends the search (T-04 stays fixed). *Why:* ranking by name first is a rule of this tool (`session` must come before a command that mentions sessions), and the scorer is 120 lines that a test reads.

8. **The network is a badge; the lock shows nothing.** The header names the network with its word; mainnet is in capitals and the warning tone. The locked screen is a panel on an empty screen: no path, no badge, no counts. *Why:* the badge is there to stop a mainnet mistake. A locked screen must not tell a passer-by which pool this is.

9. **Styles go on clean text only, and peers have their own tone.** Every outside text is cleaned (`Clean`, `CleanLine`) and then styled; a test feeds escape, C1, bidi and OSC 8 text through a peer's name, an inbox title, a field value and a command's output in every theme. Peer text keeps its `|` bar and its set-in rows, and with colour it is drawn in the `Peer` token. *Why:* colour must not become a way for a peer to look like the program.

10. **Overlays are drawn over nothing that counts.** The palette is drawn over the dimmed menu. The help and the questions are drawn alone on the body. *Why:* drawing a review behind the help would mark its rows as read while they are covered.

11. **The charm modules are confined and listed.** Archtests check four things: charm modules are imported only under `adapters/tui`; only bubbletea, lipgloss, `bubbles/key`, `bubbles/spinner`, x/ansi and colorprofile are imported, and the theme and ui packages import none of bubbletea or bubbles; no clipboard package (`github.com/atotto/clipboard`) and none of the refused components is in the closure of `./cmd/spo`. Each rule has a check that it bites.

12. **The home is a block of menu entries above the commands.** At the root, `Needs attention` lists what the glance of the open workspace (`uidesk.Glance`, the overview of `spo status`) and the counts of the lists say waits: the pools whose KES key is not ok, worst first, the transactions that wait for confirmation, the decisions and the unread mail; or one row that nothing does, or one that says how to open the workspace. Each row is an entry of the menu, so the same cursor and keys reach it at 80 and at 120 columns, and from 100 columns the detail pane says its facts. It is not a pane of its own beside the list: a second focus would need keys of its own, and the cursor always stands on some entry anyway. *Why:* an operator who opens the TUI sees first what needs them, with no screen and no key to learn. (SPO-Xmail-IF-706.)

13. **A row of the home opens; it does not act.** Enter follows what the glance allows: the next step of a KES rotation and `spo tx settle` are opened as forms, filled in, through the same `openCommand` the lists use; only `spo status`, which reads, is run. The cursor of the root is kept on its entry by an identity (the pool, the kind of row, the key of a place, the path of a command) when the rows change with the lists. *Why:* ADR 0009 keeps every decision in the commands, and a row that arrives above the cursor must not put another command under the operator's enter. (SEC-705, SEC-706.)

14. **A KES key that ends within days is in the status bar.** An expired or urgent key is a badge next to the session's on every screen but the lock. *Why:* a key that expires stops the pool from making blocks, and the operator may be on another screen for hours.

15. **Lists are columns with a preview.** The inbox, the outbox and the peers are drawn with `ui.Cells` under a muted `ui.Header`, the state of a line as a badge with its word, a scroll bar from `ui.Scrolled` when the rows do not fit. From 100 columns `ui.Split` puts a preview of the line under the cursor beside the list. The preview draws only what the view holds: a conversation from the messages of the view, a request by its facts. *Why:* opening marks messages read and runs the review of a request; a preview that did either would change state because the cursor moved. (IF-708, SEC-707.)

16. **A conversation tells the sides apart by place and label.** What this device sent is set in further than what the peer sent, each under its label and time, every row of a text behind its own bar; the line being written stands under a rule that names its keys. *Why:* colour alone must not say who wrote a line (SEC-701), and the bar keeps a peer's text from starting a row (SEC-013). (IF-709.)

17. **The run view puts its chrome outside the rows that count.** A run has a head row (its state as a pill in words, `$` and the command line, the rows on the screen), and a review has a banner with numbers and a thin bar under it. All of them are subtracted from the body before the output's rows are laid out, and `saw` counts exactly the rows drawn between them; the scroll bar takes a column, not a row. The size a command's terminal reports is the body less the head, and the width of the output less the scroll bar: 77 columns at 80, so the output is broken where it is drawn. The question, which has no scroll bar beside it, is broken anywhere at the full width as before; it never takes more rows there than the command counted at 77. A command's secret (a recovery key) has no scroll bar beside it, so that its rows stay as the command wrote them. *Why:* the review gate counts rows of the body (point 5). Chrome laid over the output, or rows counted that the chrome covers, would mark unread rows as read. A test pages through a review at 80x24 and 120x36 and checks at every page that what was counted is what was drawn.

18. **A question is a sheet under the output, never a dialog over it.** It is a rule with its title, the question broken into as many rows as it needs, and the answer row with the cursor and the keys; it takes the rows it needs from the output above it, which scrolls. Only the names passphrase of a form, which comes before any output, is a centred dialog. When the question signs or approves, its rule names the network: mainnet as "MAINNET: real funds" in the danger tone. *Why:* a dialog over the output would hide what the question is about, and with a review it would cover rows that the gate must not count.

19. **A secret has one mask.** What is typed for a secret is drawn as six dots, whatever its length, in a form's field, a command's question and the names dialog, and the question says that typing is hidden. *Why:* a mask that grows with each key tells a looker the length of the passphrase. The test of the form now checks the fixed mask instead of twelve dots.

20. **A failed run shows its exit status.** `cli.ExitError` gained `ExitCode()`, which the run view reads through a one-method interface; an error without it is status 1, as `main` exits. The error itself is still `wrapError`'s output, whole, in a danger banner. *Why:* the pill says `failed · exit N` in words; the interface keeps the run view to the error it was given.

21. **Forms say why they cannot run.** The form is a panel: the required arguments first, each marked, an `Optional (n)` divider, the field with the cursor showing its usage, groups and completion as a short list, and a `[ Run ]` button that names the reason it cannot run. The reason is counted from the same rule `problem` applies; `problem` still refuses, and once it has, each empty required field says so. The command line is a section under the panel with no border, broken at the width, so that it reads and selects as one line. *Why:* the reason stays in sight without a second rule to keep in step, and the command line under the guided import is the same section.

22. **The picker, the guided import and the next steps use the same parts.** The picker is a panel with a breadcrumb and the kind of each entry as a word; the guided import starts each step with `Step N of 4`; the next steps list each command with its own short text. New widgets (cursor, divider, progress bar, banner rows, sheet, button, steps, choices) are in `ui/forms.go`, pure functions like the rest of the package. No component of bubbles beyond `key` and `spinner` is used. *Why:* the same few shapes on every screen that asks are learned once.

## Alternatives

* **huh** for forms. Rejected. Its fields own their input and value, so a secret would sit in a huh field (a growing string) instead of our fixed-capacity masked input that is wiped. Its forms are also built in code, not from cobra metadata, so every command would need a second description.
* **glamour** to render the long help of commands as Markdown. Rejected. It brings a Markdown parser, chroma and their styles into the binary, to render text written by this project that reads well as it is. Peer text would also be one escape away from being rendered.
* **bubbles `list`, `viewport` and `textinput`**. Rejected:
  * `textinput` keeps its value in a rune slice that grows and can be copied out by the clipboard key binding; it is what pulls `atotto/clipboard` into a build.
  * `viewport` scrolls by its own size, not by the body the review gate counts.
  * `list` has its own filter and pagination, which would give a second search and a second set of keys.
  The TUI keeps its own input and scroll code (ADR 0009).
* **fang**, the cobra styling wrapper. Rejected: it restyles the CLI's help and errors, and the CLI's output is a contract (the e2e tests, scripts). The TUI's look must not change the CLI.
* **Mouse support.** Rejected again (ADR 0009): a click is an action without a key, and a selection by mouse hands text to the terminal's clipboard. No mouse reporting is enabled.

## Consequences

* The TUI has colour and a theme setting; `docs/reference/spo-tui.md` no longer says it draws none, and `[tui] theme`, `glyphs` and `motion` are in `config-toml.md`.
* `charm.land/bubbles/v2` v2.2.1 is a dependency, and `colorprofile` is now a direct one. The bubbles module lists `atotto/clipboard` in `go.sum`; no package of it is linked. The archtest keeps it that way.
* Screens that phase 2 restyles use `theme` and `ui` and add their keys to `keymap.go`. A key that is not in the help fails the build's tests.
* Snapshots of every screen (the home with and without something to attend to, the menu, a group, the welcome, the palette, the help, the lock, a form in four states, the picker, the guided import, the next steps, a question, a secret, the lists full and empty, a conversation, and a run that runs, asks, waits to be read, was read, is done and has failed) are in `adapters/tui/testdata/screens`: mono without attributes at 80x24 and 120x36, and dark with its escapes at 120x36. A change of look shows up as a diff there; `go test -run TestScreenSnapshots -update` writes them anew.
* The `vendorHash` of `tools/spo.nix` was recomputed for the new module (2026-12-23, in the Nix container of [the how-to](../../how-to/run-nix-checks-in-a-container.md)).
