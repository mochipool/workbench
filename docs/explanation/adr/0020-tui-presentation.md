# ADR 0020: The presentation of the TUI

Status: accepted, 2026-12-22. Amends [ADR 0009](./0009-tui.md) where it says the TUI uses no part of `bubbles`; everything else in ADR 0009 holds. Requirements: SPO-Xmail-IF-700 to IF-710 and SEC-700 to SEC-707 in [`spec/extensions/Xmail.md`](../../../spec/extensions/Xmail.md).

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

* The TUI has colour and a theme setting; `docs/reference/spo-tui.md` no longer says it draws none, and `[tui] theme`, `glyphs` and `motion` are in `spo-toml.md`.
* `charm.land/bubbles/v2` v2.2.1 is a dependency, and `colorprofile` is now a direct one. The bubbles module lists `atotto/clipboard` in `go.sum`; no package of it is linked. The archtest keeps it that way.
* Screens that phase 2 restyles use `theme` and `ui` and add their keys to `keymap.go`. A key that is not in the help fails the build's tests.
* Snapshots of the menu, a group, the welcome, the palette, the help, the lock, a form, a question, the inbox, the peers, the activity, a conversation and a finished run are in `adapters/tui/testdata/screens`: mono without attributes at 80x24 and 120x36, and dark with its escapes at 120x36. A change of look shows up as a diff there; `go test -run TestScreenSnapshots -update` writes them anew.
* The `vendorHash` of `tools/spo.nix` must be recomputed for the new module.
