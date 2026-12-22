package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/spf13/cobra"

	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The mail of this workspace as an operator uses it: `spo inbox`, `spo outbox`
// and `spo message`. They read and queue; a session (mail_session.go) or a file
// carries (spec/extensions/Xmail.md).

// typeText is a message type in an operator's words.
func typeText(t party.Type) string {
	switch t {
	case party.TypeSigningRequest:
		return "signing request"
	case party.TypeSigningResponse:
		return "signature"
	case party.TypeSigningRefusal:
		return "refusal to sign"
	case party.TypeCollectionClosed:
		return "closing notice"
	case party.TypeInvite:
		return "invitation"
	case party.TypeRotation:
		return "rotation announcement"
	case party.TypeProofChallenge:
		return "question for a wallet proof"
	case party.TypeProofAnswer:
		return "answer with a wallet proof"
	case party.TypeNote:
		return "message"
	case party.TypeWalletBinding:
		return "newer wallet proof"
	case party.TypeWalletRevoke:
		return "wallet key's revoke"
	case party.TypeDeviceRevoke:
		return "device's revoke of its wallet proof"
	case party.TypeProofRenewal:
		return "question for a newer wallet proof"
	case party.TypeHoldTerms:
		return "word on holding mail"
	case party.TypeHoldCarry:
		return "envelope to hold"
	case party.TypeHoldAnswer:
		return "answer about held mail"
	case party.TypeHoldHandover:
		return "held envelope"
	case party.TypeHoldReceipt:
		return "receipt for held mail"
	case party.TypeHoldPadded:
		return "padded envelope"
	}
	return string(t)
}

// itemTypeText is typeText for an item of the outbox: the notice that a request is
// not checked yet travels as a refusal and is none.
func itemTypeText(it multisig.OutItem) string {
	if it.Notice {
		return "notice that a request is not checked yet"
	}
	return typeText(party.Type(it.Type))
}

// uncheckedText is the state of a request that arrived and that this device could
// not check against the chain (SPO-Xparty-INV-201).
const uncheckedText = "arrived, not yet checked"

// peerNames maps the enrolled parties, revoked ones included, to what the
// operator called them.
func (r *partyRun) peerNames(ctx context.Context) (map[party.Fingerprint]string, error) {
	m := map[party.Fingerprint]string{}
	err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		ps, err := r.kit().Registry.List(rd)
		for _, p := range ps {
			m[p.Fingerprint] = p.Name
		}
		return err
	})
	return m, err
}

func peerName(names map[party.Fingerprint]string, fp party.Fingerprint) string {
	if n := names[fp]; n != "" {
		return safePlain(n)
	}
	return fp.String()
}

// safePlain is a text that reads as prose, with nothing in it that a terminal
// acts on.
func safePlain(s string) string { return textsafe.Text(s) }

// noteWidth is where a line of a note is broken, so that a terminal of 80 columns
// does not break it itself and start a row without the bar. In a terminal that says
// it is narrower the lines are broken earlier (noteCols).
const noteWidth = 72

// noteCols is the width of a note's text in the terminal t, beside the bar.
func noteCols(t Terminal) int {
	cols, _ := geometry(t)
	return min(noteWidth, max(cols-7, 8))
}

// printNote writes the text of a note, in rows of width columns. Every row starts with a bar, so that
// nothing a peer writes can look like a line of this program, and what could act
// on the terminal is shown as an escape.
//
// spec: SPO-Xmail-SEC-005
func printNote(w io.Writer, text string, width int) {
	for _, line := range strings.Split(text, "\n") {
		row, used := 0, 0
		line = textsafe.Text(strings.ReplaceAll(line, "\t", "    "))
		for i, r := range line {
			cells := 1
			if r >= 0x1100 { // may be drawn two columns wide
				cells = 2
			}
			if used+cells > width {
				fmt.Fprintf(w, "    | %s\n", line[row:i])
				row, used = i, 0
			}
			used += cells
		}
		fmt.Fprintf(w, "    | %s\n", line[row:])
	}
}

// preview is the start of a note, on one line.
func preview(text string) string {
	line, rest, more := strings.Cut(strings.TrimSpace(text), "\n")
	line = strings.Join(strings.Fields(line), " ") // no padding that pushes text to the next row
	const width = 60
	if utf8.RuneCountInString(line) > width {
		line, more = string([]rune(line)[:width]), true
	}
	out := `"` + textsafe.Text(line) + `"`
	if more || strings.TrimSpace(rest) != "" {
		out += " ..."
	}
	return out
}

// ---- inbox -------------------------------------------------------------------

const inboxLong = `What peers sent this device, over the peer link (spo session, spo serve) or by
file (spo inbox import), in two parts: what waits for a decision of yours, with
the command that shows it, and what arrived, the newest last. A star marks what
you have not read. Read one with: spo inbox read ID.

Something in the inbox has done nothing by itself: a request is signed only when
you approve it, a new identity or a newer wallet proof counts only when you
accept it.`

func (a *app) inboxCommand() *cobra.Command {
	var unread bool
	run := a.inboxList(&unread)
	c := &cobra.Command{Use: "inbox", Short: "What your peers sent you, and what waits for your decision", Long: inboxLong, Args: cobra.NoArgs, RunE: run}
	list := &cobra.Command{Use: "list [--unread]", Short: "What your peers sent you, and what waits for your decision", Long: inboxLong, Args: cobra.NoArgs, RunE: run}
	list.Flags().BoolVar(&unread, "unread", false, "leave out what you have read")
	c.AddCommand(list, a.inboxReadCommand(), a.inboxDeleteCommand(), a.inboxImportCommand())
	return c
}

func (a *app) inboxList(unread *bool) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error {
		return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
			todo, err := r.waitingForYou(ctx)
			if err != nil {
				return err
			}
			entries, err := r.entries(ctx)
			if err != nil {
				return err
			}
			names, err := r.peerNames(ctx)
			if err != nil {
				return err
			}
			w := a.d.Out
			if len(todo) == 0 {
				fmt.Fprintln(w, "Nothing waits for a decision of yours.")
			} else {
				fmt.Fprintf(w, "Waiting for your decision (%d):\n", len(todo))
				for _, t := range todo {
					fmt.Fprintf(w, "  %s\n", t)
				}
			}
			n := 0
			finish, pending := r.finishSteps(ctx), r.waitingRequests(ctx)
			for _, e := range entries {
				if *unread && e.Read {
					continue
				}
				if n++; n == 1 {
					fmt.Fprintln(w, "Arrived:")
				}
				mark, what := "*", arrived(e, pending)
				if e.Read {
					mark = " "
				}
				if e.Type == party.TypeNote {
					what = preview(e.Text)
				}
				fmt.Fprintf(w, "%s %.4x  %s  %s from %s: %s\n", mark, e.ID[:], mail.Clock(e.ReceivedAt), typeText(e.Type), peerName(names, e.From), what)
				if step := finish[e.From]; step != "" && e.Type == party.TypeSigningResponse {
					fmt.Fprintf(w, "    %s\n", step)
				}
			}
			switch {
			case n > 0:
				fmt.Fprintln(w, "Read one with: spo inbox read ID")
			case *unread:
				fmt.Fprintln(w, "Nothing is unread.")
			default:
				fmt.Fprintln(w, "Nothing has arrived. Peers reach this device while spo session or spo serve runs.")
			}
			return nil
		})
	}
}

func (r *partyRun) entries(ctx context.Context) ([]mail.Entry, error) {
	var out []mail.Entry
	err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		var err error
		out, err = appmail.Entries(rd)
		return err
	})
	return out, err
}

// waitingForYou lists what needs a decision of the operator, one line each with
// the command that shows it.
//
// spec: SPO-Xmail-IF-020
func (r *partyRun) waitingForYou(ctx context.Context) ([]string, error) {
	var out []string
	node := r.node()
	reqs, err := multisig.Signer{Node: node}.Pending(ctx)
	if err != nil {
		return nil, err
	}
	for _, q := range reqs {
		state := ""
		if q.Unchecked {
			state = " (" + uncheckedText + ": your chain provider gave no answer; reviewing it checks it again)"
		}
		out = append(out, fmt.Sprintf("signing request %.4x from %s, %s key, valid until %s%s: spo party review %.4x", q.ID[:], safePlain(q.From), q.Role, validText(q.TTL, q.Expires, r.env.Clock.Now()), state, q.ID[:]))
	}
	rots, err := node.PendingRotations(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range rots {
		out = append(out, fmt.Sprintf("%s has a new identity, until %s: spo party rotation accept %s", p.Name, mail.Clock(p.Expires), p.Name))
	}
	asks, err := node.ProofRequests(ctx)
	if err != nil {
		return nil, err
	}
	key := "--key WALLET"
	if len(asks) > 0 {
		if args := r.proveArgs(ctx); len(args) > 0 {
			key = strings.ReplaceAll(strings.Join(args, " "), "=", " ")
		}
	}
	for _, q := range asks {
		out = append(out, fmt.Sprintf("%s asks you to prove your wallet, until %s: spo party prove %s %s", q.Name, mail.Clock(time.Unix(q.Challenge.Until, 0)), q.Name, key))
	}
	offers, err := node.ProofOffers(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range offers {
		out = append(out, fmt.Sprintf("%s offers a newer wallet proof, until %s: spo party proof accept %s", o.Name, mail.Clock(o.Until), o.Name))
	}
	wants, err := r.renewalsWanted(ctx)
	if err != nil {
		return nil, err
	}
	for _, q := range wants {
		out = append(out, fmt.Sprintf("%s asks for a newer wallet proof of this device: %s (or spo party proof reject %s)", q.Name, q.text, q.Name))
	}
	return out, nil
}

func (a *app) inboxReadCommand() *cobra.Command {
	var keep bool
	cmd := &cobra.Command{
		Use:   "read ID [--keep-unread]",
		Short: "Read one message of the inbox",
		Long: `Show one entry in full and mark it read. ID is what spo inbox shows, or any
longer part of it. The text of a message is the peer's, shown behind a bar; what a
terminal could act on is shown as an escape. Its sender is the enrolled party
whose key signed it. "Sent" is what the sender's clock said.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				var e mail.Entry
				if err := r.s.Store.Update(ctx, func(w ports.NamedWriter) error {
					var err error
					e, err = appmail.MarkRead(w, idArg(args[0]), !keep)
					return err
				}); err != nil {
					return err
				}
				names, err := r.peerNames(ctx)
				if err != nil {
					return err
				}
				w := a.d.Out
				fmt.Fprintf(w, "%s from %s\n  id        %x\n  sender    %s\n  sent      %s\n  received  %s\n", typeText(e.Type), peerName(names, e.From), e.ID[:], e.From, mail.Clock(e.SentAt), mail.Clock(e.ReceivedAt))
				if e.Type == party.TypeNote {
					printNote(w, e.Text, noteCols(a.term))
					fmt.Fprintf(w, "Answer with: spo message %s TEXT\n", peerName(names, e.From))
					return nil
				}
				fmt.Fprintf(w, "  %s\n", safePlain(e.Detail))
				if step := r.finishSteps(ctx)[e.From]; step != "" && e.Type == party.TypeSigningResponse {
					fmt.Fprintf(w, "  %s\n", step)
				}
				fmt.Fprintln(w, "What waits for your decision: spo inbox")
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&keep, "keep-unread", false, "leave it, or make it again, unread")
	return cmd
}

// idArg is an id as an operator types it.
func idArg(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func (a *app) inboxDeleteCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "delete ID...",
		Short: "Remove messages from the inbox",
		Long: `Remove entries from the inbox. What an entry is about stays: a request that
waits for you still does (spo party requests), and the audit log keeps that it
came (spo party events).`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				if err := r.s.Store.Update(ctx, func(w ports.NamedWriter) error {
					for _, id := range args {
						if _, err := appmail.Delete(w, idArg(id)); err != nil {
							return fmt.Errorf("%s: %w", safeText(id), err)
						}
					}
					return nil
				}); err != nil {
					return fmt.Errorf("%w; nothing was removed", err)
				}
				fmt.Fprintf(a.d.Out, "Removed %d message(s).\n", len(args))
				return nil
			})
		},
	}
}

// ---- outbox ------------------------------------------------------------------

const outboxLong = `Every envelope this device sealed for a peer, in the order they were queued, and
what this device knows of it:

  waiting     nobody has it yet; the line says since when the peer was not online
              "held by NAME's device" is not delivered: a holder peer has a copy
              (spo party hold --help), and this device goes on trying as well
  delivered   the peer's device acknowledged it (it does not say that anyone read it)
  declined    the peer's operator, or a check on their device, answered no
  written     it went into a file; whether it arrived is not known here
  withdrawn   what it was about ended before it was delivered, or you took it out
              (spo outbox remove ID)
  expired     its time ran out; it is not sent any more

A session (spo session, spo serve) delivers what waits when the peer is online.
spo outbox export DIR writes it as files for somebody to carry. What is done
stays listed for 30 days.`

// outboxCommand is spo outbox.
//
// spec: SPO-Xmail-IF-024
func (a *app) outboxCommand() *cobra.Command {
	var waiting bool
	c := &cobra.Command{Use: "outbox", Short: "What you sent your peers, and whether they have it", Long: outboxLong, Args: cobra.NoArgs, RunE: a.outboxList(&waiting)}
	c.AddCommand(a.outboxListCommand("list"), a.outboxRetryCommand(), a.outboxRemoveCommand(), a.outboxExportCommand())
	return c
}

func (a *app) outboxListCommand(name string) *cobra.Command {
	var waiting bool
	cmd := &cobra.Command{Use: name + " [--waiting]", Short: "What you sent your peers, and whether they have it", Long: outboxLong, Args: cobra.NoArgs, RunE: a.outboxList(&waiting)}
	cmd.Flags().BoolVar(&waiting, "waiting", false, "only what still waits")
	return cmd
}

func (r *partyRun) routes(ctx context.Context) (map[party.Fingerprint]mail.Route, error) {
	var out map[party.Fingerprint]mail.Route
	err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		var err error
		out, err = appmail.Routes(rd)
		return err
	})
	return out, err
}

func fpHex(s string) (fp party.Fingerprint) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == len(fp) {
		copy(fp[:], b)
	}
	return fp
}

// unaccepted says, for each party whose announced new identity waits for this
// operator, what to do: until then that party "has not been online".
//
// spec: SPO-Xmail-IF-045
func (r *partyRun) unaccepted(ctx context.Context) map[party.Fingerprint]string {
	m := map[party.Fingerprint]string{}
	rots, err := r.node().PendingRotations(ctx)
	if err != nil {
		return m
	}
	for _, p := range rots {
		m[p.Old] = fmt.Sprintf("%[1]s announced a new identity that you have not accepted: spo party rotation accept %[1]s", safePlain(p.Name))
	}
	return m
}

// offlineStatus is the status of an item whose peer has not been seen, with what
// this operator can do about it in place of the bare fact.
func offlineStatus(status, name, hint string) string {
	if hint != "" && strings.HasPrefix(status, "waiting: "+name+" has not been online") {
		return "waiting: " + hint
	}
	return status
}

// itemStatus is the status sentence of one outbox item.
func itemStatus(it multisig.OutItem, names map[party.Fingerprint]string, routes map[party.Fingerprint]mail.Route, now time.Time) string {
	fp := fpHex(it.To)
	m := it.Mail(now)
	if m.Refused != "" {
		m.Refused = safeText(m.Refused)
	}
	m.Reason = safePlain(m.Reason)
	for _, h := range it.HeldBy(now) {
		m.HeldBy = append(m.HeldBy, peerName(names, h))
	}
	return mail.Status(m, peerName(names, fp), routes[fp], now)
}

func (a *app) outboxList(waiting *bool) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, _ []string) error {
		return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
			items, err := r.node().Outbox().All(ctx)
			if err != nil {
				return err
			}
			names, err := r.peerNames(ctx)
			if err != nil {
				return err
			}
			routes, err := r.routes(ctx)
			if err != nil {
				return err
			}
			hints := r.unaccepted(ctx)
			for fp, name := range r.withoutCard(ctx) {
				if hints[fp] == "" {
					hints[fp] = noCardText(name)
				}
			}
			w, now := a.d.Out, r.env.Clock.Now()
			n, refused := 0, 0
			for _, it := range items {
				st := it.State(now)
				if *waiting && st.Done() {
					continue
				}
				n++
				fmt.Fprintf(w, "%.8s  %s for %s", it.ID, itemTypeText(it), peerName(names, fpHex(it.To)))
				if it.QueuedAt != 0 {
					fmt.Fprintf(w, ", queued %s", mail.Clock(time.Unix(it.QueuedAt, 0)))
				}
				if !st.Done() {
					exp := time.Unix(it.Expires, 0)
					fmt.Fprintf(w, ", expires %s (%s)", mail.Clock(exp), mail.Left(exp, now))
					if it.TTL != 0 {
						fmt.Fprintf(w, "; its transaction is valid until slot %d", it.TTL)
					}
				}
				fmt.Fprintf(w, "\n    %s\n", offlineStatus(itemStatus(it, names, routes, now), peerName(names, fpHex(it.To)), hints[fpHex(it.To)]))
				if rf := it.Refused; rf != nil && !st.Done() {
					refused++
					fmt.Fprintf(w, "    REFUSED by a %s transport at %s: %s\n", rf.Via, mail.Clock(time.Unix(rf.At, 0)), safeText(rf.Reason))
				}
			}
			switch {
			case n == 0 && *waiting:
				fmt.Fprintln(w, "Nothing waits in the outbox.")
			case n == 0:
				fmt.Fprintln(w, "The outbox is empty.")
			}
			if refused > 0 {
				fmt.Fprintf(w, "%d refused envelope(s) are offered again after an hour; to offer them now: spo outbox retry\n", refused)
			}
			return nil
		})
	}
}

func (a *app) outboxRetryCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "retry [ID]",
		Short: "Send something again: a file that was lost, or what a transport refused",
		Long: `With ID (what spo outbox shows), make that item wait again: something that was
written to a file and did not arrive, or that an older transport sent without an
acknowledgement. The peer's device takes an envelope once, however often it
comes. What was delivered, declined or expired is not sent again.

Without ID, offer again at the next send everything that a transport refused.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				ob := r.node().Outbox()
				if len(args) == 1 {
					it, err := ob.Again(ctx, idArg(args[0]))
					if err != nil {
						return err
					}
					fmt.Fprintf(a.d.Out, "The %s %.8s waits again.\n", typeText(party.Type(it.Type)), it.ID)
					return nil
				}
				n, err := ob.RetryRefused(ctx)
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "%d refused envelope(s) will be offered again at the next send.\n", n)
				return nil
			})
		},
	}
}

// outboxRemoveCommand is spo outbox remove.
//
// spec: SPO-Xmail-IF-063
func (a *app) outboxRemoveCommand() *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "remove ID [--yes]",
		Short: "Take something out of the outbox, so that it is not sent",
		Long: `Take the item ID (what spo outbox shows) out. The command says what the peer may
have already, and asks first.

  something that waits    is not sent any more. It stays listed as withdrawn.
  a signing request       ends for the signer too: if a copy may have left, a notice
                          takes it back. An answer that still comes has no effect.
                          You can ask again with spo party request queue.
  an answer of yours      only while it has not left this device. The request then
                          waits for your decision again (spo party approve, refuse).
  something that is done  only its line goes.

A notice that a request ended, the announcement of a new identity, and what this
program sends by itself for a holder stay. What has left this device, in a file or
to a holder, cannot be called back.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				it, err := r.node().CheckRemove(ctx, idArg(args[0]))
				if err != nil {
					return err
				}
				names, err := r.peerNames(ctx)
				if err != nil {
					return err
				}
				routes, err := r.routes(ctx)
				if err != nil {
					return err
				}
				w, name := a.d.Out, peerName(names, fpHex(it.To))
				fmt.Fprintf(w, "%.8s  %s for %s\n    %s\n", it.ID, itemTypeText(it), name, itemStatus(it, names, routes, r.env.Clock.Now()))
				if it.MayHaveLeft() {
					fmt.Fprintf(w, "    %s may have it already: that cannot be undone.\n", name)
				}
				ok, err := a.confirm(ctx, "Take it out of the outbox?", yes)
				if err != nil {
					return err
				}
				if !ok {
					return errors.New("nothing was changed")
				}
				res, err := r.node().Remove(ctx, it.ID)
				if err != nil {
					return err
				}
				switch {
				case res.Forgotten:
					fmt.Fprintln(w, "Its line is gone. Nothing of it was to be sent any more.")
				case res.Told:
					fmt.Fprintf(w, "Withdrawn. %s may have the request, so a notice that takes it back waits in the outbox.\n", name)
				case res.Undecided:
					fmt.Fprintln(w, "Withdrawn. The request waits for your decision again: spo party requests")
				default:
					fmt.Fprintln(w, "Withdrawn: it is not sent any more.")
				}
				if !res.Forgotten && !res.Item.MayHaveLeft() {
					fmt.Fprintf(w, "If a session was sending it at this moment, %s has it all the same: spo outbox then says delivered.\n", name)
				}
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask")
	return cmd
}

// ---- message -----------------------------------------------------------------

func (a *app) messageCommand() *cobra.Command {
	var file string
	var days int
	cmd := &cobra.Command{
		Use:   "message NAME [TEXT]... [--file FILE] [--days N]",
		Short: "Send a text message to an enrolled party",
		Long: `Seal a plain-text message (up to 4096 bytes) to the party NAME, signed by this
device's identity, and queue it in the outbox. It goes when both devices are in
a session (spo session, spo serve): at once if one runs now, else when the two
meet. It can also go by file (spo outbox export DIR). When it is not delivered
within --days it expires and says so in spo outbox.

TEXT on the command line stays in your shell's history and is visible to other
users of this machine while the command runs; --file FILE reads it from a file.

A message is only text. It never approves, answers or changes anything, and
neither does one you receive: check over another channel anything it asks you
to do with a key.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			text := strings.Join(args[1:], " ")
			switch {
			case file != "" && text != "":
				return errors.New("give the text or --file FILE, not both")
			case file != "":
				b, err := readBounded(file, party.MaxNoteBytes)
				if err != nil {
					return err
				}
				text = strings.TrimRight(string(b), "\n")
			case text == "":
				return errors.New("no text: spo message NAME TEXT, or --file FILE")
			}
			if days < 1 || days > 30 {
				return errors.New("--days is 1 to 30")
			}
			note := party.Note{Text: text}
			if err := note.Validate(); err != nil {
				return err
			}
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				items, err := r.node().QueueMail(ctx, args[:1], note, time.Duration(days)*24*time.Hour)
				if err != nil {
					return partyIdentityErr(err)
				}
				return r.printQueued(ctx, items)
			})
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "read the text from this file")
	cmd.Flags().IntVar(&days, "days", int(mail.DefaultTTL/(24*time.Hour)), "how long it may wait for the peer, 1 to 30 days")
	return cmd
}

// printQueued says what became of items just queued.
func (r *partyRun) printQueued(ctx context.Context, items []multisig.OutItem) error {
	names, err := r.peerNames(ctx)
	if err != nil {
		return err
	}
	routes, err := r.routes(ctx)
	if err != nil {
		return err
	}
	now := r.env.Clock.Now()
	hints := r.unaccepted(ctx)
	for _, it := range items {
		it.QueuedAt = now.Unix()
		fmt.Fprintf(r.a.d.Out, "Queued %.8s, a %s for %s, until %s.\n    %s\n", it.ID, typeText(party.Type(it.Type)), peerName(names, fpHex(it.To)),
			mail.Clock(time.Unix(it.Expires, 0)), offlineStatus(itemStatus(it, names, routes, now), peerName(names, fpHex(it.To)), hints[fpHex(it.To)]))
	}
	noCard := r.withoutCard(ctx)
	for _, it := range items {
		if name, ok := noCard[fpHex(it.To)]; ok {
			fmt.Fprintf(r.a.d.Out, "%s\n", noCardText(name))
			return nil
		}
	}
	if !slices.ContainsFunc(items, func(it multisig.OutItem) bool { return routes[fpHex(it.To)].OnlineNow(now) }) {
		fmt.Fprintln(r.a.d.Out, "It goes when both devices are in a session (spo session, spo serve), or by file: spo outbox export DIR.")
	}
	return nil
}

// withoutCard names the active parties whose device this one cannot connect to,
// because no link card (or older invitation) of theirs is here.
//
// spec: SPO-Xmail-IF-025
func (r *partyRun) withoutCard(ctx context.Context) map[party.Fingerprint]string {
	m := map[party.Fingerprint]string{}
	svc, err := r.linkService()
	if err != nil {
		return m // a build without the link: files only
	}
	ro, err := svc.Roster(ctx)
	if err != nil {
		return m // this identity has no key to connect with: spo session says what to do
	}
	for _, p := range ro.Peers {
		if p.Dial == (party.NodeKey{}) && !p.HasAddress {
			m[p.Party] = p.Name
		}
	}
	return m
}

func noCardText(name string) string {
	return fmt.Sprintf("Your devices cannot connect yet: there is no link card of %[1]s here. Give them one of yours (spo party card export FILE --for %[1]s) and import theirs (spo party card import FILE), or carry this as a file: spo outbox export DIR.", name)
}

// readBounded reads a file of at most max bytes.
func readBounded(path string, max int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err == nil && len(b) > max {
		err = fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return b, err
}
