package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
	"github.com/mochipool/workbench/spo/internal/domain/signing"
	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/envelopeport"
)

// The file transport is a pair of commands and a directory. A coordinator
// writes request envelopes (spo party request export), a signer imports them
// (spo inbox import), reviews and approves, and exports its response
// (spo outbox export); the coordinator imports the response the same way.
// Whatever carries the files (a stick, never a synced folder) carries
// ciphertext that is signed: the same checks run as over a network
// (SPO-Xparty-SEC-002).

func (a *app) partyRequestCommand() *cobra.Command {
	c := &cobra.Command{Use: "request", Short: "Ask enrolled signers for signatures (coordinator)"}
	var (
		out     string
		purpose string
		renew   bool
		cf      chainFlags
	)
	exp := &cobra.Command{
		Use:   "export POOL|NAME [--out DIR] [--purpose TEXT] [--renew]",
		Short: "Write the signing requests of an open collection as files",
		Long: `For the open witness collection of POOL (made by: spo pool register POOL PAYER
--allow-pending), seal one signing request per open slot that belongs to an
enrolled signer, and write each as a file in DIR (default: the party outbox).
NAME is a collection that another command opened with --collect NAME.
A request for the pool cold key may go by file and never over a network. Carry
the files to the signers on a stick; do not use a synced folder.

Only the requests of this pool's collection are written. Anything else waiting
in the outbox (responses, invitations, other collections' requests) stays
queued: spo outbox export DIR writes everything and says so.

--purpose is shown to the signer as YOUR claim, apart from what the signer
decodes from the body itself. --renew sends a new request for a slot that
already has one outstanding; the old request's answer is then refused as stale.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := poolArg(args[0])
			if err != nil {
				return err
			}
			return a.party(cmd, &cf, append([]Need{CapTxID}, signerNeeds...), func(ctx context.Context, r *partyRun) error {
				c, err := r.coordinator()
				if err != nil {
					return err
				}
				r.sweepNotices(ctx)
				d := r.dirs("", out)
				if out != "" {
					d.outbox = out
				}
				if err := ensureDir(d.outbox); err != nil {
					return err
				}
				bag, err := r.kit().OpenOutput(d.outbox)
				if err != nil {
					return err
				}
				defer bag.Close()
				ob := r.node().Outbox()
				bag.SetNamer(outboxNamer(ctx, ob))
				// Only the requests of this pool's collection are written: the
				// outbox may hold responses, invitations and the requests of
				// other collections, for other parties, and none of them is
				// meant for the directory the operator named here. They stay
				// queued.
				ref, cid, coll, err := r.collectionWireID(ctx, name)
				if err != nil {
					return err
				}
				only := onlyCollection{ob: ob, collection: hex.EncodeToString(cid[:])}
				res, err := c.RequestSignatures(ctx, multisig.RequestInput{Ref: ref, Purpose: purpose, Renew: renew}, bag.Transport().Only(only.allow))
				if err != nil {
					return err
				}
				w := a.d.Out
				var requested, refused int
				for _, s := range res {
					fmt.Fprintf(w, "  slot %-28s %-14s %s", s.Name, r.partyLabel(ctx, s.Party), s.Status)
					if s.Err != nil {
						fmt.Fprintf(w, "  %s", safeText(s.Err.Error()))
					}
					fmt.Fprintln(w)
					printUnassigned(w, ref, s)
					switch s.Status {
					case multisig.SlotRequested:
						requested++
					case multisig.SlotRefused:
						refused++
					}
				}
				fmt.Fprintf(w, "%d request(s) written to %s.\n", requested, d.outbox)
				if requested > 0 {
					r.warnEnd(ctx, w, ref, coll.TTL)
					fmt.Fprintln(w, "Carry them to the signers (a stick, not a synced folder); each imports its file with: spo inbox import FILE")
				}
				if refused > 0 {
					return fmt.Errorf("%d slot(s) were not requested", refused)
				}
				return nil
			})
		},
	}
	exp.Flags().StringVar(&out, "out", "", "directory to write the request files to (default: the party outbox)")
	exp.Flags().StringVar(&purpose, "purpose", "", "what this is for, as you tell the signer (a claim; the signer decodes the body itself)")
	exp.Flags().BoolVar(&renew, "renew", false, "send a new request for a slot that already has one outstanding")
	addChainFlags(exp, &cf, false)
	c.AddCommand(exp)

	var qpurpose string
	var qrenew bool
	var qcf chainFlags
	queue := &cobra.Command{
		Use:   "queue POOL|NAME [--purpose TEXT] [--renew]",
		Short: "Seal the signing requests of an open collection into the outbox, for a session to deliver",
		Long: `Like request export, but the requests are only sealed and kept in the outbox:
a session of this workspace (spo session, or spo serve on a machine that stays
on) hands each to its signer when both are online, and spo outbox says when its
device had it. A request that is not delivered in 7 days, or by the end of the
transaction's own time, expires. A request for the pool cold key is refused
here: it may travel by file only (request export). Not available in offline
mode.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, err := poolArg(args[0])
			if err != nil {
				return err
			}
			needs := append([]Need{CapTxID, needNetwork{}}, signerNeeds...)
			return a.party(cmd, &qcf, needs, func(ctx context.Context, r *partyRun) error {
				c, err := r.coordinator()
				if err != nil {
					return err
				}
				r.sweepNotices(ctx)
				// A transport with no sender seals and stores; its unknown kind
				// is a network for the cold-key rule.
				ref, _, coll, err := r.collectionWireID(ctx, name)
				if err != nil {
					return err
				}
				res, err := c.RequestSignatures(ctx, multisig.RequestInput{Ref: ref, Purpose: qpurpose, Renew: qrenew}, envelopeport.Transport{})
				if err != nil {
					return err
				}
				var queued, refused int
				for _, s := range res {
					fmt.Fprintf(a.d.Out, "  slot %-28s %-14s %s", s.Name, r.partyLabel(ctx, s.Party), s.Status)
					if s.Err != nil {
						fmt.Fprintf(a.d.Out, "  %s", safeText(s.Err.Error()))
					}
					fmt.Fprintln(a.d.Out)
					printUnassigned(a.d.Out, ref, s)
					switch s.Status {
					case multisig.SlotRequested:
						queued++
					case multisig.SlotRefused:
						refused++
					}
				}
				if queued == 0 && refused == 0 {
					fmt.Fprintln(a.d.Out, "Nothing new to send: no open slot is left that was not asked already. What became of an earlier request: spo outbox. To ask again (the other device lost it, or could not look at the chain): --renew")
					return nil
				}
				fmt.Fprintf(a.d.Out, "%d request(s) sealed into the outbox. They go when the signer and this device are both in a session: spo session (or spo serve). See them with: spo outbox\n", queued)
				if queued > 0 {
					r.warnEnd(ctx, a.d.Out, ref, coll.TTL)
				}
				if refused > 0 {
					return fmt.Errorf("%d slot(s) were not requested", refused)
				}
				return nil
			})
		},
	}
	queue.Flags().StringVar(&qpurpose, "purpose", "", "what this is for, as you tell the signer (a claim; the signer decodes the body itself)")
	queue.Flags().BoolVar(&qrenew, "renew", false, "send a new request for a slot that already has one outstanding")
	addChainFlags(queue, &qcf, false)
	c.AddCommand(queue)
	return c
}

// outboxNamer names the files of an export the spec's way,
// <type>-<collection id prefix>-<slot>.spo, by looking the envelope up among
// the outbox's pending items. An item with no collection (an invitation)
// keeps the bag's default name, which carries a hash and cannot collide.
func outboxNamer(ctx context.Context, ob multisig.Outbox) func([]byte) string {
	var items []multisig.OutItem
	load := func() { items, _ = ob.Pending(ctx) }
	find := func(env []byte) string {
		for _, it := range items {
			if bytes.Equal(it.Envelope, env) && it.Collection != "" {
				b, err := hex.DecodeString(it.Collection)
				if err != nil || len(b) != len(party.CollectionID{}) {
					return ""
				}
				return party.FileName(party.Type(it.Type), party.CollectionID(b), party.SlotID(it.Slot))
			}
		}
		return ""
	}
	return func(env []byte) string {
		if n := find(env); n != "" {
			return n
		}
		load()
		return find(env)
	}
}

// onlyCollection is a sender that writes only the signing requests of one
// collection: any other envelope in the outbox gets ErrNoRoute, which Flush
// leaves queued for a later export.
type onlyCollection struct {
	ob         multisig.Outbox
	collection string // hex of the wire id
}

func (o onlyCollection) allow(ctx context.Context, _ party.Fingerprint, env []byte) (bool, error) {
	items, err := o.ob.Pending(ctx)
	if err != nil {
		return false, err
	}
	for _, it := range items {
		if bytes.Equal(it.Envelope, env) && it.Collection == o.collection && it.Type == string(party.TypeSigningRequest) {
			return true, nil
		}
	}
	return false, nil
}

// collectionWireID finds the open collection of a word, a pool's or a standalone one
// (no pool and collection share a name), and the id its requests carry on the wire.
func (r *partyRun) collectionWireID(ctx context.Context, word string) (multisig.CollectionRef, party.CollectionID, *signing.Session, error) {
	ref := multisig.CollectionRef{Kind: multisig.KindPool, Name: word}
	var id party.CollectionID
	var coll *signing.Session
	var alone bool
	if err := r.s.Store.View(ctx, func(rd ports.NamedReader) (err error) {
		alone, err = rd.Exists(ports.NamedRef{Name: word, Kind: ports.MultisigCollection})
		return err
	}); err != nil {
		return ref, id, nil, err
	}
	if alone {
		ref.Kind = multisig.KindStandalone
		info, err := multisig.Coordinator{Node: r.node(), TxIDs: r.env.TxIDs}.Standalone(ctx, word)
		if err != nil {
			return ref, id, nil, err
		}
		return ref, multisig.CollectionID(ref, info.Coll), &info.Coll, nil
	}
	err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		raw, err := rd.Get(ports.NamedRef{Name: word, Kind: ports.PoolDescriptor})
		if err != nil {
			return err
		}
		d, err := pool.ParseDescriptor(raw)
		if err != nil {
			return err
		}
		c, err := d.Collection(r.env.TxIDs.TransactionID)
		if err != nil {
			return err
		}
		if c == nil {
			return multisig.ErrNoCollection
		}
		id = multisig.CollectionID(ref, *c)
		coll = c
		return nil
	})
	return ref, id, coll, err
}

// partyOutboxCommand is the outbox under its older path, with the commands it
// had there: the same ones as under spo outbox.
func (a *app) partyOutboxCommand() *cobra.Command {
	c := &cobra.Command{Use: "outbox", Short: "The older path of spo outbox: export, retry, status"}
	c.AddCommand(a.outboxExportCommand(), a.outboxListCommand("status"), a.outboxRetryCommand())
	return c
}

func (a *app) outboxExportCommand() *cobra.Command {
	var yes, again bool
	var cf chainFlags
	cmd := &cobra.Command{
		Use:   "export DIR [--yes] [--resend-rotation]",
		Short: "Write EVERY waiting envelope as a file in DIR",
		Long: `Write every envelope this machine has sealed and not yet handed to a transport
(a signer's responses and refusals, invitations, closing notices, requests
sealed and not yet carried) as one file each in DIR, then they are done. This
is everything that waits, for every party: the command lists what it will write,
per recipient, before it writes anything. When the envelopes are for more than
one recipient it asks you to confirm, because one directory (a stick) would then
carry another party's files too; --yes answers that for scripts. Carry each file
to the party it is for: the file names say what it is, not who it is for, and
only that party can open it. DIR may be a mounted stick; it is not read as an
inbox.

Before it lists them it announces the collections of this machine that ended
without a notice (a cleared one, a submitted one, an expired one: the last needs
the chain time, from the usual genesis options): a closing notice for each
signer that was asked is among what it writes.

A rotation announcement (spo party rotate) is kept for its 7 days after it was
written, sealed and signed: --resend-rotation writes the ones already written
again, for a file that was lost on the way. After the 7 days it cannot be made
again (the old private key is gone) and a peer that never got it must enroll
this identity from scratch.

To write only the requests of one pool's collection, use
spo party request export POOL --out DIR.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, &cf, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				r.sweepNotices(ctx)
				ob := r.node().Outbox()
				if again {
					n, err := ob.RearmRotations(ctx)
					if err != nil {
						return err
					}
					fmt.Fprintf(a.d.Out, "%d rotation announcement(s) already written are waiting again.\n", n)
				}
				items, err := ob.Pending(ctx)
				if err != nil {
					return err
				}
				w := a.d.Out
				labels, err := r.recipientLabels(ctx)
				if err != nil {
					return err
				}
				type tally struct {
					n     int
					kinds map[string]int
				}
				per := map[string]*tally{}
				for _, it := range items {
					l := labels[it.To]
					if l == "" {
						l = "an unknown recipient " + it.To[:min(8, len(it.To))]
					}
					t := per[l]
					if t == nil {
						t = &tally{kinds: map[string]int{}}
						per[l] = t
					}
					t.n++
					t.kinds[it.Type]++
				}
				names := make([]string, 0, len(per))
				for l := range per {
					names = append(names, l)
				}
				sort.Strings(names)
				if len(items) > 0 {
					fmt.Fprintf(w, "spo outbox export writes EVERYTHING that waits: %d envelope(s) for %d recipient(s), to %s:\n", len(items), len(per), args[0])
				}
				for _, l := range names {
					var parts []string
					for k, n := range per[l].kinds {
						parts = append(parts, fmt.Sprintf("%d %s", n, k))
					}
					sort.Strings(parts)
					fmt.Fprintf(w, "  for %s  %s\n", safeText(l), strings.Join(parts, ", "))
				}
				if len(per) > 1 && !yes {
					ok, err := a.askYes(ctx, fmt.Sprintf("These are for %d different parties and all go to one directory. Write them all?", len(per)))
					if err != nil {
						return fmt.Errorf("%w (--yes writes them all without asking)", err)
					}
					if !ok {
						fmt.Fprintln(w, "Nothing was written. To write one pool's requests only: spo party request export POOL --out DIR")
						return nil
					}
				}
				if err := ensureDir(args[0]); err != nil {
					return err
				}
				bag, err := r.kit().OpenOutput(args[0])
				if err != nil {
					return err
				}
				defer bag.Close()
				bag.SetNamer(outboxNamer(ctx, ob))
				n, err := ob.Flush(ctx, bag.Transport())
				fmt.Fprintf(w, "%d envelope(s) of %d waiting written to %s.\n", n, len(items), args[0])
				return err
			})
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "write the envelopes of several recipients to one directory without asking")
	cmd.Flags().BoolVar(&again, "resend-rotation", false, "write the rotation announcements that were already written again (valid for 7 days after the rotation)")
	addChainFlags(cmd, &cf, false)
	return cmd
}

// sweepNotices announces to the signers that were asked the collections that
// ended without the coordinator saying so: one whose witness collection was
// cleared (discarded), one whose registration was submitted, one whose TTL slot
// has passed (SPO-Xparty-INV-035). The notices are queued in the outbox with
// everything else. It is bookkeeping for the signers, never a reason to fail
// the command it runs in: an error is a note on stderr.
func (r *partyRun) sweepNotices(ctx context.Context) {
	if r.env.TxIDs == nil {
		return
	}
	co, err := r.coordinator()
	if err != nil {
		return
	}
	done, err := co.Sweep(ctx)
	for _, ref := range done {
		fmt.Fprintf(r.a.d.Out, "The collection of %s ended: a closing notice for the signers that were asked is queued in the outbox.\n", safeText(ref.Name))
	}
	if err != nil && !errors.Is(err, multisig.ErrNoChainTime) && ctx.Err() == nil {
		fmt.Fprintf(r.a.d.Err, "note: could not announce the collections that ended: %v\n", err)
	}
}

// recipientLabels maps a recipient fingerprint (hex) to the local name of the
// party it is enrolled as.
func (r *partyRun) recipientLabels(ctx context.Context) (map[string]string, error) {
	m := map[string]string{}
	err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		ps, err := r.kit().Registry.List(rd)
		for _, p := range ps {
			m[hex.EncodeToString(p.Fingerprint[:])] = p.Name
		}
		return err
	})
	return m, err
}

// ---- inbox ---------------------------------------------------------------------------

var badNameChars = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// readEnvelopeFile reads a file the operator named: a regular file (not a
// link, not a device), at most one envelope in size.
func readEnvelopeFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("%s: %w (a symbolic link is refused: name the file itself)", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() == 0 || st.Size() > party.MaxEnvelopeBytes {
		return nil, fmt.Errorf("%s is empty or larger than an envelope may be (%d bytes)", path, party.MaxEnvelopeBytes)
	}
	return io.ReadAll(io.LimitReader(f, party.MaxEnvelopeBytes+1))
}

// importName is the name a file gets in the inbox: its own name made plain,
// and a hash, so two files never share one.
func importName(src string, data []byte) string {
	base := strings.TrimSuffix(filepath.Base(src), filepath.Ext(src))
	base = badNameChars.ReplaceAllString(base, "_")
	if len(base) > 60 {
		base = base[:60]
	}
	base = strings.TrimLeft(base, "._-")
	if base == "" {
		base = "import"
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%s-%s.spo", base, hex.EncodeToString(sum[:4]))
}

// inboxRole picks the handler of what is imported: a machine that has only
// enrolled coordinators is a signer; one that has only enrolled signers is a
// coordinator; one that is both reads each file as what it is, unless --as names
// one role.
func (r *partyRun) inboxRole(ctx context.Context, as string) (string, error) {
	switch as {
	case "coordinator", "signer":
		return as, nil
	case "":
	default:
		return "", fmt.Errorf("--as is coordinator or signer, not %q", as)
	}
	var coord, sign bool
	err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		ps, err := r.kit().Registry.List(rd)
		for _, p := range ps {
			coord = coord || (p.Active() && p.HasRole(party.RoleCoordinator))
			sign = sign || (p.Active() && p.HasRole(party.RoleSigner))
		}
		return err
	})
	switch {
	case err != nil:
		return "", err
	case coord && sign:
		return "both", nil
	case coord:
		return "signer", nil
	case sign:
		return "coordinator", nil
	}
	return "", errors.New("no party is enrolled: enroll the other party first (spo party enroll)")
}

// partyInboxCommand is the import of files under its older path.
func (a *app) partyInboxCommand() *cobra.Command {
	c := &cobra.Command{Use: "inbox", Short: "The older path of spo inbox import"}
	c.AddCommand(a.inboxImportCommand())
	return c
}

func (a *app) inboxImportCommand() *cobra.Command {
	var f signerFlags
	var as string
	imp := &cobra.Command{
		Use:   "import FILE|DIR... [--as coordinator|signer]",
		Short: "Read envelope files: what a peer sent, carried by hand",
		Long: `Copy each FILE (or each .spo file of a DIR) into the inbox and read the inbox.
Every file goes through the same checks as a message over a network: it must
decrypt to this machine, come from an enrolled party that is not revoked, carry
a valid signature, not be expired or replayed, and be a message that party's
role may send. A file that fails is refused and recorded; nothing goes back.

A signer's request becomes a pending request: nothing is signed. Read it with
spo party review ID. A coordinator's response fills its slot; when the last slot
is filled, finish the registration with spo pool register POOL PAYER.

The inbox must be a local directory only you can write to (not a link, not
group- or other-writable, not on a network or FUSE file system, and never a
synced folder, whose other copies can feed it files). Files you import are
copied into it, and the files you name are read as regular files only.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.party(cmd, &f.chain, append([]Need{CapTxID}, signerNeeds...), func(ctx context.Context, r *partyRun) error {
				role, err := r.inboxRole(ctx, as)
				if err != nil {
					return err
				}
				d := r.dirs(f.inbox, f.outbox)
				var h multisig.Handler
				switch {
				case as == "" || role == "signer":
					sg, why, err := r.signer(ctx, f.snapshot, d)
					if err != nil {
						return err
					}
					if role != "coordinator" {
						fmt.Fprintf(a.d.Err, "this machine's own chain view, for a signing request: %s\n", why)
					}
					if as == "" {
						co, err := r.coordinator()
						if err != nil {
							return err
						}
						h = multisig.Desk{Coordinator: co, Signer: &sg}.Handle
						break
					}
					h = func(ctx context.Context, rcv envelopeport.Received) (multisig.Handled, error) {
						out, err := sg.Handle(ctx, rcv)
						return out, mapSignerErr(err)
					}
				default:
					co, err := r.coordinator()
					if err != nil {
						return err
					}
					h = co.Handle
				}
				if err := ensureDir(d.inbox); err != nil {
					return err
				}
				bag, err := r.kit().OpenInbox(d.inbox)
				if err != nil {
					return err
				}
				defer bag.Close()
				bag.SetPoll(20 * time.Millisecond)
				n, err := a.stageFiles(bag, args)
				if err != nil {
					return err
				}
				fmt.Fprintf(a.d.Out, "%d file(s) copied into %s.\n", n, d.inbox)
				return a.drainInbox(ctx, r, bag, h, role)
			})
		},
	}
	imp.Flags().StringVar(&as, "as", "", "read the files as this role only: coordinator or signer (default: each file as what it is)")
	f.add(imp)
	return imp
}

// stageFiles copies the files the operator named, or the .spo files of a named
// directory, into the inbox.
func (a *app) stageFiles(bag FileBag, args []string) (int, error) {
	var files []string
	for _, p := range args {
		st, err := os.Lstat(p)
		if err != nil {
			return 0, err
		}
		if st.IsDir() {
			es, err := os.ReadDir(p)
			if err != nil {
				return 0, err
			}
			for _, e := range es {
				if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".spo") {
					files = append(files, filepath.Join(p, e.Name()))
				}
			}
			continue
		}
		files = append(files, p)
	}
	sort.Strings(files)
	n := 0
	for _, p := range files {
		data, err := readEnvelopeFile(p)
		if err != nil {
			return n, err
		}
		if err := bag.Write(importName(p, data), data); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// drainInbox hands every envelope in the inbox to the handler, through the
// bag's own Receive (ADR 0005, obligation 4), acknowledging each once handled.
func (a *app) drainInbox(ctx context.Context, r *partyRun, bag FileBag, h multisig.Handler, role string) error {
	w := a.d.Out
	var stored, refused int
	names, err := r.peerNames(ctx)
	if err != nil {
		return err
	}
	for {
		rctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		rcv, err := bag.Receive(rctx)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			break // nothing more waits in the inbox
		}
		got, err := h(ctx, rcv)
		if err != nil {
			return err
		}
		if err := bag.Ack(); err != nil {
			return err
		}
		printHandledBy(w, got, names)
		if got.Refused {
			refused++
		} else if got.Effect == "stored" {
			stored++
		}
	}
	for _, rj := range bag.Rejected() {
		fmt.Fprintf(w, "refused file %s: %s\n", safeText(rj.Name), safeText(rj.Reason))
	}
	if stored > 0 {
		fmt.Fprintf(w, "%d request(s) are waiting for you: spo party requests\n", stored)
	}
	if refused > 0 {
		fmt.Fprintf(w, "%d envelope(s) were refused and recorded (spo party events); nothing is sent back for a refusal.\n", refused)
	}
	return nil
}

// printHandled writes what one envelope did.
func printHandled(w io.Writer, h multisig.Handled) { printHandledBy(w, h, nil) }

// printHandledBy is printHandled that names the sender as the operator enrolled
// them, and by fingerprint when names does not hold them.
func printHandledBy(w io.Writer, h multisig.Handled, names map[party.Fingerprint]string) {
	who := ""
	if h.HasSender {
		who = peerName(names, h.Sender)
	}
	fmt.Fprintln(w, handledText(h, who))
}

// handledText says what one envelope did. who is the sender as the operator knows
// it, "" when no signature verified. Reasons and effects are the program's own
// words, but a refusal's reason can carry a peer's text, so it is quoted; the text
// of a note is not part of it.
func handledText(h multisig.Handled, who string) string {
	name := "NAME" // of the sender, in the commands below
	if who != "" {
		name, who = who, " from "+who
	}
	switch {
	case h.Repeat:
		return fmt.Sprintf("a %s%s came again: it was taken before, and nothing more happened", typeText(h.Type), who)
	case h.Refused && h.Type == party.TypeCollectionClosed && h.Reason == multisig.ErrNotAsked.Error():
		return fmt.Sprintf("a word%s that a signature is not needed any more, for something this device was not asked about. There is nothing for you to do", who)
	case h.Refused && h.Type == "":
		return fmt.Sprintf("refused an envelope%s: %s", who, safeText(h.Reason))
	case h.Refused:
		return fmt.Sprintf("refused a %s%s: %s", typeText(h.Type), who, safeText(h.Reason))
	}
	switch h.Effect {
	case "stored":
		return fmt.Sprintf("request %x%s is pending. Read it with: spo party review %.8x", h.Request[:], who, h.Request[:])
	case "stored-unchecked":
		// spec: SPO-Xparty-INV-201
		return fmt.Sprintf("request %x%s arrived, not yet checked: your chain provider gave no answer (%s). It is kept. It is checked again while a session runs and when you read it: spo party review %.8x", h.Request[:], who, safeText(h.Reason), h.Request[:])
	case "not-checked":
		return fmt.Sprintf("word%s: the request arrived and is not yet checked, because their device could not look at the chain. It is kept there and checked again; nothing was refused, and nothing is to be sent again", who)
	case "refused":
		s := fmt.Sprintf("request %x%s was refused: %s (recorded in spo party events; not sent when it depends on what this machine holds)", h.Request[:], who, safeText(h.Reason))
		if strings.HasPrefix(h.Reason, "cannot resolve the inputs") {
			// spec: SPO-Xparty-OUT-008
			s += ". The sender does not know. Tell them; when it can be checked (a chain provider, or --own-snapshot FILE) they ask once more with: spo party request queue POOL --renew"
		}
		return s
	case "rotation-pending":
		return fmt.Sprintf("a rotation announcement%s is waiting for your confirmation; nothing about the enrollment changed. See: spo party rotation list", who)
	case "withdrawn":
		return fmt.Sprintf("request %x%s was withdrawn: somebody else is asked for that signature. There is nothing for you to do", h.Request[:], who)
	case "closed":
		return fmt.Sprintf("collection closed by its coordinator%s: its requests here no longer wait for you (spo party requests)", strings.Replace(who, " from ", ", ", 1))
	case "proof-asked":
		return fmt.Sprintf("a question for a wallet proof%s: nothing is signed until you answer it with spo party prove %s --key WALLET", who, name)
	case "proof-accepted":
		return fmt.Sprintf("a wallet proof%s: proven. See: spo party show %s", who, name)
	case "proof-partial":
		return fmt.Sprintf("a wallet proof%s: only partly proven. See: spo party show %s", who, name)
	case "proof-unproven":
		return fmt.Sprintf("a wallet proof%s: the wallet is NOT proven. See: spo party show %s", who, name)
	case "proof-offered":
		return fmt.Sprintf("a newer wallet proof%s: nothing changes until you accept it. See: spo party proof accept %s", who, name)
	case "proof-known":
		return fmt.Sprintf("a wallet proof%s: the one recorded already", who)
	case "proof-revoked", "proof-revoke-noted":
		return fmt.Sprintf("a %s%s: %s. See: spo party list", typeText(h.Type), who, safeText(h.Reason))
	case "proof-renewal-asked", "proof-renewal-again":
		return fmt.Sprintf("a question%s for a newer wallet proof of this device: nothing is sent until you send it. See: spo inbox", who)
	case "hold-terms":
		return fmt.Sprintf("a word on holding mail%s. See: spo party hold list", who)
	case "holding":
		return fmt.Sprintf("this device holds an envelope%s", who)
	case "hold-no-room":
		return fmt.Sprintf("an envelope%s was not held: there is no room (spo party hold list)", who)
	case "held":
		return fmt.Sprintf("an answer%s: its device holds an item of your outbox; it is not delivered yet (spo outbox)", who)
	case "hold-full":
		return fmt.Sprintf("an answer%s: its device has no room to hold an item of your outbox", who)
	case "hold-answer":
		return fmt.Sprintf("an answer%s about an item that does not wait any more", who)
	case "hold-receipt":
		if h.Reason == "" {
			return fmt.Sprintf("a receipt%s for something that is not in the outbox any more", who)
		}
		return fmt.Sprintf("a receipt%s: their device has the %s %.4x", who, typeText(party.Type(h.Reason)), h.Request[:])
	case "note":
		if h.Message == (party.MessageID{}) {
			return fmt.Sprintf("a message%s. Read it with: spo inbox", who)
		}
		return fmt.Sprintf("a message%s. Read it with: spo inbox read %.4x", who, h.Message[:])
	}
	what, effect := typeText(h.Type), h.Effect
	if effect == "refusal-recorded" {
		effect = "recorded; spo outbox shows what became of the request"
	}
	if h.Complete {
		if h.Collection != "" {
			return fmt.Sprintf("%s%s: %s. The collection is complete: send it with spo tx witness send %s", what, who, effect, safePlain(h.Collection))
		}
		if h.Pool == "" {
			return fmt.Sprintf("%s%s: %s. The collection is complete", what, who, effect)
		}
		// spec: SPO-Xparty-OUT-005
		return fmt.Sprintf("%s%s: %s. The collection is complete: finish it with spo pool register %s %s", what, who, effect, safePlain(h.Pool), safePlain(h.Payer))
	}
	return fmt.Sprintf("%s%s: %s", what, who, effect)
}

// printUnassigned is the way out for a slot that no party was asked about.
//
// spec: SPO-Xparty-OUT-008
func printUnassigned(w io.Writer, ref multisig.CollectionRef, s multisig.SlotResult) {
	poolName := ref.Name
	if ref.Kind == multisig.KindStandalone {
		switch {
		case s.Status == multisig.SlotByFile:
			fmt.Fprintf(w, "    the cold key never signs over a session, and nothing was sent. %s\n", collectFileHint(ref.Name, s.Name))
		case errors.Is(s.Err, multisig.ErrUnassigned):
			fmt.Fprintf(w, "    %s\n    To ask a party over a session: spo tx witness assign %s %s PARTY\n", collectFileHint(ref.Name, s.Name), ref.Name, s.Name)
		}
		return
	}
	if s.Status == multisig.SlotByFile {
		fmt.Fprintf(w, "    the cold key never signs over a session, and nothing was sent. %s\n", coldFileHint(poolName))
	}
	if errors.Is(s.Err, multisig.ErrUnassigned) {
		fmt.Fprintf(w, "    %s\n", toPartyHint(poolName, s.Name))
	}
}

// partyLabel is the label of the party with a fingerprint, for display; "-" for
// a slot assigned to no party. Slots are routed by fingerprint, never by label.
func (r *partyRun) partyLabel(ctx context.Context, fp party.Fingerprint) string {
	if fp == (party.Fingerprint{}) {
		return "-"
	}
	out := fp.String()
	if r.kit() != nil && r.kit().Registry != nil {
		_ = r.s.Store.View(ctx, func(rd ports.NamedReader) error {
			if p, err := r.kit().Registry.ByFingerprint(rd, fp); err == nil && p.Name != "" {
				out = safeText(p.Name)
			}
			return nil
		})
	}
	return out
}

// warnEnd says until when the collection's transaction is valid, with the way to
// have the time again that fits its kind.
func (r *partyRun) warnEnd(ctx context.Context, w io.Writer, ref multisig.CollectionRef, ttl uint64) {
	warn := warnValidity
	if ref.Kind == multisig.KindStandalone {
		warn = warnWaiting
	}
	warn(w, ref.Name, ttl, r.env.slotTime(ctx, ttl), r.env.Clock.Now())
}
