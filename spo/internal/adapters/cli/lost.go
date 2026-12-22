package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mochipool/workbench/spo/internal/app/multisig"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// lostFacts is what `spo lost` fills into its pages: names only.
type lostFacts struct {
	wallets, stakes, pools, dreps, policies, cold, hot []string
	parties                                            []party.Party // active, by name
	revoked                                            []string
	bound                                              bool
	identity                                           bool
	policy                                             string
	remote                                             string // where the state is kept, "" for this computer
}

func (r *partyRun) lostFacts(ctx context.Context) (lostFacts, error) {
	var f lostFacts
	a := r.a
	names, err := namesIn(ctx, a.d, a, r.s.Store, r.s.Anchored)
	if err != nil {
		return f, err
	}
	clean := func(ns []string) []string {
		out := make([]string, len(ns))
		for i, n := range ns {
			out[i] = safePlain(n)
		}
		return out
	}
	f.wallets, f.stakes, f.pools = clean(names[uihint.ClassWallet]), clean(names[uihint.ClassStake]), clean(names[uihint.ClassPool])
	f.dreps, f.policies = clean(names[uihint.ClassDRep]), clean(names[uihint.ClassPolicy])
	f.cold, f.hot = clean(names[uihint.ClassCommitteeCold]), clean(names[uihint.ClassCommitteeHot])
	if err := r.s.Store.View(ctx, func(rd ports.NamedReader) error {
		ps, err := r.kit().Registry.List(rd)
		for _, p := range ps {
			if p.Active() {
				f.parties = append(f.parties, p)
			} else {
				f.revoked = append(f.revoked, p.Name)
			}
		}
		return err
	}); err != nil {
		return f, err
	}
	// without an identity there is nobody to tell and nothing to replace
	if l, err := r.kit().Kit.Local(ctx); err == nil {
		l.Destroy()
		f.identity = true
		if svc, err := r.self(ctx); err == nil {
			if st, err := svc.Status(ctx); err == nil {
				f.bound = st.Binding != nil
			}
		}
	}
	if a.d.Sealed.Describe != nil && exists(a.workspaceFile()) {
		if info, err := a.d.Sealed.Describe(a.workspaceFile()); err == nil {
			f.policy = info.Policy
		}
	}
	if a.d.State.Resolve != nil {
		if pl, err := a.d.State.Resolve(a.storeFlag, a.workspace); err == nil && pl != nil {
			if _, here := pl.OnThisComputer(); !here {
				f.remote = safePlain(pl.String())
			}
		}
	}
	return f, nil
}

// step prints a numbered step: a title, then its lines.
type pages struct {
	w io.Writer
	n int
}

func (p *pages) step(title string, lines ...string) {
	p.n++
	fmt.Fprintf(p.w, "\n%d. %s\n", p.n, title)
	for _, l := range lines {
		fmt.Fprintf(p.w, "   %s\n", l)
	}
}

func list(ns []string, none string) string {
	if len(ns) == 0 {
		return none
	}
	return strings.Join(ns, ", ")
}

// printLost is the page for the loss of this computer.
//
// spec: SPO-Xcustody-IF-015
func printLost(w io.Writer, f lostFacts) {
	var peers []string
	for _, p := range f.parties {
		peers = append(peers, safePlain(p.Name))
	}
	policy := f.policy
	if policy == "" {
		policy = "standard"
	}
	byKey := policy != "standard" // only security keys open it
	protects := "Its passphrase is what protects it"
	if byKey {
		protects = "It opens only with a security key that has a slot, its PIN and a touch"
	}
	fmt.Fprintln(w, `If this computer is lost or stolen: what to do, in this order, for THIS workspace.
Print this now and keep it with your backup: when the computer is gone, so is this page.
This command only prints. It changes nothing.

Whoever has the computer has a sealed copy of the workspace. Nothing you do can change
that copy. `+protects+`; the steps below protect what comes after.

`+nothingWithoutBackup)
	s := &pages{w: w}
	if len(peers) > 0 {
		s.step("Phone your peers first: "+list(peers, "")+". This needs no computer of yours.",
			"Each one runs, on their computer:   spo party revoke NAME",
			"  (NAME is what THEY call you; spo party list shows it)",
			"Only their revoke shuts the lost computer out. Do not send this as a message: the thief can read and write those.",
			"If a peer can take your new identity during the same call (\"Replace your identity\" below), they accept it instead of",
			"revoking, and keep your role and scope. A revoked party can no longer accept it.")
	}
	restore := []string{"From a backup:                 spo -C NEWDIR store restore BACKUPFILE", "                               (from a sink: spo -C NEWDIR store restore --sink URL --pin PIN)"}
	if f.remote != "" {
		restore = []string{"This workspace is kept at " + f.remote + ".", "On the other computer:         spo -C NEWDIR store attach " + f.remote,
			"  (add --pin PIN if you sign the state with a checkpoint key, or --head SEQ:MAC if you noted a head)",
			"Change the access keys of that storage with its provider: the lost computer holds them."}
	}
	if byKey {
		restore = append(restore, "It opens there with your security key (--fido2-device), so bring it.")
	}
	restore = append(restore, "Run every command below in NEWDIR (spo -C NEWDIR ...).")
	s.step("Get the workspace onto another computer.", restore...)

	var change []string
	switch policy {
	case "hardware":
		change = []string{
			"You still have the security key:       spo workspace rotate --policy hardware --fido2-device DAILY --recovery-device RECOVERY",
			"It is gone and a second one has a slot (open with the second):",
			"                                       spo workspace slot list, then spo workspace slot remove ID --recovery-device RECOVERY",
			"It is gone and there is no second one: " + recoverHardware,
			"Each asks for the recovery key and the recovery authenticator, and gives a NEW recovery key: write it down."}
	case "strict":
		change = []string{
			"With a security key that has a slot:   spo workspace rotate --policy strict --yes-strict",
			"  (it names every slot that it removes and asks you to confirm each with --yes-remove ID)",
			"There is no recovery key. If every security key with a slot is gone, so is the workspace, the backups included."}
	default:
		change = []string{
			"spo store passphrase change",
			"spo workspace rotate --policy standard      (new keys for everything in your copy)",
			"spo store recovery-key new             (if the recovery key was on or with the computer)",
			"spo workspace slot list                (remove what was on the lost computer: spo workspace slot remove ID)"}
	}
	s.step("Change what opens the workspace, so that what was on the lost computer opens nothing new.", append(change,
		"spo provider token clear NAME          (koios, demeter or ogmios) and revoke the token there, if you set one",
		"This does not protect what the lost copy already holds: see the step about your keys below.")...)

	if f.identity {
		key := "WALLET"
		if len(f.wallets) == 1 {
			key = f.wallets[0]
		}
		lines := []string{"spo party proof revoke --key " + key, "Peers' programs then mark the proof REVOKED without being asked. It does not replace their party revoke."}
		if len(f.wallets) > 1 {
			lines = append(lines, "WALLET is the wallet you bound, one of: "+list(f.wallets, ""))
		}
		lines = append(lines, "(From ANOTHER computer of yours with its own workspace: add --of NAME, the name you enrolled the lost one under.)")
		if !f.bound {
			lines = []string{"No wallet proof is bound here now: nothing to revoke (spo party bind makes one)."}
		}
		s.step("Withdraw your wallet's word for the lost computer.", lines...)
		if len(peers) > 0 {
			s.step("Send what you revoked.",
				"spo session                            while your peers run it too,",
				"or:   spo outbox export DIR            and send them the files (they: spo inbox import DIR)")
		}
		s.step("Replace your identity (the thief holds the old one).",
			"spo party rotate --link                (without --link: spo party rotate, then spo outbox export DIR)",
			"Read each peer the first four groups of the NEW fingerprint on a call where you know their voice.",
			"A peer that did not revoke you:        spo party rotation accept NAME",
			"A peer that revoked you meets you anew: you: spo party card export me.card",
			"                                        them: spo party enroll me.card --as ANOTHERNAME --role ROLE",
			"Bind your wallet again:                spo party bind --key "+key)
	}

	var funds []string
	if len(f.wallets) > 0 {
		funds = append(funds, "A new wallet on the clean computer:    spo wallet new NEWWALLET --stake")
		for _, n := range f.wallets {
			funds = append(funds, "spo wallet send "+n+" NEWWALLET ALLFUNDS")
		}
	}
	for _, n := range f.stakes {
		funds = append(funds, "spo wallet claim-rewards "+n+" NEWWALLET --payer NEWWALLET", "spo stake deregister "+n+" NEWWALLET      (returns the deposit)")
	}
	for _, n := range f.pools {
		funds = append(funds, "Pool "+n+": its cold key may be read. Re-register with a new owner and reward account",
			"  (spo pool register "+n+" NEWWALLET), or retire it: spo pool retire "+n+" NEWWALLET")
	}
	for _, n := range f.dreps {
		funds = append(funds, "spo drep retire "+n+" NEWWALLET")
	}
	for _, n := range f.cold {
		funds = append(funds, "spo committee resign "+n+" NEWWALLET")
	}
	for _, n := range f.policies {
		funds = append(funds, "Policy "+n+": whoever reads its key can mint under it. Tell holders of its assets.")
	}
	if len(funds) > 0 {
		first, title := "Act at once: whoever guesses the passphrase takes the money first. Keys on a hardware wallet", "If the passphrase was weak, reused or written down with the computer: treat every key as read."
		if byKey {
			first, title = "Act at once: whoever has both takes the money first. Keys on a hardware wallet", "If a security key was lost with the computer and its PIN is easy or written down with it, or the workspace was open: treat every key as read."
		}
		s.step(title, append([]string{first, "were never on the computer and need nothing here."}, funds...)...)
	}
	s.step("Make a new backup of the workspace you now use, and keep it away from that computer.",
		"spo store backup BACKUPFILE")
}

// printLostPeer is the page for the loss of a peer's device.
//
// spec: SPO-Xcustody-IF-015
func printLostPeer(w io.Writer, f lostFacts, p party.Party, sent, waiting int) {
	name := safePlain(p.Name)
	fmt.Fprintf(w, "%s says a device of theirs is lost or stolen: what to do, in this order.\nThis command only prints. It changes nothing.\n", name)
	s := &pages{w: w}
	s.step("Call "+name+" on a number you know. Do not act on a message: whoever has the device can write as "+name+".",
		"(Revoking first and asking after costs little: you can meet them anew.)")
	s.step("Shut the device out now.",
		"spo party revoke "+name,
		"Everything it sends is refused from then on, including what it made before; what waits in your outbox",
		"for it is dropped; its open requests of your collections are freed for others.")
	extra := []string{
		fmt.Sprintf("%d thing(s) you sent went out to that device or to a file for it; %d still wait and are dropped by the revoke.", sent, waiting),
		"It may also hold: your identity, your link address, your wallet address if you bound one, the public",
		"stake keys you shared, and what your requests to sign said (amounts, addresses).",
		"Nothing you seal after the revoke can be opened by it. It never had a key of yours.",
	}
	if p.HasRole(party.RoleSigner) {
		extra = append(extra, name+" signs for you: THEIR keys were on that device. A signature from them now proves only that someone",
			"holds the key. If it is an owner or witness of a pool, ask for a new key and register again: spo pool register POOL PAYER")
	}
	if p.HasRole(party.RoleCoordinator) {
		extra = append(extra, name+" may ask you to sign: refuse and do not sign anything that came from that device (spo party requests).")
	}
	s.step("Know what the thief can still read and do.", extra...)
	var others []string
	for _, q := range f.parties {
		if q.Fingerprint != p.Fingerprint {
			others = append(others, safePlain(q.Name))
		}
	}
	if len(others) > 0 {
		s.step("Tell your group, if they hold mail for one another or sign together: "+list(others, "")+".",
			"Each of them revokes "+name+" too:   spo party revoke NAME",
			"If "+name+" held mail for you:       spo party hold deny "+name+" --for OTHER",
			"If you held mail for "+name+":       spo party hold withdraw "+name+" OTHER")
	}
	roles := make([]string, len(p.Roles))
	for i, r := range p.Roles {
		roles[i] = "--role " + string(r)
	}
	enroll := "spo party enroll THEIR.card --as NEWNAME " + strings.Join(roles, " ")
	if p.HasRole(party.RoleCoordinator) {
		for _, k := range p.Scope.KeyRoles {
			enroll += " --key-role " + string(k)
		}
		for _, id := range p.Scope.Pools {
			enroll += " --pool " + safePlain(id)
		}
		for _, h := range p.Scope.Wallets {
			enroll += fmt.Sprintf(" --shared-wallet %x", h)
		}
		if p.Scope.Unscoped {
			enroll += " --unscoped"
		}
	}
	s.step("When "+name+" has a clean device, meet them anew. The name "+name+" stays taken by the revoked entry.",
		"They send you their card; you compare four groups on the call:", enroll,
		"You send yours:   spo party card export me.card")
}

// spec: SPO-Xcustody-IF-015
func (a *app) lostCommand() *cobra.Command {
	var peer string
	cmd := &cobra.Command{
		Use:   "lost [--peer NAME]",
		Short: "Print what to do when this computer, or a peer's, is lost or stolen",
		Long: `Print the ordered steps for THIS workspace, with its wallets, pools and peers by
name, for the day your computer is lost or stolen. Run it now, print the page and
keep it with your backup. With --peer NAME: the steps for when that peer tells
you their device is lost.

It only prints. It changes nothing and sends nothing.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.party(cmd, nil, []Need{CapClock}, func(ctx context.Context, r *partyRun) error {
				f, err := r.lostFacts(ctx)
				if err != nil {
					return err
				}
				if peer == "" {
					printLost(a.d.Out, f)
					return nil
				}
				var names []string
				for _, p := range f.parties {
					if p.Name != peer {
						names = append(names, safePlain(p.Name))
						continue
					}
					items, err := multisig.Coordinator{Node: r.node()}.Outbox().All(ctx)
					if err != nil {
						return err
					}
					sent, waiting := 0, 0
					for _, it := range items {
						if fpHex(it.To) != p.Fingerprint {
							continue
						}
						switch st := it.State(r.env.Clock.Now()); {
						case st == mail.Delivered || st == mail.Sent || st == mail.Written:
							sent++
						case !st.Done():
							waiting++
						}
					}
					printLostPeer(a.d.Out, f, p, sent, waiting)
					return nil
				}
				for _, n := range f.revoked {
					if n == peer {
						return fmt.Errorf("%s is revoked already: nothing of that device is taken any more. To meet them on a new device: spo party enroll THEIR.card --as NEWNAME --role ROLE", safePlain(peer))
					}
				}
				if len(names) == 0 {
					return errors.New("no party is enrolled here: there is nobody whose device could be lost to you")
				}
				return fmt.Errorf("no party named %q; enrolled: %s", peer, list(names, ""))
			})
		},
	}
	cmd.Flags().StringVar(&peer, "peer", "", "the peer whose device is lost")
	return cmd
}
