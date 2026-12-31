package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	mailsession "github.com/mochipool/workbench/spo/internal/app/session"
	"github.com/mochipool/workbench/spo/internal/app/workstate"
	"github.com/mochipool/workbench/spo/internal/domain/checkpoint"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// This file is the command tree's side of a workspace whose sealed state is not
// in the workspace directory (ADR 0016 decision 6). What a location is, and
// where, is the composition root's: here it is a name to print and a session
// that gives a file to work on.

// StateOps finds the place of the workspace's state. Resolve makes no request.
// It is nil in a harness whose state is always in the workspace directory.
type StateOps struct {
	// Resolve decides from --store, the environment and config.toml of dir, in this
	// order. Nil without an error is the workspace directory.
	Resolve func(flag, dir string) (StatePlace, error)
	// Parse is the place a location names, for the commands that change it. The
	// second result is the location as config.toml keeps it, "" for the directory
	// dir itself.
	Parse func(location, dir string) (StatePlace, string, error)
	// RemoveRetired deletes the sealed copies that a move set aside beside the
	// workspace file named, when they are the given workspace in exactly the given
	// state. It returns the names of the other copies that were set aside there.
	RemoveRetired func(file, workspace string, h Head) (older []string, err error)
	// Step, when set, is called between the steps of a move: a test ends the
	// process there.
	Step func(name string)
}

// StateRequest is how a command wants the state.
type StateRequest struct {
	Write          bool
	AcceptRollback bool
	Note           func(string)
	// Known, when set, is a head the operator recorded elsewhere: the state must
	// contain it.
	Known *Head
	// Pin, when set, names the key of the signed checkpoint the place must have; the
	// state must contain that checkpoint.
	Pin *checkpoint.LongPin
	// Session: the command runs this identity's link to its peers, of which a
	// workspace has one at a time, wherever it runs. SessionMayBeElsewhere asks for
	// the workspace all the same when another computer runs it
	// (SharedState.SessionElsewhere says so).
	Session bool
	// Try: this computer sees the place for the first time, so whether the place
	// keeps two writers apart is tried first.
	Try                   bool
	SessionMayBeElsewhere bool
}

// StatePlace is a place that holds, or can hold, a workspace.
type StatePlace interface {
	String() string
	// OnThisComputer is the workspace file when the state is a file here that is
	// opened in place.
	OnThisComputer() (file string, ok bool)
	Open(ctx context.Context, r StateRequest) (StateSession, error)
	Report(ctx context.Context) (StateReport, error)
	// CheckArrival refuses, before a credential is asked, a workspace this place
	// would not take.
	CheckArrival(ctx context.Context, file string) error
	// Arrive moves the workspace here: file is a verified sealed copy of it and
	// from is where it leaves, closed by the call.
	Arrive(ctx context.Context, file string, from StateSession) error
}

// StateSession is the state while one command runs.
type StateSession interface {
	// File is the sealed file the command works on.
	File() string
	// Scratch is a private directory that lives as long as the session.
	Scratch() string
	Close(ctx context.Context) error
}

// SharedState is a StateSession whose workspace other computers and commands use
// too. A StateSession that is not one is a file of this computer, which the store
// shares by itself.
type SharedState interface {
	StateSession
	// SessionElsewhere is not nil when the session was asked for and runs in another
	// place; it matches uidesk.ErrElsewhere.
	SessionElsewhere() error
	// Share gives up the exclusive right to write: from then on st, the open store of
	// this session, writes in turns.
	Share(ctx context.Context, st SealedStore) (Turns, error)
}

// Turns is a shared workspace while a session or the live lists hold it open.
type Turns interface {
	mailsession.Turns
	// Stop publishes what is on its way and writes no more. It comes before the
	// store is closed.
	Stop(ctx context.Context)
}

// linkCommands run the link of this identity to its peers.
var linkCommands = map[string]bool{"session": true, "serve": true, "party serve": true, "party connect": true}

// StateReport is what can be told of a place without a credential.
type StateReport struct {
	Workspace string
	Retired   bool
	Holder    string // who holds it, "" for nobody
	Session   string // where its session runs, "" for nowhere
	Newest    *Head  // the newest state this computer saw, nil for none
	// Checkpoint is the signed one at the place, nil for none.
	Checkpoint *StateCheckpoint
}

// StateCheckpoint is what the signed checkpoint beside a state says. Its signature
// is by the key named; whose key that is, a pin or the workspace says.
type StateCheckpoint struct {
	Head    Head
	Time    time.Time
	KeyHash []byte
}

// CheckpointedState is a StateSession whose place keeps a signed checkpoint.
type CheckpointedState interface {
	StateSession
	// Checkpoint is the one the state was compared with, nil for none.
	Checkpoint() *StateCheckpoint
	// StoreCheckpoint replaces it with a signed one of the state of this session.
	StoreCheckpoint(ctx context.Context, object []byte) error
}

// ErrNotStored: the change was not stored where the workspace is.
var ErrNotStored = errors.New("the change was NOT stored: the workspace is as it was before it")

// NotStored is an ErrNotStored that keeps err and says why.
func NotStored(why string, err error) error { return &notStored{why: why, err: err} }

type notStored struct {
	why string
	err error
}

func (e *notStored) Error() string        { return ErrNotStored.Error() + ": " + e.why }
func (e *notStored) Unwrap() error        { return e.err }
func (e *notStored) Is(target error) bool { return target == ErrNotStored }

// The classes of a command when the state is not on this computer.
const (
	// StateNone: the command does not open the workspace.
	StateNone = "none"
	// StateReads: it changes nothing, so it needs no lease.
	StateReads = "reads"
	// StateWrites: it changes the workspace, or may.
	StateWrites = "writes"
	// StateRefused: it works on the workspace file itself, or was not proven here.
	StateRefused = "refused"
)

// stateAccessTable lists every command of the tree. A command missing here is
// refused (it fails closed), and a test walks the tree to see that none is
// missing. A command wrongly listed as reading fails at its first write: its
// handle is read-only.
var stateAccessTable = func() map[string]string {
	m := map[string]string{}
	for class, paths := range map[string][]string{
		StateNone: {
			"version", "toolchain check", "help", "completion bash", "completion fish", "completion powershell", "completion zsh",
			"tui",                                                                  // each command it runs is a command of its own
			"tx witness show",                                                      // it reads a file, not the workspace
			"party card scan",                                                      // it writes a file, and checks nothing against the workspace
			"node-keys",                                                            // it only says that the word must come first
			"unlock-check",                                                         // the lock screen: it opens what it needs itself
			"relay init", "relay show", "relay allow", "relay deny", "relay serve", // a directory of its own, and no workspace
			"capabilities", "mode set", "provider order", "provider set",
			"offline add", "offline add-drep", "offline attach", "offline clear", "offline extract", "offline info", "offline new",
			"offline witness list",                         // it reads the transfer file, not the workspace
			"store attach", "store location", "store move", // they open what they need themselves
		},
		StateReads: {
			"store slots", "store verify", "store backup", "store backups",
			"store checkpoint", // the checkpoint is not part of the workspace
			"workspace slot list", "workspace policy show", "workspace checkpoint-key show",
			"address", "stake status", "pool status", "drep status", "committee status", "tx status",
			"pool opcert counter", "pool opcert check", "pool descriptor show", "pool metadata show", "pool calidus status",
			"asset show", "catalyst status", "stake export-key", "wallet export-key", "drep export-key", "policy export-key", "committee keys export-key-cold", "committee keys export-key-hot", "wallet shared show", "poll show", "vote tally", "party list", "party events", "party hold list", "inbox", "inbox list", "list", "lost", "status",
			"desk",
		},
		StateRefused: {"init", "store restore", "store convert", "workspace migrate"},
		StateWrites: {
			"action create", "action submit",
			"session", "serve", "message", "inbox read", "inbox delete", "inbox import", "outbox", "outbox list", "outbox retry", "outbox remove", "outbox export",
			"relay pass", "relay check", "party hold allow", "party hold deny", "party hold offer", "party hold withdraw",
			"party proof send", "party proof ask", "party proof accept", "party proof reject", "party proof revoke",
			"asset burn", "asset meta check", "asset meta generate", "asset mint", "asset settle",
			"catalyst key new", "catalyst key qrcode", "catalyst register",
			"committee authorize", "committee keys generate-cold", "committee keys generate-hot", "committee keys import-key-cold", "committee keys import-key-hot", "committee merge", "committee rename", "committee resign",
			"drep import-key", "drep keys generate", "drep merge", "drep register", "drep rename", "drep retire",
			"key convert", "node export", "offline execute", "offline witness add", "offline witness import", "offline witness sign",
			"party access", "party approve", "party bind", "party card access", "party card export", "party card import", "party card list", "party challenge", "party connect", "party cosign", "party enroll", "party export", "party inbox import", "party init", "party outbox export", "party prove",
			"party outbox retry", "party outbox status", "party refuse", "party request export", "party request queue", "party requests", "party review",
			"party revoke", "party rotate", "party rotation accept", "party rotation list", "party rotation reject", "party scope", "party serve", "party show",
			"policy import-key", "policy merge", "policy new", "policy rename", "poll answer", "poll submit",
			"pool bls generate", "pool calidus new", "pool calidus register-metadata", "pool calidus sign", "pool cert generate", "pool descriptor new", "pool descriptor set",
			"pool export-info", "pool export-key", "pool import", "pool import-key", "pool kes generate", "pool keys generate", "pool merge", "pool opcert issue", "pool opcert new-counter",
			"pool register", "pool rename", "pool retire", "pool retire-cert", "pool vrf generate",
			"pool witness assign", "pool witness clear", "pool witness export", "pool witness import", "pool witness info", "pool witness sign", "pool witness status",
			"provider token clear", "provider token set",
			"stake delegate", "stake delegation-cert", "stake deregister", "stake import-key", "stake register", "stake vote-delegate", "stake vote-delegation-cert",
			"store passphrase change", "store purge-retired", "store recover", "store recovery-key new",
			"tx settle", "tx witness assign", "tx witness clear", "tx witness export", "tx witness import", "tx witness list", "tx witness send", "tx witness sign", "tx witness status", "tx witness tell", "vote create", "vote submit",
			"wallet claim-rewards", "wallet import-key", "wallet merge", "wallet new", "wallet rename", "wallet send", "wallet send-assets", "wallet shared claim-rewards", "wallet shared delegate", "wallet shared deregister", "wallet shared new", "wallet shared send",
			"workspace checkpoint-key enroll", "workspace checkpoint-key remove", "workspace export", "workspace import", "workspace policy set", "workspace rotate",
			"workspace slot add-backend", "workspace slot add-fido2", "workspace slot remove",
		},
	} {
		for _, p := range paths {
			m[p] = class
		}
	}
	return m
}()

// StateAccess is the class of a command when the state is not on this computer.
func StateAccess(c *cobra.Command) string {
	if v, ok := stateAccessTable[commandPath(c)]; ok {
		return v
	}
	return StateRefused
}

// StateListed reports whether the command is in the classification table.
func StateListed(c *cobra.Command) bool {
	_, ok := stateAccessTable[commandPath(c)]
	return ok
}

// noStateFile is the path of the workspace file for a command that was given no
// session: it names nothing, so a file left in the directory is never opened
// in place of the workspace.
var noStateFile = filepath.Join(os.DevNull, WorkspaceFile)

// stateSetup finds the state for this command and, when it is somewhere else,
// opens a session on it. It runs before anything is asked.
func (a *app) stateSetup(cmd *cobra.Command) error {
	if a.d.State.Resolve == nil || StateAccess(cmd) == StateNone {
		return nil
	}
	if a.loan != nil { // the session found it and holds it
		a.place = a.loan.r.a.place
		return nil
	}
	if a.upstream || a.inLayout() {
		if a.storeFlag != "" {
			return errors.New("--store does not go with a sealed layout or a plain directory: -C names what is opened")
		}
		return nil
	}
	pl, err := a.d.State.Resolve(a.storeFlag, a.workspace)
	if err != nil || pl == nil {
		return err
	}
	a.place = pl
	if f := cmd.Flags().Lookup(checkFlag); f != nil && f.Value.String() == "true" && commandPath(cmd) == "serve" {
		return nil // a preflight: it looks at the place and opens nothing
	}
	class := StateAccess(cmd)
	if class == StateRefused {
		return fmt.Errorf("%q does not work on a workspace kept at %s; nothing was asked or changed. %s", commandPath(cmd), safe(pl.String()), a.elsewhereAdvice(commandPath(cmd), pl))
	}
	if !exists(a.configPath()) {
		return fmt.Errorf("%s has no %s for the workspace at %s. Set this computer up for it once with: spo store attach %s --network <name>", a.workspace, configFile, safe(pl.String()), pl)
	}
	if f := cmd.Flags().Lookup("backup"); f != nil && f.Changed && commandPath(cmd) == "store verify" {
		return nil // the backup file only
	}
	link := linkCommands[commandPath(cmd)]
	if f := cmd.Flags().Lookup("link"); f != nil && f.Changed && commandPath(cmd) == "party rotate" {
		link = f.Value.String() == "true"
	}
	s, err := pl.Open(cmd.Context(), StateRequest{Write: class == StateWrites, AcceptRollback: a.acceptRollback, Note: a.note,
		Session: link, SessionMayBeElsewhere: a.d.Shared != nil && commandPath(cmd) == "session"})
	if hint := a.moveHint(); errors.Is(err, wsstate.ErrRetired) && hint != "" {
		return &explained{err: err, msg: "the workspace was moved away from this location: " + hint}
	}
	if err != nil {
		return err
	}
	a.state, a.stateClass = s, class
	return nil
}

// share makes the workspace of a command that stays open one that every other
// command and computer can write meanwhile. A nil Turns is a workspace on this
// computer, where that is so already.
func (a *app) share(ctx context.Context, s *session) (mailsession.Turns, func(), error) {
	sh, ok := a.state.(SharedState)
	if !ok || a.stateClass != StateWrites {
		return nil, func() {}, nil
	}
	t, err := sh.Share(ctx, s.Sealed)
	if err != nil {
		return nil, nil, err
	}
	a.sharing = true
	return t, func() { t.Stop(ctx) }, nil
}

// elsewhereAdvice is the next step after a command of the class StateRefused.
func (a *app) elsewhereAdvice(path string, pl StatePlace) string {
	at := safe(pl.String())
	there := func(run string) string {
		return fmt.Sprintf("It works on the workspace file itself, so bring the workspace here, run it, and move the workspace back: spo store move %s, then %s, then spo store move %s", safe(a.workspace), run, at)
	}
	switch path {
	case "init":
		return fmt.Sprintf("To use the workspace that is there on this computer: spo store attach %s --network <name>. To make a new one: run spo init with -C and another directory (and without --store or SPO_STORE), and then, there, spo store move <location>", at)
	case "store restore":
		return there("spo store restore <backup>") + ". Every computer then has to accept the older state once, with --accept-rollback"
	case "store convert", "workspace migrate":
		return there("spo " + path)
	}
	return there("the command")
}

func (a *app) note(s string) { fmt.Fprintln(a.d.Err, "note: "+textsafe.Text(s)) }

// closeState ends the session of the command, whatever way the command ended.
func (a *app) closeState(ctx context.Context, errp *error) {
	s := a.state
	if s == nil {
		return
	}
	a.state = nil
	if err := s.Close(context.WithoutCancel(ctx)); err != nil {
		a.note(err.Error())
	}
	if errp != nil && errors.Is(*errp, ErrRolledBack) {
		*errp = &explained{err: *errp, msg: "the location gave an older state than the newest one this computer saw, or one that parted from it. Nothing was changed. The storage may be answering with an old object, or somebody put an old one there: run the command again, and compare `spo store location` with another computer. Only if the older state is the one you want (you restored it on purpose), run the command once with --accept-rollback"}
	}
}

// explainState is the advice for the errors of a workspace that is elsewhere.
func explainState(err error) (string, bool) {
	switch {
	case errors.Is(err, ErrNotStored):
		why := ""
		switch {
		case errors.Is(err, wsstate.ErrFenced), errors.Is(err, stateport.ErrSuperseded):
			why = "another computer took the workspace over in the meantime"
		case errors.Is(err, workstate.ErrStandardPolicy):
			why = workstate.ErrStandardPolicy.Error()
		default:
			why = "it could not be stored"
			var ns *notStored
			if errors.As(err, &ns) {
				why = textsafe.Text(ns.why)
			}
		}
		return ErrNotStored.Error() + " (" + why + "). If the command also did something outside the workspace (submitted a transaction, wrote a file), that is NOT recorded: check it before you run the command again", true
	case errors.Is(err, workstate.ErrBehindCheckpoint):
		return textsafe.Text(err.Error()) + ". Nothing was changed. The storage may be answering with an old object, or somebody put an old one there: run the command again, and compare with another computer (there: spo store verify). A versioned bucket can bring the newest object `state` back. Only if the older state is the one you want (you restored it on purpose), run the command once with --accept-rollback, which also removes that checkpoint", true
	case errors.Is(err, workstate.ErrCheckpointDamaged):
		return textsafe.Text(err.Error()) + ". The state was not used. A versioned bucket can bring the object `checkpoint` back; or compare the state with another computer (there: spo store verify), then run the command once with --accept-rollback, which removes the checkpoint, and sign a new one: spo store checkpoint", true
	case errors.Is(err, workstate.ErrNotContained):
		return textsafe.Text(err.Error()) + ". Nothing was changed. Run `spo store verify` on the computer the head is from and compare again; if that one still shows this head, the location serves the two of you different states: do not use the one it gave here", true
	case errors.Is(err, workstate.ErrPin):
		return textsafe.Text(err.Error()) + ". Nothing was changed. Compare the pin with `spo workspace checkpoint-key show` on a computer that has the workspace; a head it shows can be given with --head instead of --pin", true
	case errors.Is(err, wsstate.ErrRetired):
		return "the workspace was moved away from this location (spo store move), so it is not opened here. If the variable SPO_STORE or --store names it, drop that; otherwise point this computer at its new place: spo store attach <location>", true
	}
	return "", false
}

func (a *app) storeLocation() *cobra.Command {
	return &cobra.Command{
		Use:   "location",
		Short: "Show where the workspace's sealed state is, who holds it, and what this computer keeps",
		Long: `Show the location of the sealed workspace and, when it is not on this computer,
the workspace id, whether a computer holds it for writing now, and the newest
state this computer saw. No credential is asked and nothing is changed.

The location is --store, else the variable SPO_STORE, else [store] location in
config.toml, else the workspace directory itself.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pl, err := a.resolvePlace()
			if err != nil {
				return err
			}
			w := a.d.Out
			if hint := a.moveHint(); hint != "" {
				fmt.Fprintf(w, "Interrupted: %s\n", hint)
			}
			if pl == nil {
				fmt.Fprintf(w, "State: %s (this computer)\n", filepath.Join(a.workspace, WorkspaceFile))
				return nil
			}
			fmt.Fprintf(w, "State: %s\n", safe(pl.String()))
			if f, ok := pl.OnThisComputer(); ok {
				fmt.Fprintf(w, "File: %s (this computer)\n", f)
				return nil
			}
			r, err := pl.Report(cmd.Context())
			if err != nil {
				return safeError(err)
			}
			fmt.Fprintf(w, "Workspace id: %s\n", r.Workspace)
			switch {
			case r.Retired:
				fmt.Fprintln(w, "Status: moved away; it is not opened here any more")
			case r.Holder != "":
				fmt.Fprintf(w, "Status: held for writing by %s\n", textsafe.Text(r.Holder))
			default:
				fmt.Fprintln(w, "Status: free")
			}
			if r.Session != "" {
				fmt.Fprintf(w, "Session: runs at %s; other commands work beside it\n", textsafe.Text(r.Session))
			}
			if r.Newest != nil {
				fmt.Fprintf(w, "Newest state this computer saw: %s\n", headLine(*r.Newest))
			} else {
				fmt.Fprintln(w, "Newest state this computer saw: none, so an older state served by the location would not be noticed")
			}
			if c := r.Checkpoint; c != nil {
				fmt.Fprintf(w, "Signed checkpoint: %s, signed %s by key %x\n", headLine(c.Head), c.Time.UTC().Format(time.RFC3339), c.KeyHash)
			} else {
				fmt.Fprintln(w, "Signed checkpoint: none (spo store checkpoint makes one)")
			}
			fmt.Fprintf(w, "Kept on this computer: %s and the record of the newest state seen, in %s. The sealed copy a command works on is removed when it ends.\n", configFile, a.workspace)
			return nil
		},
	}
}

func (a *app) resolvePlace() (StatePlace, error) {
	if a.d.State.Resolve == nil {
		return nil, errors.New("this build keeps the state in the workspace directory only")
	}
	if a.upstream || a.inLayout() {
		return nil, errors.New("this command works on a sealed workspace, not on a sealed layout or a plain directory")
	}
	return a.d.State.Resolve(a.storeFlag, a.workspace)
}

// noStoreFlag: a command that changes [store] is not told the location twice.
func (a *app) noStoreFlag(what string) error {
	if a.storeFlag != "" {
		return fmt.Errorf("--store does not go with this command: %s", what)
	}
	return nil
}

func (a *app) storeAttach() *cobra.Command {
	var network, mode, device, known, pin string
	cmd := &cobra.Command{
		Use:   "attach <location> [--network <name>]",
		Short: "Set this computer up for a workspace that is kept elsewhere",
		Long: `Set the directory -C up for the workspace at <location> (s3://bucket/prefix, or a
directory of this computer): open it once, read-only, with your credential, then
write the location to config.toml and record the state that was seen. The
workspace itself is not changed.

config.toml is never fetched from the location: it names the network and the servers
this computer talks to, and an unlock backend among them, so whoever controls the
location must not choose it. Without a config.toml here, --network makes one.

A computer that has seen a state notices when the location serves an older one. A
computer that is attached for the first time CANNOT: it has nothing to compare
with. Give --head with the chain head another computer shows (spo store verify,
or "Newest state" of spo store location) and the state must contain it; or give
--pin with the long-lived pin of the workspace's checkpoint key (spo workspace
checkpoint-key show) and the location must have a checkpoint signed by that key,
which the state must contain. With :SEQUENCE at its end the pin refuses a
checkpoint older than that. With both, both must hold.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			if err := a.mayMoveState(); err != nil {
				return err
			}
			if err := a.noStoreFlag("the location is its argument"); err != nil {
				return err
			}
			pl, loc, err := a.d.State.Parse(args[0], a.workspace)
			if err != nil {
				return err
			}
			if loc == "" {
				return errors.New("that is the workspace directory itself: remove the [store] section of config.toml to use the workspace in it")
			}
			if exists(filepath.Join(a.workspace, WorkspaceFile)) {
				return fmt.Errorf("%s holds a workspace of its own (%s); attach in another directory, or move this one with: spo store move %s", a.workspace, WorkspaceFile, args[0])
			}
			req := StateRequest{AcceptRollback: a.acceptRollback, Note: a.note, Try: true}
			if known != "" {
				if req.Known, err = parseHead(known); err != nil {
					return err
				}
			}
			if pin != "" {
				p, err := checkpoint.ParseLongPin(pin)
				if err != nil {
					return err
				}
				req.Pin = &p
			}
			cfg, haveCfg, err := a.attachConfig(network, mode)
			if err != nil {
				return err
			}
			cfg.Store = &StoreConfig{Location: loc, Device: device}
			if err := os.MkdirAll(a.workspace, 0o700); err != nil {
				return err
			}
			s, err := pl.Open(cmd.Context(), req)
			if err != nil {
				return safeError(err)
			}
			a.place, a.state = pl, s
			ws, err := a.openSealed(cmd.Context())
			if err != nil {
				return err
			}
			head := ws.Sealed.Head()
			if err := ws.Close(); err != nil {
				return err
			}
			if haveCfg {
				err = a.saveConfig(cfg)
			} else {
				err = a.d.Config.Create(a.workspace, cfg)
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(a.d.Out, "Attached %s to the workspace at %s.\nIts state: %s\n", a.workspace, safe(pl.String()), headLine(head))
			if pin != "" {
				c := s.(CheckpointedState).Checkpoint()
				fmt.Fprintf(a.d.Out, "It contains the checkpoint of sequence %d, signed %s by the pinned key. A change made after that checkpoint and withheld by the location would not show here: compare the state with another computer when in doubt (spo store verify).\n", c.Head.Seq, c.Time.UTC().Format(time.RFC3339))
			} else if known == "" {
				fmt.Fprintln(a.d.Out, "Compare this with what another computer shows (spo store verify): this computer had nothing to compare it with. From now on it notices an older state.")
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&network, "network", "", "network for a new config.toml when the directory has none")
	cmd.Flags().StringVar(&mode, "mode", ModeOffline, "mode for a new config.toml: offline, light or online (light needs a provider; set it afterwards)")
	cmd.Flags().StringVar(&device, "device", "", "a name for this computer that others see while it holds the workspace (1 to 32 of A-Z a-z 0-9 . _ -); none is sent unless given")
	cmd.Flags().StringVar(&known, "head", "", "SEQUENCE:MAC of a state you know; one that does not contain it is refused")
	cmd.Flags().StringVar(&pin, "pin", "", "the long-lived pin <workspace id>:ck:<key hash>[:<minimum sequence>]; a state that does not contain a checkpoint signed by that key is refused")
	return cmd
}

func (a *app) mayMoveState() error {
	if a.d.State.Parse == nil {
		return errors.New("this build keeps the state in the workspace directory only")
	}
	if a.upstream || a.inLayout() {
		return errors.New("this command works on a sealed workspace, not on a sealed layout or a plain directory")
	}
	return nil
}

// attachConfig is the config.toml to write: the one that is there, or a new one.
func (a *app) attachConfig(network, mode string) (WorkspaceConfig, bool, error) {
	cfg, err := a.d.Config.Load(a.workspace)
	switch {
	case err == nil:
		if network != "" && network != cfg.Network {
			return cfg, true, fmt.Errorf("%s names the network %s, not %s", a.configPath(), cfg.Network, network)
		}
		if cfg.RewriteRefusal != nil {
			return cfg, true, cfg.RewriteRefusal
		}
		return cfg, true, nil
	case !errors.Is(err, os.ErrNotExist):
		return cfg, false, err
	case network == "":
		return cfg, false, errors.New("--network is required (mainnet, preprod or preview): this directory has no config.toml, and the location's settings are never used")
	}
	preset, err := a.requirePreset(network)
	if err != nil {
		return cfg, false, err
	}
	if mode != ModeOffline && mode != ModeOnline {
		return cfg, false, errors.New("--mode for a new config.toml is offline or online; for light, attach first and then run: spo provider set koios, spo mode set light")
	}
	return WorkspaceConfig{Network: preset.Name, Mode: mode}, false, nil
}

// parseHead reads SEQUENCE:MAC.
func parseHead(s string) (*Head, error) {
	seq, mac, ok := strings.Cut(strings.TrimSpace(s), ":")
	n, err := strconv.ParseUint(seq, 10, 64)
	b, merr := hex.DecodeString(mac)
	if !ok || err != nil || merr != nil || len(b) != 32 {
		return nil, errors.New("--head is SEQUENCE:MAC, the two values spo store verify prints as the chain head (64 hex digits after the colon)")
	}
	return &Head{Seq: n, MAC: b}, nil
}

func (a *app) storeMove() *cobra.Command {
	var yes, keep bool
	var device string
	cmd := &cobra.Command{
		Use:   "move <location> [--device NAME] [--keep-old] [--yes]",
		Short: "Move the workspace to another location, and leave one copy in use",
		Long: `Move the sealed workspace to <location>: s3://bucket/prefix, or a directory of
this computer (the one -C names brings it back).

The workspace is opened and verified with your credential, a sealed copy is
written to the new location and read back, the old place is retired so that no
command opens it any more, and config.toml is changed to name the new one. Then the
old file on this computer is deleted: it is a sealed copy that no later change of
the passphrase or rotation reaches. --keep-old keeps it, as
workspace.spo.moved-SEQUENCE. A bucket keeps the last sealed copy, marked as moved
away.

A move that is interrupted leaves the workspace in one place, and a note of it in
the directory (workspace.spo.move). Give the same command again to finish it.

A bucket holds sealed bytes only. Its operator learns their size, when they change
and the device names you chose. The workspace must be under the hardware or strict
policy: a bucket holder could guess a passphrase offline. config.toml, the transfer
file, exported files and party folders stay on this computer.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			if err := a.mayMoveState(); err != nil {
				return err
			}
			if err := a.noStoreFlag("it moves the workspace config.toml names, and changes config.toml"); err != nil {
				return err
			}
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			if cfg.RewriteRefusal != nil {
				return cfg.RewriteRefusal
			}
			to, loc, err := a.d.State.Parse(args[0], a.workspace)
			if err != nil {
				return err
			}
			switch r, err := a.readMove(); {
			case err != nil:
				return err
			case r != nil && r.To == to.String():
				if done, err := a.finishMove(ctx, *r, cfg, to, loc, device, keep); err != nil || done {
					return err
				}
			}
			from, err := a.d.State.Resolve("", a.workspace)
			if err != nil {
				return err
			}
			if from == nil {
				if from, _, err = a.d.State.Parse(a.workspace, a.workspace); err != nil {
					return err
				}
			}
			if to.String() == from.String() {
				return fmt.Errorf("the workspace is at %s already", safe(to.String()))
			}
			s, err := from.Open(ctx, StateRequest{Write: true, AcceptRollback: a.acceptRollback, Note: a.note})
			if hint := a.moveHint(); errors.Is(err, wsstate.ErrRetired) && hint != "" {
				return errors.New(hint)
			}
			if err != nil {
				return safeError(err)
			}
			a.place, a.state = from, s
			if !exists(s.File()) {
				if hint := a.moveHint(); hint != "" {
					return errors.New(hint)
				}
				return fmt.Errorf("no workspace at %s", safe(from.String()))
			}
			// what needs no credential is refused before one is asked
			if err := to.CheckArrival(ctx, s.File()); err != nil {
				return safeError(err)
			}
			ok, err := a.confirm(ctx, fmt.Sprintf("Move the workspace from %s to %s?", safe(from.String()), safe(to.String())), yes)
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("nothing was moved")
			}
			copyFile := filepath.Join(s.Scratch(), "move.spo")
			defer os.Remove(copyFile)
			// a copy that an interrupted move left at the new place is verified as well
			there, _ := to.OnThisComputer()
			head, err := a.sealedCopy(ctx, copyFile, there)
			if err != nil {
				return err
			}
			id, at, err := a.d.Sealed.InspectHead(copyFile)
			if err != nil || !sameHead(at, head) {
				return fmt.Errorf("the copy to move is not the state that was read; nothing was moved (%v)", err)
			}
			workspace := hex.EncodeToString(id)
			if err := a.writeMove(moveRecord{From: from.String(), To: to.String(), Workspace: workspace, Sequence: head.Seq, HeadMAC: hex.EncodeToString(head.MAC), Device: device, KeepOld: keep}); err != nil {
				return fmt.Errorf("nothing was moved: %w", err)
			}
			a.step("noted")
			a.state = nil // Arrive closes it, also when it fails
			if err := to.Arrive(ctx, copyFile, s); err != nil {
				if gone, lerr := left(context.WithoutCancel(ctx), from); lerr == nil && !gone && !errors.Is(err, workstate.ErrTwoCopies) {
					os.Remove(a.movePath()) // nothing was moved, so there is nothing to finish
				}
				return safeError(moveAdvice(err, from, to))
			}
			a.step("retired")
			return a.moved(ctx, workspace, head, head, cfg, from, to, loc, device, keep)
		},
	}
	cmd.Flags().StringVar(&device, "device", "", "a name for this computer that others see while it holds the workspace (1 to 32 of A-Z a-z 0-9 . _ -); none is sent unless given")
	cmd.Flags().BoolVar(&keep, "keep-old", false, "keep the old file on this computer, set aside as workspace.spo.moved-SEQUENCE, instead of deleting it once the new copy is verified")
	cmd.Flags().BoolVar(&yes, "yes", false, "do not ask for confirmation")
	return cmd
}

// sealedCopy writes a verified sealed copy of the open workspace and closes it. A
// file at there, when there is one, is verified with the same credential.
func (a *app) sealedCopy(ctx context.Context, dest, there string) (_ Head, err error) {
	defer a.destroyPINs()
	s, err := a.openSealed(ctx)
	if err != nil {
		return Head{}, err
	}
	defer s.closeInto(&err)
	h, err := s.Sealed.BackupWithHead(ctx, dest)
	if err != nil {
		return Head{}, err
	}
	if _, err := a.verifyCopy(s, dest); err != nil {
		return Head{}, fmt.Errorf("the copy to move does not verify; nothing was moved: %w", err)
	}
	if there != "" && exists(there) {
		if _, err := a.verifyCopy(s, there); err != nil {
			return Head{}, fmt.Errorf("the workspace file that is already at the new place does not verify; nothing was moved: %w", err)
		}
	}
	return h, nil
}

func moveAdvice(err error, from, to StatePlace) error {
	if !errors.Is(err, workstate.ErrTwoCopies) {
		return err
	}
	return fmt.Errorf("%w. Use only ONE of them. config.toml still names %s. Run `spo store location`: if it says the workspace was moved away, run `spo store attach %s`; if not, nothing is lost, and the copy at %s must not be used: run the move again to replace it", err, from, to, to)
}
