package custody

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

// files is a directory that writes down what it is asked to change.
type files struct {
	s       *store
	has     map[custodyport.WorkspaceFile]bool
	id      string
	noDir   error
	noMark  error
	removed []custodyport.WorkspaceFile
}

func (f *files) MakeDir() error                       { return f.noDir }
func (f *files) Has(n custodyport.WorkspaceFile) bool { return f.has[n] }
func (f *files) Unfinished() string                   { return f.id }
func (f *files) Remove(ns ...custodyport.WorkspaceFile) {
	f.s.add("remove " + fmt.Sprint(ns))
	for _, n := range ns {
		delete(f.has, n)
		f.removed = append(f.removed, n)
	}
}
func (f *files) Mark(u custodyport.Unfinished) error {
	f.s.add("mark " + u.Policy + " " + u.ID + " " + u.Started.Format(time.RFC3339))
	if f.noMark == nil {
		f.has[marker] = true
	}
	return f.noMark
}

// Whatever the marker, the file and the operator say, init asks to remove a sealed file
// only when it is the first workspace of an interrupted run and the operator agrees.
//
// spec: SPO-Xunlock-PRE-035
func TestAWorkspaceIsRemovedOnlyWhenItIsUnfinishedAndTheOperatorAgrees(t *testing.T) {
	fresh := []custodyport.Slot{{Kind: "passphrase"}, {Kind: "recovery"}}
	stop := errors.New("no terminal")
	n, removals := 0, 0
	for _, has := range [][]custodyport.WorkspaceFile{{}, {sealed}, {settings}, {marker}, {sealed, settings}, {sealed, marker}, {settings, marker}, {sealed, settings, marker}} {
		for _, id := range []string{"0102", "", "09"} {
			for _, policy := range []string{"standard", "hardware", "strict", ""} {
				for _, unreadable := range []error{nil, errors.New("not a workspace")} {
					for _, records := range []int{0, 1} {
						for _, audit := range []int{0, 1, 2} {
							for _, slots := range [][]custodyport.Slot{fresh, nil, {fresh[0], fresh[0]}, append(slices.Clone(fresh), custodyport.Slot{Kind: "fido2-hmac"})} {
								for _, answer := range []struct {
									ok  bool
									err error
								}{{true, nil}, {false, nil}, {false, stop}} {
									n++
									f := &files{s: &store{t: t}, id: id, has: map[custodyport.WorkspaceFile]bool{}}
									for _, h := range has {
										f.has[h] = true
									}
									asked := false
									err := Create{Files: f, Dir: "/ws", File: "/ws/f", Sealed: custodyport.SealedOps{Describe: func(string) (custodyport.WorkspaceInfo, error) {
										return custodyport.WorkspaceInfo{ID: []byte{1, 2}, Policy: policy, Records: records, AuditRows: audit, Slots: slots}, unreadable
									}}}.MakeRoom(ctx, func(context.Context) (bool, error) { asked = true; return answer.ok, answer.err })

									unfinished := slices.Contains(has, sealed) && slices.Contains(has, marker) && id == "0102" && policy == "standard" && unreadable == nil &&
										records == 0 && audit == 1 && len(slots) == 2 && slots[1].Kind == "recovery"
									if asked != unfinished {
										t.Fatalf("%v: asked %v", has, asked)
									}
									if gone := slices.Contains(f.removed, sealed); gone != (unfinished && answer.ok) {
										t.Fatalf("%v %q %q %d %d %v: removed %v", has, id, policy, records, audit, slots, f.removed)
									} else if gone {
										removals++
									} else if slices.Contains(f.removed, settings) {
										t.Fatalf("%v: the settings were removed alone", has)
									}
									if (f.has[sealed] || f.has[settings]) != (err != nil) {
										t.Fatalf("%v: %v with %v there", has, err, f.has)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if removals != 2 {
		t.Errorf("%d removals in %d states, want one with the settings and one without", removals, n)
	}
}

// The question can wait for minutes. A workspace that became a finished one meanwhile,
// by another run in the same directory, is not removed on the answer to a question
// that was about another file.
//
// spec: SPO-Xunlock-PRE-035
func TestWhatChangedWhileTheQuestionWaitedIsKept(t *testing.T) {
	fresh := custodyport.WorkspaceInfo{ID: []byte{1, 2}, Policy: "standard", AuditRows: 1, Slots: []custodyport.Slot{{Kind: "passphrase"}, {Kind: "recovery"}}}
	for name, c := range map[string]struct {
		now        custodyport.WorkspaceInfo
		unreadable error
		keepMarker bool
	}{
		"finished under its policy": {now: custodyport.WorkspaceInfo{ID: []byte{1, 2}, Policy: "hardware", Records: 7, AuditRows: 3, Slots: []custodyport.Slot{{Kind: "fido2-hmac"}, {Kind: "recovery"}}}},
		"another workspace":         {now: custodyport.WorkspaceInfo{ID: []byte{9}, Policy: "standard", AuditRows: 1, Slots: fresh.Slots}, keepMarker: true},
		"it has a record":           {now: custodyport.WorkspaceInfo{ID: []byte{1, 2}, Policy: "standard", Records: 1, AuditRows: 1, Slots: fresh.Slots}, keepMarker: true},
		"it cannot be read":         {now: fresh, unreadable: errors.New("locked"), keepMarker: true},
	} {
		t.Run(name, func(t *testing.T) {
			f := &files{s: &store{t: t}, id: "0102", has: map[custodyport.WorkspaceFile]bool{sealed: true, settings: true, marker: true}}
			info, unreadable := fresh, error(nil)
			err := Create{Files: f, Dir: "/ws", File: "/ws/f", Sealed: custodyport.SealedOps{Describe: func(string) (custodyport.WorkspaceInfo, error) {
				return info, unreadable
			}}}.MakeRoom(ctx, func(context.Context) (bool, error) {
				info, unreadable = c.now, c.unreadable // while the operator reads the question
				return true, nil
			})
			if err == nil || !f.has[sealed] || !f.has[settings] || slices.Contains(f.removed, sealed) || slices.Contains(f.removed, settings) {
				t.Fatalf("err %v, removed %v", err, f.removed)
			}
			if f.has[marker] != c.keepMarker {
				t.Errorf("the marker is there: %v", f.has[marker])
			}
		})
	}
	// and what did not change is removed as before
	f := &files{s: &store{t: t}, id: "0102", has: map[custodyport.WorkspaceFile]bool{sealed: true, settings: true, marker: true}}
	err := Create{Files: f, Dir: "/ws", File: "/ws/f", Sealed: custodyport.SealedOps{Describe: func(string) (custodyport.WorkspaceInfo, error) { return fresh, nil }}}.
		MakeRoom(ctx, func(context.Context) (bool, error) { return true, nil })
	if err != nil || len(f.has) != 0 {
		t.Fatalf("err %v, left %v", err, f.has)
	}
}

func TestMakeRoomWithoutAWayToReadTheFile(t *testing.T) {
	f := &files{s: &store{t: t}, id: "0102", has: map[custodyport.WorkspaceFile]bool{sealed: true, marker: true}}
	if err := (Create{Files: f}).MakeRoom(ctx, nil); !errors.Is(err, errNoSlotTable) || len(f.removed) != 0 {
		t.Errorf("%v %v", err, f.removed)
	}
}

// The files, the keys and the operator in every outcome of a new workspace. The sealed
// file goes only with a workspace that this run made and nobody has a key for.
//
// spec: SPO-Xunlock-PRE-035
func TestWhatANewWorkspaceLeaves(t *testing.T) {
	no := errors.New("no")
	unknown := fmt.Errorf("%w (disk)", custodyport.ErrOutcomeUnknown)
	const (
		mark  = "mark hardware 0102 2026-12-24T10:00:00Z"
		all   = "remove [workspace.spo config.toml workspace.spo.init-pending]"
		made  = "remove [workspace.spo config.toml]"
		done  = "remove [workspace.spo.init-pending]"
		begun = "settings,init PASS"
		turn  = begun + "," + mark + ",open PASS,rotate hardware FIRST,close"
	)
	for _, c := range []struct {
		name   string
		policy string
		set    func(*world)
		want   string // the log
		err    string // how the error ends; "" for none
	}{
		{"standard", "standard", nil, begun + ",tell true,deliver FIRST false", ""},
		{"standard, not delivered", "standard", func(w *world) { w.deliver = no }, begun + ",tell true,deliver FIRST false," + made, "not delivered; run init again"},
		{"standard, shown and not confirmed", "standard", func(w *world) { w.deliver, w.shown = no, true }, begun + ",tell true,deliver FIRST false", "no"},
		{"no directory", "standard", func(w *world) { w.noDir = no }, "", "no"},
		{"no settings", "standard", func(w *world) { w.noSettings = no }, "settings", "no"},
		{"no store", "standard", func(w *world) { w.noInit = no }, begun + ",remove [config.toml workspace.spo.init-pending]", "no"},
		{"hardware", "hardware", func(w *world) { w.after = "hardware" }, turn + "," + done + ",tell true,deliver K2 false", ""},
		{"strict has no key", "strict", func(w *world) { w.after, w.noKey = "strict", true }, strings.ReplaceAll(turn, "hardware", "strict") + "," + done + ",tell true", ""},
		{"not marked", "hardware", func(w *world) { w.noMark = no }, begun + "," + mark + "," + made, "no"},
		{"not read, so not marked", "hardware", func(w *world) { w.describe = no }, begun + "," + made, "no"},
		{"does not open", "hardware", func(w *world) { w.noOpen = no }, begun + "," + mark + ",open PASS," + all, "no. The workspace created by this run was removed"},
		{"the rotation fails", "hardware", func(w *world) { w.rotate, w.noKey = no, true }, turn + "," + all, "no. The workspace created by this run was removed"},
		{"unknown, and it took effect", "hardware", func(w *world) { w.rotate, w.after = unknown, "hardware" }, turn + "," + done + ",tell true,deliver K2 false", ""},
		{"unknown, and it did not", "hardware", func(w *world) { w.rotate = unknown }, turn + "," + all, "the workspace created by this run was removed: run init again"},
		{"unknown, and unreadable", "hardware", func(w *world) { w.rotate, w.later = unknown, no }, turn + ",tell false,deliver K2 true", "removal of the unfinished file"},
		{"unknown, unreadable, no key", "hardware", func(w *world) { w.rotate, w.later, w.noKey = unknown, no, true }, turn + ",tell false", "removal of the unfinished file"},
		{"unknown, unreadable, not delivered", "hardware", func(w *world) { w.rotate, w.later, w.deliver = unknown, no, no }, turn + ",tell false,deliver K2 true", "unfinished file (no)"},
		{"hardware, not delivered", "hardware", func(w *world) { w.after, w.deliver = "hardware", no }, turn + "," + done + ",tell true,deliver K2 false," + all, "not delivered; run init again"},
		{"hardware, shown and not confirmed", "hardware", func(w *world) { w.after, w.deliver, w.shown = "hardware", no, true }, turn + "," + done + ",tell true,deliver K2 false," + all, "not delivered; run init again"},
	} {
		w := &world{store: store{t: t, policy: "standard"}}
		w.files = files{s: &w.store, has: map[custodyport.WorkspaceFile]bool{}}
		if c.set != nil {
			c.set(w)
		}
		pass := buf(t, "PASS")
		err := w.create(c.policy, pass)
		if got := strings.Join(w.log, ","); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, got, c.want)
		}
		if (err == nil) != (c.err == "") || err != nil && !strings.HasSuffix(err.Error(), c.err) {
			t.Errorf("%s: %v", c.name, err)
		}
		var u *UnsettledError
		if open := errors.As(err, &u); open != (w.later != nil) || errors.Is(err, custodyport.ErrOutcomeUnknown) != open {
			t.Errorf("%s: %v is an open question", c.name, err)
		}
		wiped(t, w.keys)
		if text(pass) != "PASS" {
			t.Errorf("%s: the caller's passphrase was destroyed", c.name)
		}
		pass.Destroy()
	}
}

// world is a store that is made, opened, rotated and read, with the directory it is in.
type world struct {
	store
	files
	noSettings, noInit, noOpen, rotate, describe, later, deliver error

	after        string // the policy the rotation leaves
	noKey, shown bool
	rotated      bool
	keys         []*ports.Secret
}

func (w *world) Close() error { w.store.add("close"); return nil }
func (w *world) Rotate(c context.Context, r custodyport.RotateRequest) (*ports.Secret, string, error) {
	proof, err := r.CurrentRecovery.Recovery(c)
	if err != nil {
		return nil, "", err
	}
	defer proof.Destroy()
	w.store.add("rotate " + r.Policy + " " + text(proof))
	w.rotated = true
	if w.after != "" {
		w.policy = w.after
	}
	if w.noKey {
		return nil, "", w.rotate
	}
	return w.key("K2"), "", w.rotate
}

func (w *world) key(s string) *ports.Secret {
	k := buf(w.store.t, s)
	w.keys = append(w.keys, k)
	return k
}

func (w *world) create(policy string, pass *ports.Secret) error {
	return Create{Files: &w.files, Dir: "/ws", File: "/ws/f", Clock: ports.ClockFunc(func() time.Time { return time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC) }),
		Sealed: custodyport.SealedOps{
			Init: func(_ string, p *ports.Secret) (*ports.Secret, error) {
				w.store.add("init " + text(p))
				if w.noInit != nil {
					return nil, w.noInit
				}
				return w.key("FIRST"), nil
			},
			Open: func(_ string, p *ports.Secret, _ custodyport.OpenOptions) (custodyport.SealedStore, error) {
				w.store.add("open " + text(p))
				if w.noOpen != nil {
					return nil, w.noOpen
				}
				return w, nil
			},
			Describe: func(string) (custodyport.WorkspaceInfo, error) {
				err := w.describe
				if w.rotated {
					err = w.later
				}
				return custodyport.WorkspaceInfo{ID: []byte{1, 2}, Policy: w.policy}, err
			},
		}}.Run(ctx, NewWorkspace{Policy: policy, Passphrase: pass, KeyWasShown: w.shown,
		Settings: func() error { w.store.add("settings"); return w.noSettings },
		Tell:     func(made bool) { w.store.add(fmt.Sprint("tell ", made)) },
		Deliver: func(_ context.Context, k *ports.Secret, uncertain bool) error {
			w.store.add(fmt.Sprint("deliver ", text(k), " ", uncertain))
			return w.deliver
		}})
}
