package cli

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mochipool/workbench/spo/internal/platform/textsafe"
)

// moveFile is the note `store move` keeps beside config.toml for as long as it runs,
// so that a move that was cut short can say where the workspace is and be finished.
const moveFile = WorkspaceFile + ".move"

// moveRecord is what moveFile says. It holds no secret, and nothing is opened
// because it says so: the operator names the place again to finish the move.
type moveRecord struct {
	From string `json:"from"` // StatePlace.String of the two places
	To   string `json:"to"`
	// Workspace and the head are what was moved.
	Workspace string `json:"workspace"`
	Sequence  uint64 `json:"sequence"`
	HeadMAC   string `json:"headMac"`
	Device    string `json:"device,omitempty"`
	KeepOld   bool   `json:"keepOld,omitempty"`
}

func (a *app) movePath() string { return filepath.Join(a.workspace, moveFile) }

// readMove returns nil when no move was cut short here.
func (a *app) readMove() (*moveRecord, error) {
	f, err := os.Open(a.movePath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	var r moveRecord
	if err := json.Unmarshal(b, &r); err != nil || r.From == "" || r.To == "" {
		return nil, fmt.Errorf("%s, the note of an interrupted store move, cannot be read. Look for the workspace with spo store location and in the directories you move between, then delete that file", a.movePath())
	}
	return &r, nil
}

func (a *app) writeMove(r moveRecord) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(a.workspace, "."+moveFile+"-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // gone after the rename
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), a.movePath())
	}
	if err != nil {
		return err
	}
	d, err := os.Open(a.workspace)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (a *app) step(name string) {
	if a.d.State.Step != nil {
		a.d.State.Step(name)
	}
}

// moveHint says how to finish a move that was cut short here, "" when none was.
func (a *app) moveHint() string {
	r, err := a.readMove()
	if err != nil {
		return textsafe.Text(err.Error())
	}
	if r == nil {
		return ""
	}
	return fmt.Sprintf("a move of this workspace from %s to %s was interrupted. Nothing is lost: finish it with: spo store move %s", safe(r.From), safe(r.To), safe(r.To))
}

// left reports whether the workspace is not opened at p any more: the file was put
// aside, or the location is marked as moved away.
func left(ctx context.Context, p StatePlace) (bool, error) {
	if f, ok := p.OnThisComputer(); ok {
		return !exists(f), nil
	}
	r, err := p.Report(ctx)
	return r.Retired, err
}

// finishMove ends a move to the place to that was cut short after the old place was
// retired. done is false when the old place still has the workspace: then nothing
// was moved, and the move starts over.
//
// spec: SPO-Xstate-INV-652
func (a *app) finishMove(ctx context.Context, r moveRecord, cfg WorkspaceConfig, to StatePlace, loc, device string, keep bool) (done bool, err error) {
	from, _, err := a.d.State.Parse(r.From, a.workspace)
	if err != nil {
		return false, err
	}
	if gone, err := left(ctx, from); err != nil || !gone {
		return false, safeError(err)
	}
	mac, err := hex.DecodeString(r.HeadMAC)
	if err != nil {
		return false, err
	}
	want := Head{Seq: r.Sequence, MAC: mac}
	a.note("the workspace had left " + from.String() + " when the move was interrupted; finishing it")
	req := StateRequest{AcceptRollback: a.acceptRollback, Note: a.note}
	if file, ok := to.OnThisComputer(); !ok {
		req.Known = &want // the place compares it
	} else if err := a.holds(file, r.Workspace, want); err != nil {
		return false, fmt.Errorf("%s does not hold what was moved there (%w). Nothing was changed; the sealed copy the move set aside is %s.moved-%d in %s, when that was a directory", safe(to.String()), err, WorkspaceFile, r.Sequence, safe(from.String()))
	}
	s, err := to.Open(ctx, req)
	if err != nil {
		return false, safeError(err)
	}
	a.place, a.state = to, s
	ws, err := a.openSealed(ctx)
	if err != nil {
		return false, err
	}
	head := ws.Sealed.Head()
	if err := ws.Close(); err != nil {
		return false, err
	}
	if device == "" {
		device = r.Device
	}
	return true, a.moved(ctx, r.Workspace, want, head, cfg, from, to, loc, device, keep || r.KeepOld)
}

// holds reports as an error why the file is not the workspace in the state want or
// a later one.
func (a *app) holds(file, workspace string, want Head) error {
	if !exists(file) {
		return errors.New("there is no workspace file")
	}
	id, _, err := a.d.Sealed.InspectHead(file)
	if err != nil {
		return err
	}
	if hex.EncodeToString(id) != workspace {
		return errors.New("it is another workspace")
	}
	ok, err := a.d.Sealed.Contains(file, want)
	if err == nil && !ok {
		err = errors.New("it is in another state")
	}
	return err
}

// moved is the end of a move, once the workspace is at to, verified there, and
// retired at from: config.toml names the new place, and only then is the old copy
// removed. was is the state that was moved, now the one at the new place.
//
// spec: SPO-Xstate-INV-651, SPO-Xstate-INV-652
func (a *app) moved(ctx context.Context, workspace string, was, now Head, cfg WorkspaceConfig, from, to StatePlace, loc, device string, keep bool) error {
	if device == "" && cfg.Store != nil {
		device = cfg.Store.Device
	}
	cfg.Store = nil
	if loc != "" {
		cfg.Store = &StoreConfig{Location: loc, Device: device}
	}
	if err := a.saveConfig(cfg); err != nil {
		return fmt.Errorf("the workspace is at %s now, but config.toml could not be changed: set [store] location in it by hand, or run the same move again to finish it (%w)", safe(to.String()), err)
	}
	a.step("configured")
	fmt.Fprintf(a.d.Out, "Moved the workspace to %s.\nIts state: %s\n%s\n", safe(to.String()), headLine(now), headAdvice)
	if _, ok := to.OnThisComputer(); !ok {
		fmt.Fprintf(a.d.Out, "On another computer: spo store attach %s --network %s --head %d:%s\n", to, cfg.Network, now.Seq, hex.EncodeToString(now.MAC))
	}
	if !a.oldCopy(workspace, was, from, keep) {
		return nil // the note stays: the same command tries again
	}
	return os.Remove(a.movePath())
}

// oldCopy removes the sealed copy that the move set aside, or says where it is. It
// reports whether nothing is left to do.
func (a *app) oldCopy(workspace string, was Head, from StatePlace, keep bool) bool {
	const why = "It is sealed as the workspace was when it left: a later change of the passphrase or rotation does not reach it"
	file, ok := from.OnThisComputer()
	if !ok {
		fmt.Fprintf(a.d.Out, "%s keeps its last sealed copy, marked as moved away. %s. Delete the objects there when you no longer want it.\n", safe(from.String()), why)
		return true
	}
	if keep {
		fmt.Fprintf(a.d.Out, "The old copy is kept, as asked: %s.moved-%d. %s. Delete it when you no longer want it.\n", safe(file), was.Seq, why)
		return true
	}
	if a.d.State.RemoveRetired == nil {
		return true
	}
	older, err := a.d.State.RemoveRetired(file, workspace, was)
	if err != nil {
		a.note(fmt.Sprintf("the workspace was moved, but the old copy %s.moved-%d could not be removed (%v). %s. Run the same move again to remove it, or delete it by hand", file, was.Seq, err, why))
		return false
	}
	fmt.Fprintf(a.d.Out, "The new copy was read back and verified, so the old one in %s was removed (--keep-old keeps it).\n", safe(from.String()))
	if len(older) > 0 {
		fmt.Fprintf(a.d.Out, "Sealed copies that earlier moves left there are not touched: %s. Delete them when you no longer want them.\n", textsafe.Text(strings.Join(older, ", ")))
	}
	return true
}

// sameHead reports whether two heads are one.
func sameHead(x, y Head) bool { return x.Seq == y.Seq && bytes.Equal(x.MAC, y.MAC) }
