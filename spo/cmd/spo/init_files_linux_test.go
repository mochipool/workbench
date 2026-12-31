package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
	"github.com/mochipool/workbench/spo/internal/ports/factorport"
)

// What init does with files, in every state it can find or leave: the kernel says
// what is made and removed in the workspace directory, in its order, and the fake
// store beside it when it is asked. The files are real, the store is not.

const (
	initMarker = "workspace.spo.init-pending"
	firstKey   = "AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-FRST"
	policyKey  = "BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-BBBB-LAST"
)

// sealedFiles are the sealed file and what the store keeps beside it.
var sealedFiles = []string{"workspace.spo", "workspace.spo.head", "workspace.spo.head.lock", "workspace.spo-wal", "workspace.spo-shm", "workspace.spo-journal"}

type initWorld struct {
	t           *testing.T
	parent, dir string
	watch       int
	log         []string

	// the file, as Describe reads it
	policy      string
	describeErr error
	id          []byte
	records     int
	audit       int
	slots       []cli.Slot

	initErr, openErr, rotateErr error
	noKey                       bool
	onInit, onRotate            func()
	term                        *fakeTerm
	onAsk                       func()
}

func newInitWorld(t *testing.T) *initWorld {
	t.Helper()
	w := &initWorld{t: t, parent: t.TempDir(), id: []byte{1, 2, 3, 4}, audit: 1,
		slots: []cli.Slot{{Kind: "passphrase"}, {Kind: "recovery"}}, term: &fakeTerm{}}
	w.dir = filepath.Join(w.parent, "ws")
	for _, d := range []string{w.dir, filepath.Join(w.parent, "outside")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	w.outside("config.toml", oldSettings)
	w.outside("workspace.spo", "another workspace")
	w.outside("marker", `{"policy":"hardware","id":"01020304"}`)
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	w.watch = fd
	return w
}

func (w *initWorld) path(name string) string { return filepath.Join(w.dir, name) }

func (w *initWorld) outside(name, content string) string {
	p := filepath.Join(w.parent, "outside", name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		w.t.Fatal(err)
	}
	return p
}

// oldSettings is what tree calls "old settings": init reads config.toml before it looks
// for a workspace, so these must parse.
const oldSettings = "network = \"preview\"\nmode = \"offline\"\n"

func (w *initWorld) put(content string, names ...string) {
	w.t.Helper()
	if content == "old settings" {
		content = oldSettings
	}
	for _, n := range names {
		if err := os.WriteFile(w.path(n), []byte(content), 0o600); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *initWorld) link(name, to string) {
	w.t.Helper()
	os.Remove(w.path(name))
	if err := os.Symlink(to, w.path(name)); err != nil {
		w.t.Fatal(err)
	}
}

func (w *initWorld) mkdir(name string, full bool) {
	w.t.Helper()
	os.Remove(w.path(name))
	if err := os.Mkdir(w.path(name), 0o700); err != nil {
		w.t.Fatal(err)
	}
	if full {
		w.put("in the way", name+"/file")
	}
}

// left is what a run that was killed before its rotation leaves.
func (w *initWorld) left(policy string) {
	w.policy = policy
	w.put("throwaway", sealedFiles...)
	w.put("old settings", "config.toml")
	w.put(`{"policy":"hardware","started":"2026-12-01T00:00:00Z","id":"01020304"}`, initMarker)
}

// drain adds what the kernel saw since the last call.
func (w *initWorld) drain() {
	buf := make([]byte, 64<<10)
	for {
		n, err := unix.Read(w.watch, buf)
		if err != nil || n <= 0 {
			return
		}
		for b := buf[:n]; len(b) >= unix.SizeofInotifyEvent; {
			mask, size := binary.NativeEndian.Uint32(b[4:]), int(binary.NativeEndian.Uint32(b[12:]))
			name := string(bytes.TrimRight(b[unix.SizeofInotifyEvent:unix.SizeofInotifyEvent+size], "\x00"))
			b = b[unix.SizeofInotifyEvent+size:]
			if i := strings.Index(name, ".tmp-"); i >= 0 {
				name = name[:i] + ".tmp"
			}
			switch {
			case mask&unix.IN_CREATE != 0:
				w.log = append(w.log, "make "+name)
			case mask&unix.IN_DELETE != 0:
				w.log = append(w.log, "remove "+name)
			case mask&(unix.IN_MOVED_FROM|unix.IN_MOVED_TO) != 0:
				w.log = append(w.log, "rename "+name)
			}
		}
	}
}

func (w *initWorld) note(s string) { w.drain(); w.log = append(w.log, s) }

type initTerm struct{ w *initWorld }

func (i initTerm) ReadSecret(ctx context.Context, p string) (*secret.Buffer, error) {
	i.w.note("ask: " + p)
	return i.w.term.ReadSecret(ctx, p)
}

func (i initTerm) ReadLine(ctx context.Context, p string) (string, error) {
	i.w.note("ask: " + p)
	if i.w.onAsk != nil {
		i.w.onAsk()
	}
	return i.w.term.ReadLine(ctx, p)
}

type initSealed struct {
	cli.SealedStore
	w *initWorld
}

func (s initSealed) Close() error                           { s.w.note("store: close"); return nil }
func (s initSealed) Policy(context.Context) (string, error) { return s.w.policy, nil }
func (initSealed) AddFIDO2Slot(context.Context, cli.FactorOpen) ([]byte, error) {
	return nil, errors.New("not asked for")
}
func (initSealed) RemoveSlot(context.Context, cli.RemoveSlotRequest) (*secret.Buffer, string, error) {
	return nil, "", errors.New("not asked for")
}
func (s initSealed) Rotate(ctx context.Context, r cli.RotateRequest) (*secret.Buffer, string, error) {
	proof, err := r.CurrentRecovery.Recovery(ctx)
	if err != nil {
		return nil, "", err
	}
	defer proof.Destroy()
	_ = proof.Use(func(b []byte) error {
		if string(b) != firstKey {
			s.w.t.Error("the rotation was not given the key of the first workspace")
		}
		return nil
	})
	s.w.note("store: rotate to " + r.Policy)
	if s.w.onRotate != nil {
		s.w.onRotate()
	}
	if s.w.noKey {
		return nil, "", s.w.rotateErr
	}
	return secret.Take([]byte(policyKey)), "", s.w.rotateErr
}

func (w *initWorld) deps(out *bytes.Buffer) cli.Deps {
	d := newDeps(out, out, initTerm{w})
	d.Factors = struct{ factorport.FactorSource }{}
	d.Sealed.Init = func(path string, pass *secret.Buffer) (*secret.Buffer, error) {
		w.note("store: init " + w.short(path))
		if w.initErr != nil {
			return nil, w.initErr
		}
		for _, n := range sealedFiles {
			if st, err := os.Lstat(w.path(n)); err != nil || !st.IsDir() { // one that could not be removed is in the way
				w.put("sealed", n)
			}
		}
		w.policy, w.id = "standard", []byte{1, 2, 3, 4}
		if w.onInit != nil {
			w.onInit()
		}
		return secret.Take([]byte(firstKey)), nil
	}
	d.Sealed.Open = func(path string, _ *secret.Buffer, _ cli.OpenOptions) (cli.SealedStore, error) {
		w.note("store: open " + w.short(path))
		if w.openErr != nil {
			return nil, w.openErr
		}
		return initSealed{w: w}, nil
	}
	d.Sealed.Describe = func(path string) (cli.WorkspaceInfo, error) {
		w.note("store: describe " + w.short(path))
		if w.describeErr != nil {
			return cli.WorkspaceInfo{}, w.describeErr
		}
		return cli.WorkspaceInfo{Policy: w.policy, ID: w.id, Records: w.records, AuditRows: w.audit, Slots: w.slots}, nil
	}
	return d
}

func (w *initWorld) short(s string) string { return strings.ReplaceAll(s, w.dir, "WS") }

// tree is everything under root but skip, with its mode and content.
func tree(t *testing.T, root, skip string) (out []string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == skip {
			return fs.SkipDir
		}
		rel, _ := filepath.Rel(root, p)
		if rel == "." {
			return nil
		}
		switch d.Type() {
		case 0:
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			s := string(b)
			if strings.HasPrefix(s, `{"policy":"`) && !strings.Contains(s, "2026-12-01") && strings.Contains(s, `"started"`) {
				s = "a marker of this run"
			}
			if s == oldSettings {
				s = "old settings"
			}
			if strings.HasPrefix(s, "# spo workspace configuration") {
				s = "settings of this run"
			}
			out = append(out, rel+": "+s)
		case fs.ModeSymlink:
			to, _ := os.Readlink(p)
			out = append(out, rel+" -> "+filepath.Base(to))
		default:
			out = append(out, rel+": "+d.Type().String())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// run runs init and writes down everything that can be seen of it.
func (w *initWorld) run(keyFD string, args ...string) string {
	w.t.Helper()
	if _, err := unix.InotifyAddWatch(w.watch, w.dir, unix.IN_CREATE|unix.IN_DELETE|unix.IN_MOVED_FROM|unix.IN_MOVED_TO); err != nil {
		w.t.Fatal(err)
	}
	before, live := tree(w.t, w.parent, w.dir), secret.Budget().Live
	var out bytes.Buffer
	w.term.out = &out
	root := cli.NewRoot(w.deps(&out))
	all := append([]string{"-C", w.dir, "init", "--network", "preview"}, args...)
	if keyFD != "" {
		all = append(all, "--recovery-key-fd", keyFD)
	}
	root.SetArgs(all)
	err := root.ExecuteContext(context.Background())
	w.drain()
	if after := tree(w.t, w.parent, w.dir); strings.Join(before, "\n") != strings.Join(after, "\n") {
		w.t.Errorf("something outside the workspace directory was touched:\n%q\n%q", before, after)
	}
	if n := secret.Budget().Live; n != live {
		w.t.Errorf("%d secrets were left, %d before", n, live)
	}
	var b strings.Builder
	for _, l := range w.log {
		fmt.Fprintln(&b, "  "+l)
	}
	noFD := func(s string) string {
		if keyFD == "" {
			return s
		}
		return strings.NewReplacer("descriptor "+keyFD, "descriptor FD", "key-fd "+keyFD, "key-fd FD").Replace(s)
	}
	b.WriteString("output:\n")
	for _, l := range strings.Split(strings.TrimRight(noFD(out.String()), "\n"), "\n") {
		fmt.Fprintln(&b, strings.TrimRight("  "+l, " "))
	}
	e := "none"
	if err != nil {
		e = noFD(err.Error())
		if errors.Is(err, cli.ErrOutcomeUnknown) {
			e += " [an outcome that is unknown]"
		}
	}
	fmt.Fprintf(&b, "error: %s\nleft:\n", e)
	for _, l := range tree(w.t, w.dir, "") {
		fmt.Fprintln(&b, "  "+l)
	}
	return w.short(b.String())
}

// spec: SPO-Xunlock-PRE-035
func TestWhatInitDoesWithFiles(t *testing.T) {
	const good, file, broken, screen = "pipe", "a regular file", "a pipe nobody reads", "terminal"
	hardware := []string{"--fido2-device", "/dev/a", "--policy", "hardware", "--recovery-device", "/dev/b"}
	confirmed := append([]string{"--remove-unfinished"}, hardware...)
	finish := func(w *initWorld) { w.onRotate = func() { w.policy = "hardware" } }
	unknown := func(w *initWorld) { w.rotateErr = fmt.Errorf("%w (disk I/O error)", cli.ErrOutcomeUnknown) }
	leftover := func(w *initWorld) { w.left("standard"); finish(w) }

	var all strings.Builder
	for _, c := range []struct {
		name  string
		key   string // where the recovery key goes
		args  []string
		setup func(w *initWorld)
		// survives: the files of the workspace that was there must all be as they were
		survives bool
	}{
		// standard
		{"standard: finished", good, nil, nil, false},
		{"standard: the recovery key cannot be delivered to its descriptor", broken, nil, nil, false},
		{"standard: the recovery key would go to a file", file, nil, nil, false},
		{"standard: the recovery key is shown and not confirmed", screen, nil, nil, false},
		{"standard: the store cannot be made", good, nil, func(w *initWorld) { w.initErr = errors.New("no space left on device") }, false},
		{"standard: a workspace is there", good, nil, func(w *initWorld) { w.put("throwaway", sealedFiles...); w.put("old settings", "config.toml") }, true},
		{"standard: a sealed file with no settings is there", good, nil, func(w *initWorld) { w.put("throwaway", "workspace.spo") }, true},
		{"standard: settings alone are there", good, nil, func(w *initWorld) { w.put("old settings", "config.toml") }, true},
		{"standard: side files alone are there", good, nil, func(w *initWorld) { w.put("old", sealedFiles[1:]...) }, false},
		{"standard: the sealed file is a dangling link", good, nil, func(w *initWorld) { w.link("workspace.spo", filepath.Join(w.parent, "outside", "none")) }, true},
		{"standard: the settings are a link", good, nil, func(w *initWorld) { w.link("config.toml", filepath.Join(w.parent, "outside", "config.toml")) }, true},

		// a policy, from an empty directory
		{"policy: finished", good, hardware, finish, false},
		{"policy: the store cannot be made", good, hardware, func(w *initWorld) { w.initErr = errors.New("no space left on device") }, false},
		{"policy: the first file cannot be read, so it is not marked", good, hardware, func(w *initWorld) { w.describeErr = errors.New("cannot be read") }, false},
		{"policy: another marker appears before this run's", good, hardware, func(w *initWorld) { w.onInit = func() { w.put("of another run", initMarker) } }, false},
		{"policy: the first file does not open", good, hardware, func(w *initWorld) { w.openErr = errors.New("cannot be opened") }, false},
		{"policy: the rotation fails", good, hardware, func(w *initWorld) { w.rotateErr = errors.New("the authenticator was removed"); w.noKey = true }, false},
		{"policy: unknown outcome, it took effect", good, hardware, func(w *initWorld) { unknown(w); finish(w) }, false},
		{"policy: unknown outcome, it did not take effect", good, hardware, unknown, false},
		{"policy: unknown outcome, the file cannot be read", good, hardware, func(w *initWorld) {
			unknown(w)
			w.onRotate = func() { w.describeErr = errors.New("locked") }
		}, false},
		{"policy: unknown outcome, the file cannot be read, the key cannot be delivered", broken, hardware, func(w *initWorld) {
			unknown(w)
			w.onRotate = func() { w.describeErr = errors.New("locked") }
		}, false},
		{"policy: finished, the recovery key cannot be delivered", broken, hardware, finish, false},
		{"policy: finished, the recovery key is shown and not confirmed", screen, hardware, finish, false},
		{"policy: the rotation fails and a side file cannot be removed", good, hardware, func(w *initWorld) {
			w.rotateErr, w.noKey = errors.New("the authenticator was removed"), true
			w.onRotate = func() { w.mkdir("workspace.spo-wal", true) }
		}, false},

		// an unfinished one is there
		{"unfinished: no answer can be asked for", good, hardware, leftover, true},
		{"unfinished: the answer is no", good, hardware, func(w *initWorld) { leftover(w); w.term.lines = []string{"n"} }, true},
		{"unfinished: the answer is yes", good, hardware, func(w *initWorld) { leftover(w); w.term.lines = []string{"y"} }, false},
		{"unfinished: confirmed by flag", good, confirmed, leftover, false},
		{"unfinished: confirmed by flag, no side files", good, confirmed, func(w *initWorld) {
			leftover(w)
			for _, n := range append([]string{"config.toml"}, sealedFiles[1:]...) {
				os.Remove(w.path(n))
			}
		}, false},
		{"unfinished: found by a standard init", good, []string{"--remove-unfinished"}, leftover, false},
		{"unfinished: the files are links", good, confirmed, func(w *initWorld) {
			leftover(w)
			w.link("workspace.spo", filepath.Join(w.parent, "outside", "workspace.spo"))
			w.link("config.toml", filepath.Join(w.parent, "outside", "config.toml"))
			w.link(initMarker, filepath.Join(w.parent, "outside", "marker"))
			w.link("workspace.spo.head", filepath.Join(w.parent, "outside"))
		}, false},
		{"unfinished: an empty directory in the place of a side file", good, confirmed, func(w *initWorld) { leftover(w); w.mkdir("workspace.spo-shm", false) }, false},
		{"unfinished: a side file that cannot be removed", good, confirmed, func(w *initWorld) { leftover(w); w.mkdir("workspace.spo-shm", true) }, false},
		{"unfinished: the sealed file cannot be removed", good, confirmed, func(w *initWorld) { leftover(w); w.mkdir("workspace.spo", true) }, false},
		{"unfinished: the sealed file goes while the question waits", good, hardware, func(w *initWorld) {
			leftover(w)
			w.term.lines = []string{"y"}
			w.onAsk = func() { os.Remove(w.path("workspace.spo")) }
		}, false},
		{"a marker alone", good, hardware, func(w *initWorld) { finish(w); w.put(`{"id":"01020304"}`, initMarker) }, false},
		{"a marker beside settings alone", good, confirmed, func(w *initWorld) { finish(w); w.put("x", initMarker); w.put("old settings", "config.toml") }, true},

		// a marker beside a workspace it does not name
		{"marker: beside a finished hardware workspace", good, confirmed, func(w *initWorld) { w.left("hardware") }, true},
		{"marker: beside a finished strict workspace", good, confirmed, func(w *initWorld) { w.left("strict") }, true},
		{"marker: the file cannot be read", good, confirmed, func(w *initWorld) { w.left("standard"); w.describeErr = errors.New("not a workspace") }, true},
		{"marker: another workspace id", good, confirmed, func(w *initWorld) { w.left("standard"); w.id = []byte{9} }, true},
		{"marker: the workspace holds a record", good, confirmed, func(w *initWorld) { w.left("standard"); w.records = 1 }, true},
		{"marker: the workspace has a history", good, confirmed, func(w *initWorld) { w.left("standard"); w.audit = 2 }, true},
		{"marker: the workspace has a third slot", good, confirmed, func(w *initWorld) { w.left("standard"); w.slots = append(w.slots, cli.Slot{Kind: "fido2-hmac"}) }, true},
		{"marker: two slots of other kinds", good, confirmed, func(w *initWorld) { w.left("standard"); w.slots[1].Kind = "passphrase" }, true},
		{"marker: it names nothing", good, confirmed, func(w *initWorld) { w.left("standard"); w.put(`{"policy":"hardware"}`, initMarker) }, true},
		{"marker: it does not parse", good, confirmed, func(w *initWorld) { w.left("standard"); w.put("01020304", initMarker) }, true},
		{"marker: it is a directory", good, confirmed, func(w *initWorld) { w.left("standard"); w.mkdir(initMarker, false) }, true},
		{"marker: it is a dangling link", good, confirmed, func(w *initWorld) { w.left("standard"); w.link(initMarker, "nowhere") }, true},
	} {
		w := newInitWorld(t)
		if c.setup != nil {
			c.setup(w)
		}
		var had []string
		if c.survives {
			for _, l := range tree(t, w.dir, "") {
				if !strings.HasPrefix(l, initMarker) {
					had = append(had, l)
				}
			}
		}
		args, fd := c.args, ""
		var pipe *os.File
		switch c.key {
		case good:
			pipe, fd = fdOut(t)
		case file:
			_, fd = fdIn(t, "")
		case broken:
			var r *os.File
			r, fd = fdOut(t)
			r.Close()
		case screen:
			w.term.secrets = []string{"NONE", "NONE", "NONE"}
		}
		if !strings.Contains(strings.Join(args, " "), "--policy") {
			if c.key == screen {
				w.term.secrets = append([]string{"twelve or more", "twelve or more"}, w.term.secrets...)
				args = append([]string{"--mode", "offline"}, args...)
			} else {
				_, pfd := fdIn(t, "twelve or more\n")
				args = append([]string{"--passphrase-fd", pfd}, args...)
			}
		}
		got := w.run(fd, args...)
		if pipe != nil {
			got += "delivered: " + strings.TrimSpace(contents(pipe)) + "\n"
		}
		fmt.Fprintf(&all, "== %s\n%s\n", c.name, got)
		if c.survives {
			now := strings.Join(tree(t, w.dir, ""), "\n")
			for _, l := range had {
				if !strings.Contains(now, l) {
					t.Errorf("%s: %q did not survive:\n%s", c.name, l, now)
				}
			}
		}
	}
	golden(t, "init-files.golden", all.String())
}

// A directory that cannot be made: nothing is asked of the store.
func TestInitWhereNoDirectoryCanBeMade(t *testing.T) {
	w := newInitWorld(t)
	in := w.outside("file", "in the way")
	var out bytes.Buffer
	root := cli.NewRoot(w.deps(&out))
	_, pfd := fdIn(t, "twelve or more\n")
	root.SetArgs([]string{"-C", filepath.Join(in, "ws"), "--passphrase-fd", pfd, "init", "--network", "preview"})
	if err := root.ExecuteContext(context.Background()); err == nil || len(w.log) != 0 {
		t.Errorf("%v %q", err, w.log)
	}
	// and one that is not there is made, for its owner only
	at := filepath.Join(w.parent, "a", "new")
	w.dir = at
	w.onInit = nil
	d := w.deps(&out)
	d.Sealed.Init = func(string, *secret.Buffer) (*secret.Buffer, error) { return nil, errors.New("stop here") }
	root = cli.NewRoot(d)
	_, pfd = fdIn(t, "twelve or more\n")
	root.SetArgs([]string{"-C", at, "--passphrase-fd", pfd, "init", "--network", "preview"})
	if err := root.ExecuteContext(context.Background()); err == nil || !strings.Contains(err.Error(), "stop here") {
		t.Fatal(err)
	}
	if st, err := os.Stat(at); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("%v %v", st, err)
	}
	if l := tree(t, at, ""); len(l) != 0 {
		t.Errorf("left: %q", l)
	}
}
