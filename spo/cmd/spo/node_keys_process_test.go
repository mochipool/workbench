//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// These tests run `spo node-keys` as a process: this test binary, which calls the
// binary's own main when SPO_MAIN_CHILD is set. The arguments are those of the
// process, so what they show is the dispatch that ships.

const (
	mainChildEnv = "SPO_MAIN_CHILD"
	nobody       = 65534
)

// ramfsChildEnv makes the child of the ramfs test, which is root in a mount namespace
// of its own, prepare the mount and start the program as the user nobody.
const ramfsChildEnv = "SPO_RAMFS_CHILD"

func init() {
	switch {
	case os.Getenv(mainChildEnv) == "nobody":
		// The process gives up root itself, so that a tracer that is root still
		// reads its paths after HardenProcess.
		if err := errors.Join(syscall.Setgroups(nil), syscall.Setgid(nobody), syscall.Setuid(nobody)); err != nil {
			os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(97)
		}
		main()
		os.Exit(99)
	case os.Getenv(mainChildEnv) == "1":
		main()
		os.Exit(99) // main never returns
	case os.Getenv(ramfsChildEnv) != "":
		if err := ramfsStage(os.Getenv(ramfsChildEnv)); err != nil {
			os.Stderr.WriteString("ramfs stage: " + err.Error() + "\n")
			os.Exit(98)
		}
		os.Exit(0)
	}
}

func childEnv(extra ...string) []string { return append([]string{mainChildEnv + "=1"}, extra...) }

func self(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func runProcess(t *testing.T, dir string, env []string, name string, args ...string) (string, int) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
	defer stop()
	c := osexec.CommandContext(ctx, name, args...)
	c.Dir, c.Env = dir, env
	c.Stdin = strings.NewReader(testPass + "\n")
	out, err := c.CombinedOutput()
	var ee *osexec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return string(out), c.ProcessState.ExitCode()
}

// strace is the program that shows what a process asks of the kernel. The tests
// that need it skip without it, or fail when SPO_REQUIRE_STRACE is set.
func strace(t *testing.T) string {
	t.Helper()
	p, err := osexec.LookPath("strace")
	if err == nil {
		// a sandbox may have strace and forbid tracing
		err = osexec.Command(p, "-o", "/dev/null", "/proc/self/exe", "-V").Run()
	}
	if err != nil {
		if os.Getenv("SPO_REQUIRE_STRACE") != "" {
			t.Fatalf("strace does not work here: %v", err)
		}
		t.Skipf("strace does not work here, so what the process touches cannot be seen: %v", err)
	}
	return p
}

// touchesWorkspace returns the lines of a trace that name a file of a workspace,
// a lock, a network socket, the standard input or another program. A Unix socket is
// let through: a test binary is built with cgo, and its C library asks nscd for the
// user's name when a library of the tree initialises. The release has no cgo.
func touchesWorkspace(trace string) (bad []string) {
	forbidden := regexp.MustCompile(regexp.QuoteMeta(cli.WorkspaceFile) + `|spo\.toml|poisoned|\bsocket\(AF_[^U]|sa_family=AF_[^U]|\bf?lock\(|F_(OFD_)?SETLK|\bread\(0,|\bexecve\(`)
	for i, l := range strings.Split(trace, "\n") {
		if i > 0 && forbidden.MatchString(l) { // the first line is the start of the process itself
			bad = append(bad, l)
		}
	}
	return bad
}

// The helper runs before anything else: configuration that stops every command
// of the tree (an unreadable toolchain manifest) does not reach it, and neither do
// a workspace in the working directory, a store named by the environment and a
// passphrase on standard input. The first argument alone selects it; behind a
// flag the word is a command of the tree that refuses.
//
// spec: SPO-Xcustody-INV-621, SPO-Xcustody-SEC-622
func TestNodeKeysRunsBeforeTheCommandTree(t *testing.T) {
	dir := copyWorkspace(t)
	exe := self(t)
	poison := filepath.Join(dir, "poisoned.json")
	if err := os.WriteFile(poison, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := childEnv("SPO_TOOLCHAIN="+poison, "SPO_STORE="+dir, "SPO_DEVICE=x")
	if out, code := runProcess(t, dir, env, exe, "version"); code != 1 {
		t.Fatalf("the control: the command tree started with a broken toolchain manifest (exit %d):\n%s", code, out)
	}
	for _, args := range [][]string{{"node-keys"}, {"node-keys", "deliver"}, {"node-keys", "-C", dir, "deliver"}, {"node-keys", "list"}} {
		if out, code := runProcess(t, dir, env, exe, args...); code != 2 || !strings.HasPrefix(out, "usage: spo node-keys deliver") {
			t.Errorf("%v: exit %d\n%s", args, code, out)
		}
	}
	for _, args := range [][]string{{"-C", dir, "node-keys", "deliver"}, {"--unlock", "passphrase", "node-keys", "deliver", "--from", dir, "--to", dir}} {
		if out, code := runProcess(t, dir, childEnv(), exe, args...); code == 0 || !strings.Contains(out, "must be the first argument") {
			t.Errorf("%v: exit %d\n%s", args, code, out)
		}
	}
}

// What the process asks of the kernel while it runs the helper names no file of the
// workspace it stands in, takes no lock, opens no socket, reads nothing from the
// standard input and starts no program.
//
// spec: SPO-Xcustody-INV-621
func TestNodeKeysTouchesNoWorkspace(t *testing.T) {
	tracer := strace(t)
	dir := copyWorkspace(t)
	exe := self(t)
	for _, d := range []string{"from", "to", "creds"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	trace := func(args ...string) (string, string, int) {
		file := filepath.Join(t.TempDir(), "trace")
		out, code := runProcess(t, dir, childEnv("SPO_STORE="+dir, "CREDENTIALS_DIRECTORY="+filepath.Join(dir, "creds")),
			tracer, append([]string{"-f", "-qq", "-s", "4096", "-o", file, exe}, args...)...)
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(b), out, code
	}
	tr, out, code := trace("node-keys", "deliver", "--from", filepath.Join(dir, "from"), "--to", filepath.Join(dir, "to"))
	if code != 1 || !strings.Contains(out, "spo node-keys: ") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(tr, "exit_group(1") {
		t.Fatal("the trace is not one of the whole process")
	}
	for _, l := range touchesWorkspace(tr) {
		t.Errorf("the helper: %s", l)
	}
	// the control: a command of the tree in the same place does
	if tr, _, _ := trace("list", "--passphrase-fd", "0"); len(touchesWorkspace(tr)) == 0 {
		t.Error("the trace of a command that opens the workspace shows nothing: the check above proves nothing")
	}
}

// ramfsStage runs as root in a private mount namespace. It puts what is in base
// (the program's inputs) on a ramfs that the user nobody owns and runs the program
// there as nobody, under strace when there is one, with a workspace beside it.
func ramfsStage(base string) error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	in := map[string][]byte{}
	for _, d := range []string{"from", "creds", "."} {
		ents, err := os.ReadDir(filepath.Join(base, d))
		if err != nil {
			return err
		}
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			b, err := os.ReadFile(filepath.Join(base, d, e.Name()))
			if err != nil {
				return err
			}
			in[filepath.Join(d, e.Name())] = b
		}
	}
	ram := filepath.Join(base, "ram")
	if err := unix.Mount("ramfs", ram, "ramfs", 0, "mode=0700"); err != nil {
		return err
	}
	for _, d := range []string{"from", "to", "creds"} {
		if err := os.Mkdir(filepath.Join(ram, d), 0o700); err != nil {
			return err
		}
		if err := os.Chown(filepath.Join(ram, d), nobody, nobody); err != nil {
			return err
		}
	}
	for n, b := range in {
		if err := os.WriteFile(filepath.Join(ram, n), b, 0o400); err != nil {
			return err
		}
		if err := os.Chown(filepath.Join(ram, n), nobody, nobody); err != nil {
			return err
		}
	}
	prog := filepath.Join(ram, "spo")
	if err := os.WriteFile(prog, nil, 0o755); err != nil {
		return err
	}
	if err := unix.Mount(exe, prog, "", unix.MS_BIND, ""); err != nil {
		return err
	}
	if err := os.Chown(ram, nobody, nobody); err != nil {
		return err
	}
	// the paths are relative: the directories above are root's alone, and nobody
	// cannot walk through them
	if err := os.Chdir(ram); err != nil {
		return err
	}
	args := []string{"./spo", "node-keys", "deliver", "--from", "from", "--to", "to"}
	if tr := os.Getenv("SPO_RAMFS_STRACE"); tr != "" {
		args = append([]string{tr, "-f", "-qq", "-s", "4096", "-o", "trace"}, args...)
	}
	c := osexec.Command(args[0], args[1:]...)
	c.Env = []string{mainChildEnv + "=nobody", "SPO_STORE=.", "CREDENTIALS_DIRECTORY=creds"}
	out, err := c.CombinedOutput()
	os.WriteFile(filepath.Join(base, "stdout"), out, 0o600)
	if err != nil {
		return errors.New(err.Error() + "\n" + string(out))
	}
	// what the program wrote, for the test to compare: the keys of a test pool
	for _, n := range []string{"to/kes.skey", "to/vrf.skey", "to/node.cert"} {
		st, err := os.Lstat(filepath.Join(ram, n))
		if err != nil {
			return err
		}
		if s := st.Sys().(*syscall.Stat_t); st.Mode() != 0o400 || s.Uid != nobody || s.Nlink != 1 {
			return errors.New(n + ": " + st.Mode().String())
		}
		b, err := os.ReadFile(filepath.Join(ram, n))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(base, "to", filepath.Base(n)), b, 0o600); err != nil {
			return err
		}
	}
	if b, err := os.ReadFile(filepath.Join(ram, "trace")); err == nil {
		os.WriteFile(filepath.Join(base, "trace"), b, 0o600)
	}
	return nil
}

// The whole handover with the one binary: `spo node export` on a real workspace,
// then `spo node-keys deliver` as another process, another user and with the release
// rules, on a real ramfs. The node's files are the workspace's keys, and the process
// that wrote them did not look at the workspace it stood beside.
//
// spec: SPO-Xcustody-IF-006, SPO-Xcustody-INV-621, SPO-Xcustody-PRE-014, SPO-Xcustody-MODE-001
func TestNodeKeysDeliverOnARealRamfs(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("mounting a ramfs and running the helper as another user need root")
	}
	dir := hotPool(t)
	id, rf := recipientFile(t)
	base := copyWorkspace(t) // the workspace file and the configuration it must not touch
	for _, d := range []string{"to", "creds", "ram"} {
		if err := os.Mkdir(filepath.Join(base, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := withPass(t, dir, testPass, "node", "export", poolName, "--recipient", rf, "--out", filepath.Join(base, "from")); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(base, "creds", "spo-node-age-identity"), []byte(id.String()+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	c := osexec.Command(self(t))
	c.Env = []string{ramfsChildEnv + "=" + base}
	if p, err := osexec.LookPath("strace"); err == nil {
		c.Env = append(c.Env, "SPO_RAMFS_STRACE="+p)
	}
	c.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS}
	if out, err := c.CombinedOutput(); err != nil {
		if errors.Is(err, syscall.EPERM) || strings.Contains(string(out), "operation not permitted") {
			t.Skipf("this root may not mount: %v %s", err, out)
		}
		t.Fatalf("%v\n%s", err, out)
	}
	for file, ref := range map[string]ports.NamedRef{
		"kes.skey": {Name: poolName, Kind: ports.KesSKey}, "vrf.skey": {Name: poolName, Kind: ports.VrfSKey},
	} {
		b, err := os.ReadFile(filepath.Join(base, "to", file))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(b, []byte(secretHex(t, dir, ref))) {
			t.Errorf("%s is not the workspace's key", file)
		}
	}
	if b, err := os.ReadFile(filepath.Join(base, "to", "node.cert")); err != nil || !bytes.Equal(b, getNamed(t, dir, ports.NamedRef{Name: poolName, Kind: ports.OpCert})) {
		t.Errorf("node.cert is not the workspace's certificate (%v)", err)
	}
	if out, _ := os.ReadFile(filepath.Join(base, "stdout")); string(out) != "to/kes.skey\nto/vrf.skey\nto/node.cert\n" {
		t.Errorf("the helper printed %q", out)
	}
	if tr, err := os.ReadFile(filepath.Join(base, "trace")); err == nil {
		if !bytes.Contains(tr, []byte("kes.skey.age")) || !bytes.Contains(tr, []byte("exit_group(0")) {
			t.Errorf("the trace is not one of the whole delivery (%d bytes)", len(tr))
		}
		for _, l := range touchesWorkspace(string(tr)) {
			t.Errorf("the helper: %s", l)
		}
	} else {
		t.Log("no strace: what the delivery touched was not looked at")
	}
}
