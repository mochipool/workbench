//go:build linux

package devnet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/test/loopbackbin"
)

// The real binary on a pseudo-terminal, as an operator runs it: SPO_TEST_BINARY, or
// one built here once. With SPO_TEST_BINARY the journey of a pool stops where the
// program reads the pool's metadata, which this machine serves.

const (
	passphrase     = "nine pale otters walk by the river"
	coldPassphrase = "a copper kettle under the seventh stair"
)

var (
	buildOnce sync.Once
	binary    string
	buildErr  error
)

func spoBinary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		if binary = os.Getenv("SPO_TEST_BINARY"); binary != "" {
			return
		}
		if builtDir, buildErr = os.MkdirTemp("", "spo-devnet-"); buildErr != nil {
			return
		}
		binary = filepath.Join(builtDir, "spo")
		// The pool's metadata is served from this machine, which the program
		// as released does not read (spo/test/loopbackbin).
		args, in, err := loopbackbin.GoBuild("../../cmd/spo", builtDir, binary)
		if err != nil {
			buildErr = err
			return
		}
		build := osexec.Command("go", args...)
		build.Dir = in
		if out, err := build.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("%w\n%s", err, out)
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return binary
}

// operator is a person with a workspace.
type operator struct {
	t    *testing.T
	name string
	dir  string
	home string
	args []string // the genesis files
}

// newOperator makes a workspace that uses the providers named: "node", "ogmios",
// or none, which is an offline computer.
func newOperator(t *testing.T, name string, providers ...string) *operator {
	t.Helper()
	o := &operator{t: t, name: name, dir: filepath.Join(t.TempDir(), name), home: t.TempDir(),
		args: []string{"--shelley-genesis", need(t, "SPO_TEST_SHELLEY_GENESIS"), "--byron-genesis", need(t, "SPO_TEST_BYRON_GENESIS")}}
	private(t) // a journey spends and registers: never on a network of others
	mode := "offline"
	if len(providers) > 0 {
		mode = "light"
		if providers[0] == "node" {
			mode = "online"
		}
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	pw.WriteString(passphrase + "\n")
	pw.Close()
	defer pr.Close()
	rr, rw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go io.Copy(io.Discard, rr)
	out, err := o.run(nil, []*os.File{pr, rw}, "init", "--network", "preview", "--mode", mode, "--yes", "--passphrase-fd", "3", "--recovery-key-fd", "4")
	rw.Close()
	if err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	for _, p := range providers {
		if p == "node" {
			o.do("provider", "set", "node", need(t, "SPO_TEST_NODE_SOCKET"))
		} else {
			o.do("provider", "set", "ogmios", "--url", need(t, "SPO_TEST_OGMIOS_URL"), "--yes")
		}
	}
	if len(providers) > 0 { // these and no other: light mode has Koios by default
		o.do(append([]string{"provider", "order"}, providers...)...)
		o.edit(func(toml string) string { return koiosSection.ReplaceAllString(toml, "") })
	}
	if len(providers) > 1 {
		// The node and the Ogmios of the devnet are both on this machine, which are
		// not two witnesses: the operator has to say that this is meant.
		o.config("provider", "same_host_ok = true")
	}
	return o
}

var koiosSection = regexp.MustCompile(`(?m)^\[koios\]\n(?:[^\[\n].*\n|\n)*`)

// edit changes the workspace's config.toml.
func (o *operator) edit(f func(string) string) {
	o.t.Helper()
	path := filepath.Join(o.dir, "config.toml")
	b, err := os.ReadFile(path)
	if err == nil {
		err = os.WriteFile(path, []byte(f(string(b))), 0o600)
	}
	if err != nil {
		o.t.Fatal(err)
	}
}

// config adds a line to a section of the workspace's config.toml.
func (o *operator) config(section, line string) {
	o.t.Helper()
	o.edit(func(text string) string {
		head := "[" + section + "]\n"
		if strings.Contains(text, head) {
			return strings.Replace(text, head, head+line+"\n", 1)
		}
		return text + "\n" + head + line + "\n"
	})
}

func openPTY() (master, slave *os.File, err error) {
	if master, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0); err != nil {
		return nil, nil, err
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0)
	}
	if err == nil {
		slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	}
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	// wide, so that no line is broken where a test looks
	unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 60, Col: 240})
	return master, slave, nil
}

var promptRE = regexp.MustCompile(`[:?\])>] ?$`)

// run is one command from its start to its end. The passphrase is typed where it is
// asked, and lines at the other questions, in order.
func (o *operator) run(lines []string, files []*os.File, args ...string) (string, error) {
	o.t.Helper()
	master, slave, err := openPTY()
	if err != nil {
		o.t.Skipf("no pseudo-terminal in this environment: %v", err)
	}
	defer master.Close()
	c := osexec.Command(spoBinary(o.t), append([]string{"-C", o.dir}, args...)...)
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + o.home, "TERM=xterm-256color", "TMPDIR=" + os.TempDir()}
	for _, v := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"} { // netguard's proxy, which refuses
		c.Env = append(c.Env, v+"="+os.Getenv(v))
	}
	c.Stdin, c.Stdout, c.Stderr, c.ExtraFiles = slave, slave, slave, files
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	err = c.Start()
	slave.Close()
	if err != nil {
		o.t.Fatal(err)
	}
	var mu sync.Mutex
	var buf bytes.Buffer
	read := make(chan struct{})
	go func() {
		defer close(read)
		b := make([]byte, 4096)
		for {
			n, err := master.Read(b)
			mu.Lock()
			buf.Write(bytes.ReplaceAll(b[:n], []byte("\r"), nil))
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	output := func() string { mu.Lock(); defer mu.Unlock(); return buf.String() }
	ended := make(chan error, 1)
	go func() { ended <- c.Wait() }()
	kill := time.After(5 * time.Minute)
	last, since, seen, secret := "", time.Now(), -1, passphrase
	for {
		select {
		case err := <-ended:
			<-read
			return output(), err
		case <-kill:
			c.Process.Kill()
			<-ended
			o.t.Fatalf("%s: spo %v does not end:\n%s", o.name, args, output())
		case <-time.After(20 * time.Millisecond):
		}
		all := output()
		if all != last {
			last, since = all, time.Now()
			continue
		}
		start := strings.LastIndexByte(all, '\n') + 1
		if start <= seen || time.Since(since) < 80*time.Millisecond || !promptRE.MatchString(all[start:]) {
			continue
		}
		seen = start
		switch q := strings.ToLower(all[start:]); {
		case strings.Contains(q, "passphrase"), strings.Contains(q, "repeat it"):
			if strings.Contains(q, "cold-key passphrase") {
				secret = coldPassphrase
			} else if !strings.Contains(q, "repeat it") {
				secret = passphrase
			}
			master.Write([]byte(secret + "\n"))
		case len(lines) > 0:
			master.Write([]byte(lines[0] + "\n"))
			lines = lines[1:]
		default: // a person without an answer leaves
			master.Write([]byte{3})
		}
	}
}

func (o *operator) try(lines []string, args ...string) (string, error) {
	o.t.Helper()
	start := time.Now()
	out, err := o.run(lines, nil, args...)
	o.t.Logf("%s$ spo %s  [%.1fs, %v]\n%s", o.name, strings.Join(args, " "), time.Since(start).Seconds(), err, out)
	return out, err
}

func (o *operator) do(args ...string) string { o.t.Helper(); return o.answer(nil, args...) }

func (o *operator) answer(lines []string, args ...string) string {
	o.t.Helper()
	out, err := o.try(lines, args...)
	if err != nil {
		o.t.Fatalf("%s: spo %s: %v", o.name, strings.Join(args, " "), err)
	}
	return out
}

// g adds the genesis files, which a real operator's release names.
func (o *operator) g(args ...string) []string {
	return append(append([]string(nil), args...), o.args...)
}

// send is a command that submits: it is approved, and waited for until it is in a
// block. The transaction ids are returned.
func (o *operator) send(args ...string) []chain.TxID {
	o.t.Helper()
	out := o.answer([]string{"y", "y"}, o.g(append(args[:len(args):len(args)], "--wait")...)...)
	return o.sent(out)
}

var submittedRE = regexp.MustCompile(`Submitted transaction ([0-9a-f]{64})`)

func (o *operator) sent(out string) (ids []chain.TxID) {
	o.t.Helper()
	for _, m := range submittedRE.FindAllStringSubmatch(out, -1) {
		id, err := chain.ParseTxID(m[1])
		if err != nil {
			o.t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		o.t.Fatal("nothing was submitted")
	}
	return ids
}

var addrLine = regexp.MustCompile(`(?m)^\s*(Payment address|Stake address):?\s+(\S+)`)

func (o *operator) wallet(name string) (payment, stake string) {
	o.t.Helper()
	for _, m := range addrLine.FindAllStringSubmatch(o.do("wallet", "new", name, "--stake"), -1) {
		if m[1] == "Payment address" {
			payment = m[2]
		} else {
			stake = m[2]
		}
	}
	if payment == "" || stake == "" {
		o.t.Fatal("no addresses")
	}
	return payment, stake
}

func mustHave(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("the output lacks %q", w)
		}
	}
}

// faucet is an operator whose workspace holds the funded key of the network, which
// came from another tool.
func faucet(t *testing.T, providers ...string) *operator {
	t.Helper()
	o := newOperator(t, "faucet", providers...)
	b, err := os.ReadFile(need(t, "SPO_TEST_FAUCET_SKEY"))
	if err != nil {
		t.Fatal(err)
	}
	var k struct{ Type, Description, CborHex string }
	if err := json.Unmarshal(b, &k); err != nil {
		t.Fatal(err)
	}
	from := t.TempDir()
	put := func(name, typ, cbor string) {
		e := fmt.Sprintf("{\n    \"type\": %q,\n    \"description\": \"Payment Key\",\n    \"cborHex\": %q\n}\n", typ, cbor)
		if err := os.WriteFile(filepath.Join(from, name), []byte(e), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("faucet.skey", "PaymentSigningKeyShelley_ed25519", k.CborHex)
	v, err := os.ReadFile(strings.TrimSuffix(need(t, "SPO_TEST_FAUCET_SKEY"), ".skey") + ".vkey")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(v, &k); err != nil {
		t.Fatal(err)
	}
	put("faucet.vkey", "PaymentVerificationKeyShelley_ed25519", k.CborHex)
	addr := strings.TrimSpace(script(t, "cli", "address", "build", "--payment-verification-key-file", "faucet.vkey"))
	if err := os.WriteFile(filepath.Join(from, "faucet.addr"), []byte(addr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	o.do("workspace", "import", from)
	return o
}
