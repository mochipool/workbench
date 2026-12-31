//go:build linux

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/test/loopbackbin"
)

// The journeys between peers with every operator in a process of its own: the real
// binary, built once, with an own workspace, HOME and terminal, and their relay
// (spo relay serve) in another process. What the tests of one process cannot show is
// here: the locks between programs, a process that is killed, a terminal, and the
// relay as it is run.
//
//	SPO_PROCS=1 go test -p 1 -count=1 -timeout 30m -run TestProcs ./cmd/spo/
//
// They take about seven minutes, more than the package's time limit has room for, and
// are skipped without SPO_PROCS. SPO_PROCS_BIN names a binary to test instead of
// building one, such as the released one.
//
// Koios is still a stand-in, everything is on the loopback of one machine, and no
// router is between the peers.
//
// The binary built here differs from the program in one variable: its fetcher of
// pool metadata is the one of the operator's own host (spo/test/loopbackbin says
// why and how). A binary named by SPO_PROCS_BIN is run as it is: the journeys
// that publish pool metadata are skipped for it.

var (
	procsOnce sync.Once
	procsBin  string
	procsErr  error
)

func realBinary(t *testing.T) string {
	t.Helper()
	if os.Getenv("SPO_PROCS") == "" && os.Getenv("SPO_PROCS_BIN") == "" {
		t.Skip("separate processes take minutes: set SPO_PROCS=1")
	}
	return builtBinary(t)
}

func builtBinary(t *testing.T) string {
	t.Helper()
	procsOnce.Do(func() {
		if procsBin = os.Getenv("SPO_PROCS_BIN"); procsBin != "" {
			return
		}
		dir, err := os.MkdirTemp("", "spo-procs-")
		if err != nil {
			procsErr = err
			return
		}
		procsBin = filepath.Join(dir, "spo")
		args, in, err := loopbackbin.GoBuild(".", dir, procsBin)
		if err != nil {
			procsErr = err
			return
		}
		build := osexec.Command("go", args...)
		build.Dir = in
		if out, err := build.CombinedOutput(); err != nil {
			procsErr = fmt.Errorf("%w\n%s", err, out)
		}
	})
	if procsErr != nil {
		t.Fatal(procsErr)
	}
	return procsBin
}

func removeRealBinary() {
	if procsBin != "" && procsBin != os.Getenv("SPO_PROCS_BIN") {
		os.RemoveAll(filepath.Dir(procsBin))
	}
}

// procWorld is what the operators of one test share: a chain, a web host and a relay.
type procWorld struct {
	bin   string
	home  string
	web   string // the web server that stands in for Koios and for a metadata host
	chain *chainFor
	relay string  // the directory of the relay
	addr  string  // its address, as relay init prints it
	proxy string  // where a process reaches uptime.live, and nothing else
	ca    string  // the file of the certificate that stands for uptime.live
	lab   *netlab // set: each process runs on a host of its own (netlab_e2e_test.go)

	mu  sync.Mutex
	doc string
}

func newProcWorld(t *testing.T) *procWorld {
	t.Helper()
	return procWorldOf(t, realBinary(t), nil)
}

func procWorldOf(t *testing.T, bin string, lab *netlab) *procWorld {
	t.Helper()
	w := &procWorld{bin: bin, lab: lab, home: t.TempDir(), chain: &chainFor{koiosStandIn: &koiosStandIn{t: t}, others: http.DefaultTransport}}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(w.serveWeb)}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	w.web = "http://" + l.Addr().String()
	lab.serve(t, srv, l.Addr())
	w.standInForUptimeLive(t)
	return w
}

// standInForUptimeLive is the proxy of every process. The address of the light mode
// parameters is not a setting, so the proxy answers for that host, with a certificate
// that the processes are told to trust. It refuses every other host, and the test
// fails.
func (w *procWorld) standInForUptimeLive(t *testing.T) {
	t.Helper()
	const host = "uptime.live"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	w.ca = filepath.Join(w.home, "ca.pem")
	if err := os.WriteFile(w.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	inner := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		req.URL.Scheme, req.URL.Host = "https", host
		w.pass(rw, req)
	}))
	inner.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	inner.StartTLS()
	t.Cleanup(inner.Close)
	proxy := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodConnect || req.Host != host+":443" {
			t.Errorf("a process tried to reach %s", req.Host)
			http.Error(rw, "refused", http.StatusForbidden)
			return
		}
		out, err := net.Dial("tcp", inner.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		rw.WriteHeader(http.StatusOK)
		in, buf, err := rw.(http.Hijacker).Hijack()
		if err != nil {
			out.Close()
			t.Error(err)
			return
		}
		go func() { io.Copy(out, buf); out.Close() }()
		io.Copy(in, out)
		in.Close()
	}))
	t.Cleanup(proxy.Close)
	w.proxy = proxy.URL
	w.lab.serve(t, proxy.Config, proxy.Listener.Addr())
}

// publish puts the pool metadata on the web host of the test. A binary that was
// not built here cannot read it there, so its journey ends here.
func (w *procWorld) publish(t *testing.T, doc string) {
	t.Helper()
	if w.bin != "" && w.bin == os.Getenv("SPO_PROCS_BIN") {
		t.Skip("a binary from elsewhere reads pool metadata over https from a public address only (SPO-Xhosts-SEC-994, SPO-Xhosts-SEC-996); this journey publishes on the loopback and needs the binary built here")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.doc = doc
}

func (w *procWorld) serveWeb(rw http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/p.json" {
		w.mu.Lock()
		defer w.mu.Unlock()
		io.WriteString(rw, w.doc)
		return
	}
	req.URL.Scheme, req.URL.Host = "http", koiosLoopback
	w.pass(rw, req)
}

func (w *procWorld) pass(rw http.ResponseWriter, req *http.Request) {
	res, err := w.chain.RoundTrip(req)
	if err != nil {
		http.Error(rw, err.Error(), http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(res.StatusCode)
	io.Copy(rw, res.Body)
}

// osProc is one running spo on a terminal of its own.
type osProc struct {
	*bg
	cmd    *osexec.Cmd
	master *os.File
	lines  []string // what the person answers, in order
	seen   int      // where the last prompt that was answered began
	extra  error
}

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal in this environment: %v", err)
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
		t.Skipf("no pseudo-terminal in this environment: %v", err)
	}
	// wide, so that no line is broken where a test looks, and tall enough for a review
	unix.IoctlSetWinsize(int(master.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 60, Col: 240})
	return master, slave
}

// launch starts the binary as person who, with files as descriptors 3 and up.
func (w *procWorld) launch(t *testing.T, who, dir string, lines []string, files []*os.File, args ...string) *osProc {
	t.Helper()
	master, slave := openPTY(t)
	defer slave.Close()
	home := filepath.Join(w.home, who)
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	p := &osProc{bg: &bg{out: &lockedBuf{}, done: make(chan error, 1)}, master: master, lines: lines, seen: -1}
	p.cmd = w.lab.command(who, append([]string{w.bin, "-C", dir}, args...)...)
	p.cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "TERM=xterm-256color", fmt.Sprint("GOMEMLIMIT=", testMemoryLimit), "TMPDIR=" + os.TempDir()}
	for _, v := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		p.cmd.Env = append(p.cmd.Env, v+"="+w.proxy)
	}
	if w.lab != nil { // a relay on a public address is reached without the proxy
		p.cmd.Env = append(p.cmd.Env, "NO_PROXY="+labRelay, "no_proxy="+labRelay)
	}
	p.cmd.Env = append(p.cmd.Env, "NO_PROXY=127.0.0.1,localhost", "SSL_CERT_FILE="+w.ca)
	p.cmd.Stdin, p.cmd.Stdout, p.cmd.Stderr, p.cmd.ExtraFiles = slave, slave, slave, files
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p.bg.cancel = func() { master.Write([]byte(keyCtrlC)) } // as a person stops it
	read := make(chan struct{})
	go func() {
		defer close(read)
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			p.out.Write(bytes.ReplaceAll(buf[:n], []byte("\r"), nil))
			if err != nil {
				return
			}
		}
	}()
	ended := make(chan struct{})
	go p.type_(ended)
	go func() {
		err := p.cmd.Wait()
		close(ended)
		<-read
		master.Close()
		p.done <- err
	}()
	t.Cleanup(func() {
		p.cmd.Process.Kill()
		p.done <- <-p.done
	})
	return p
}

var promptRE = regexp.MustCompile(`[:?\])>] ?$`)

// type_ is the person at the keyboard: when the output rests on a question, the
// passphrase or the next line is typed.
func (p *osProc) type_(ended <-chan struct{}) {
	last, since := "", time.Now()
	secret := testPass
	for {
		select {
		case <-ended:
			return
		case <-time.After(25 * time.Millisecond):
		}
		all := p.out.String()
		if all != last {
			last, since = all, time.Now()
			continue
		}
		start := strings.LastIndexByte(all, '\n') + 1
		tail := all[start:]
		if start <= p.seen || time.Since(since) < 100*time.Millisecond || !promptRE.MatchString(tail) {
			continue
		}
		low := strings.ToLower(tail)
		switch {
		case strings.Contains(low, "cold-key passphrase"):
			secret = testColdPass
			p.master.Write([]byte(secret + "\n"))
		case strings.HasPrefix(low, "repeat it"):
			p.master.Write([]byte(secret + "\n"))
		case strings.Contains(low, "passphrase"):
			secret = testPass
			p.master.Write([]byte(secret + "\n"))
		case len(p.lines) > 0:
			p.master.Write([]byte(p.lines[0] + "\n"))
			p.lines = p.lines[1:]
		default: // nobody has an answer: a person would leave
			p.extra = fmt.Errorf("spo asks %q and the test has no answer", tail)
			p.master.Write([]byte(keyCtrlC))
		}
		p.seen = start
	}
}

// run is one command from its start to its end.
func (w *procWorld) run(t *testing.T, who, dir string, lines []string, args ...string) (string, error) {
	t.Helper()
	p := w.launch(t, who, dir, lines, nil, args...)
	select {
	case err := <-p.done:
		p.done <- err
		out := p.out.String()
		if err != nil { // the message is on the terminal, not in the error
			err = fmt.Errorf("%w: %s", errors.Join(err, p.extra), out)
		}
		return out, err
	case <-time.After(3 * time.Minute):
		t.Fatalf("%s: spo %v does not end:\n%s", who, args, p.out.String())
		return "", nil
	}
}

func (w *procWorld) start(t *testing.T, who, dir string, args ...string) *osProc {
	t.Helper()
	return w.launch(t, who, dir, nil, nil, args...)
}

// kill is a crash or a power cut: nothing of the process runs any more.
func (p *osProc) kill(t *testing.T) {
	t.Helper()
	if err := p.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	p.done <- <-p.done
}

func (p *osProc) signal(t *testing.T, s syscall.Signal) {
	t.Helper()
	if err := p.cmd.Process.Signal(s); err != nil {
		t.Fatal(err)
	}
}

// openRelay makes the group's relay and runs it in a process of its own.
func (w *procWorld) openRelay(t *testing.T) *osProc {
	t.Helper()
	if w.lab != nil {
		w.makeRelay(t, "--host", labRelay)
		return w.serveRelay(t)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp, udp := l.Addr().(*net.TCPAddr).Port, u.LocalAddr().(*net.UDPAddr).Port
	l.Close()
	u.Close()
	w.makeRelay(t, "--host", "127.0.0.1", "--port", fmt.Sprint(tcp), "--stun-port", fmt.Sprint(udp))
	return w.serveRelay(t)
}

func (w *procWorld) makeRelay(t *testing.T, args ...string) {
	t.Helper()
	w.relay = filepath.Join(t.TempDir(), "relay")
	out, err := w.run(t, "relay", w.relay, nil, append([]string{"relay", "init"}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	if w.addr = regexp.MustCompile(`spo-relay://[^"\s]+`).FindString(out); w.addr == "" {
		t.Fatalf("no address:\n%s", out)
	}
}

func (w *procWorld) serveRelay(t *testing.T) *osProc {
	t.Helper()
	p := w.start(t, "relay", w.relay, "relay", "serve")
	p.waitFor(t, "The relay is ready on ")
	return p
}

// newcomer is a person with an empty directory, up to an identity.
func (w *procWorld) newcomer(t *testing.T, name string) *operator {
	t.Helper()
	o := &operator{t: t, name: name, dir: filepath.Join(t.TempDir(), name), genesis: writeGenesis(t), procs: w}
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	pw.WriteString(testPass + "\n")
	pw.Close()
	rr, rw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer rr.Close()
	p := w.launch(t, name, o.dir, nil, []*os.File{pr, rw}, "init", "--network", "preview", "--mode", "light", "--yes", "--passphrase-fd", "3", "--recovery-key-fd", "4")
	rw.Close()
	key, _ := io.ReadAll(rr)
	err = <-p.done
	p.done <- err
	if err != nil {
		t.Fatalf("init: %v\n%s", err, p.out.String())
	}
	if o.recovery = strings.TrimSpace(string(key)); !recoveryKeyRE.MatchString(o.recovery) || strings.Contains(p.out.String(), o.recovery) {
		t.Fatal("the recovery key")
	}
	o.do("provider", "set", "koios", "--url", w.web+"/api/v1", "--yes")
	o.setting("\n[tailcat]\nrelay = \"" + w.addr + "\"\n")
	return o
}

// admit takes a new pass of each to the relay, which runs.
func (w *procWorld) admit(t *testing.T, ps ...*operator) {
	t.Helper()
	for _, o := range ps {
		file := filepath.Join(t.TempDir(), o.name+".pass")
		o.do("relay", "pass", file)
		if out, err := w.run(t, "relay", w.relay, nil, "relay", "allow", file, "--as", o.name); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	for _, o := range ps { // the relay reads its file every few seconds
		eventually(t, "the relay admits "+o.name, func() bool { _, err := o.try(nil, "relay", "check"); return err == nil })
	}
}

// pair is alice and bob, who met by cards and use a relay of their own.
func pair(t *testing.T) (w *procWorld, relay *osProc, alice, bob *operator) {
	t.Helper()
	w = newProcWorld(t)
	relay = w.openRelay(t)
	alice, bob = w.newcomer(t, "alice"), w.newcomer(t, "bob")
	alice.identity()
	bob.identity()
	meet(alice, bob, "--role", "signer")
	w.admit(t, alice, bob)
	return w, relay, alice, bob
}

func (o *operator) session(args ...string) *osProc {
	o.t.Helper()
	return o.procs.start(o.t, o.name, o.dir, o.g(args...)...)
}

// Two operators meet, talk both ways, and one of them leaves and comes back as a
// service. A workspace has one session, over programs.
//
// spec: SPO-Xmail-IF-021, SPO-Xmail-IF-022, SPO-Xmail-INV-001, SPO-Xrelay-IF-003
func TestProcsMeetTalkAndServe(t *testing.T) {
	_, relay, alice, bob := pair(t)
	mustHave(t, alice.do("message", "bob", "are you there?"), "Queued ", "waiting: bob has not been online yet")

	a, b := alice.session("session"), bob.session("session")
	a.waitFor(t, "bob is online")
	b.waitFor(t, "alice is online")
	b.waitFor(t, "    | are you there?")
	a.waitFor(t, "was delivered to bob's device")
	bob.do("message", "alice", "yes I am")
	a.waitFor(t, "    | yes I am")
	mustHave(t, bob.do("outbox"), "delivered to alice's device at ")

	for _, second := range []string{"session", "serve"} {
		if out, err := bob.try(nil, bob.g(second)...); err == nil || !strings.Contains(out, "session") {
			t.Errorf("a second %s on one workspace: %v\n%s", second, err, out)
		}
	}
	bob.do("message", "alice", "still the first one") // the refused one broke nothing
	a.waitFor(t, "    | still the first one")

	b.stop(t)
	mustHave(t, b.out.String(), "Session ended.")
	a.waitFor(t, "bob is offline")
	alice.do("message", "bob", "while you were away")
	time.Sleep(2 * time.Second)
	mustHave(t, alice.do("outbox"), "waiting: bob has not been online since ")

	s := bob.session("serve")
	s.waitFor(t, "Serving as ")
	eventually(t, "the message is delivered", func() bool { return strings.Count(a.out.String(), "was delivered to bob's device") == 2 })
	mustHave(t, bob.do("inbox"), `"while you were away"`)
	notLeaked(t, s.out.String(), "while you were away")
	s.signal(t, syscall.SIGTERM) // as systemd stops it
	if err := <-s.done; err != nil {
		t.Errorf("the service after SIGTERM: %v\n%s", err, s.out.String())
	}
	s.done <- nil
	mustHave(t, s.out.String(), "Stopped serving.")
	a.stop(t)
	notLeaked(t, relay.out.String(), "alice", "bob") // who is connected is not in the log of the relay
	relay.stop(t)
	mustHave(t, relay.out.String(), "The relay stopped.")
}

// A signing request goes out, is read and approved on the other computer, and the
// answer completes the registration.
//
// spec: SPO-Xparty-OUT-008, SPO-Xmail-IF-021
func TestProcsAskAndAnswer(t *testing.T) {
	w := newProcWorld(t)
	w.openRelay(t)
	alice, bob := w.newcomer(t, "alice"), w.newcomer(t, "bob")
	coSign(t, w.chain, alice, bob)
	w.admit(t, alice, bob)
	a, b := alice.session("session"), bob.session("session")
	b.waitFor(t, "is pending. Read it with: spo party review")
	m := reviewIDRE.FindStringSubmatch(bob.do("inbox"))
	if m == nil {
		t.Fatal("the inbox names no request")
	}
	mustHave(t, bob.do(bob.g("party", "review", m[1])...), "BEFORE YOU SIGN", "certificate  pool-registration", `"register quartz"`)
	mustHave(t, bob.answer([]string{"y"}, bob.g("party", "approve", m[1])...), "Signed.")
	a.waitFor(t, "The collection is complete: finish it with spo pool register quartz apay")
	b.stop(t)
	a.stop(t)
	mustHave(t, alice.answer([]string{"y"}, alice.g("pool", "register", "quartz", "apay")...), "Submitted transaction ")
	if n := len(w.chain.submitted); n != 1 {
		t.Errorf("%d transactions were submitted", n)
	}
}

// Processes that die while mail is on its way, on either side: nothing is lost,
// nothing comes twice, and the sender says "delivered" only of what the other side
// has on its disk.
//
// spec: SPO-Xmail-INV-001, SPO-Xmail-INV-003, SPO-Xmail-INV-005
func TestProcsKilledWhileDelivering(t *testing.T) {
	_, _, alice, bob := pair(t)
	a, b := alice.session("session"), bob.session("session")
	a.waitFor(t, "bob is online")
	b.waitFor(t, "alice is online")

	// bob's process stands still, so it can have stored nothing: alice may not say
	// that it is delivered. Then it is gone.
	b.signal(t, syscall.SIGSTOP)
	alice.do("message", "bob", "to a frozen device")
	time.Sleep(5 * time.Second)
	notLeaked(t, a.out.String()+alice.do("outbox"), "delivered to bob's device")
	b.kill(t)
	notLeaked(t, a.out.String()+alice.do("outbox"), "delivered to bob's device")

	texts := []string{"to a frozen device"}
	itemRE := regexp.MustCompile(`the message ([0-9a-f]{8}) was delivered to bob's device`)
	ids := map[string]string{} // of the item, by text
	for round := range 3 {
		for i := range 4 {
			text := fmt.Sprintf("round %d number %d", round, i)
			texts = append(texts, text)
			m := queuedRE.FindStringSubmatch(alice.do("message", "bob", text))
			if m == nil {
				t.Fatal("nothing was queued")
			}
			ids[text] = m[1]
		}
		before := len(itemRE.FindAllString(a.out.String(), -1))
		b = bob.session("session")
		eventually(t, "something is delivered", func() bool { return len(itemRE.FindAllString(a.out.String(), -1)) > before })
		if round == 1 { // the sender dies, not the receiver
			a.kill(t)
			b.kill(t)
			told := a.out.String()
			in := bob.do("inbox")
			for text, id := range ids {
				if strings.Contains(told, "the message "+id+" was delivered") && !strings.Contains(in, `"`+text+`"`) {
					t.Errorf("alice was told that %q is delivered, and bob does not have it", text)
				}
			}
			a = alice.session("session")
			continue
		}
		b.kill(t)
		// what alice was told until now, and shows on her disk, bob has on his
		told, box, in := a.out.String(), alice.do("outbox"), bob.do("inbox")
		for text, id := range ids {
			if (strings.Contains(told, "the message "+id+" was delivered") || deliveredItem(box, id)) && !strings.Contains(in, `"`+text+`"`) {
				t.Errorf("alice was told that %q is delivered, and bob does not have it:\n%s", text, in)
			}
		}
	}
	b = bob.session("session")
	eventually(t, "everything is delivered", func() bool {
		return strings.Contains(alice.do("outbox"), "Outbox: 0 waiting") || !strings.Contains(alice.do("outbox"), "waiting: ")
	})
	b.stop(t)
	a.stop(t)
	in := bob.do("inbox")
	for _, text := range texts {
		if n := strings.Count(in, `"`+text+`"`); n != 1 {
			t.Errorf("%q is %d times in the inbox", text, n)
		}
	}
	mustHave(t, bob.do("store", "verify"), "verified")
	mustHave(t, alice.do("store", "verify"), "verified")
}

// deliveredItem reports that spo outbox says of the item that it is delivered: the
// state is on the line after the one that names it.
func deliveredItem(box, id string) bool {
	_, after, ok := strings.Cut(box, id)
	if !ok {
		return false
	}
	if i := strings.Index(after, "\n"); i >= 0 {
		if j := strings.Index(after[i+1:], "\n"); j >= 0 {
			after = after[:i+1+j]
		}
	}
	return strings.Contains(after, "delivered to ")
}

// A peer is revoked by another command while it is connected: its connection ends,
// nothing goes to it and nothing of it is taken.
//
// spec: SPO-Xpeerlink-INV-201
func TestProcsRevokedWhileConnected(t *testing.T) {
	_, _, alice, bob := pair(t)
	a, b := alice.session("session"), bob.session("session")
	a.waitFor(t, "bob is online")
	b.waitFor(t, "alice is online")
	alice.answer([]string{"y"}, "party", "revoke", "bob")
	b.waitFor(t, "alice is offline")
	bob.do("message", "alice", "do you still read this?")
	if out, err := alice.try(nil, "message", "bob", "nothing for you"); err == nil {
		t.Errorf("a message to a revoked party:\n%s", out)
	}
	time.Sleep(10 * time.Second)
	notLeaked(t, a.out.String()+alice.do("inbox"), "do you still read this?")
	notLeaked(t, b.out.String(), "was delivered to alice's device")
	mustHave(t, bob.do("outbox"), "waiting: ")
	b.stop(t)
	a.stop(t)
}

// Three operators on one relay, which only they can use. It comes back after a
// restart with nobody at the keyboard, and one of them is taken off it while it is
// connected, and the others go on.
//
// spec: SPO-Xrelay-IF-002, SPO-Xrelay-IF-003, SPO-Xrelay-IF-004, SPO-Xrelay-INV-001, SPO-Xrelay-SEC-001
func TestProcsThreeOnTheirOwnRelay(t *testing.T) {
	w := newProcWorld(t)
	r := w.openRelay(t)
	ps := []*operator{w.newcomer(t, "alice"), w.newcomer(t, "bob"), w.newcomer(t, "carol")}
	for _, o := range ps {
		o.identity()
	}
	alice, bob, carol := ps[0], ps[1], ps[2]
	meet(alice, bob, "--role", "signer")
	meet(alice, carol, "--role", "signer")
	meet(bob, carol, "--role", "signer")

	if out, err := alice.try(nil, "relay", "check"); err == nil || !strings.Contains(out, "NOT admitted  this device") {
		t.Errorf("before anybody is admitted: %v\n%s", err, out)
	}
	w.admit(t, alice, bob)
	if out, err := carol.try(nil, "relay", "check"); err == nil || !strings.Contains(out, "NOT admitted  this device") {
		t.Errorf("carol, who gave no pass: %v\n%s", err, out)
	}
	w.admit(t, carol)
	mustHave(t, carol.do("relay", "check"), "admitted      this device", "admitted      the calls of alice", "admitted      the calls of bob")

	open := []*osProc{alice.session("session"), bob.session("session"), carol.session("serve")}
	for i, p := range open {
		for j, o := range ps {
			if i != j {
				p.waitFor(t, o.name+" is online")
			}
		}
	}
	alice.do("message", "carol", "one")
	open[0].waitFor(t, "was delivered to carol's device")

	r.kill(t) // the machine of the relay restarts
	bob.do("message", "carol", "two")
	r = w.serveRelay(t)
	open[1].waitFor(t, "was delivered to carol's device")

	// carol leaves the group: the relay is told, and each of the others revokes her
	// and gives a new pass
	for _, o := range []*operator{alice, bob} {
		o.answer([]string{"y", "y"}, "party", "revoke", "carol")
	}
	if out, err := w.run(t, "relay", w.relay, nil, "relay", "deny", "carol"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	w.admit(t, alice, bob)
	open[2].waitFor(t, "alice is offline")
	eventually(t, "carol is refused", func() bool {
		out, err := carol.try(nil, "relay", "check")
		return err != nil && strings.Count(out, "NOT admitted") == 3
	})
	seen := strings.Count(open[1].out.String(), "    | ")
	alice.do("message", "bob", "just us")
	open[1].waitFor(t, "    | just us")
	if n := strings.Count(open[1].out.String(), "    | "); n != seen+1 {
		t.Errorf("%d messages came to bob", n-seen)
	}
	for _, p := range open {
		p.stop(t)
	}
	r.stop(t)

	// without the relay a member does not go to anybody else's: the proxy would see it
	p := alice.session("session")
	p.waitFor(t, "Session of ")
	time.Sleep(3 * time.Second)
	p.stop(t)
	b, err := os.ReadFile(filepath.Join(w.relay, "relay.json"))
	if err != nil {
		t.Fatal(err)
	}
	if entries, _ := os.ReadDir(w.relay); len(entries) != 1 || bytes.Contains(b, []byte("just us")) {
		t.Errorf("the relay left %v", entries) // its one file is what it is
	}
	if _, err := os.Stat(filepath.Join(w.relay, cli.WorkspaceFile)); err == nil {
		t.Error("the relay made a workspace")
	}
}

// A device that replaces its tunnel key is unknown to the relay of its group, which
// admits the replaced one until it has the new pass. Both commands say so, and with
// two new passes the two meet again without a new card.
//
// spec: SPO-Xrelay-IF-005, SPO-Xpeerlink-INV-208
func TestProcsANewTunnelKeyNeedsANewPass(t *testing.T) {
	w, relay, alice, bob := pair(t)
	allowed := func() string {
		b, err := os.ReadFile(filepath.Join(w.relay, "relay.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	before := allowed()

	mustHave(t, alice.do("party", "rotate", "--tailcat", "--yes"),
		"The peer link uses your group's own relay at ", "REPLACES the tailcat node key", "to \"bob\": no new link card is needed", "still admits the OLD key", "spo relay pass FILE --overwrite")
	alice.groups = first4(t, alice.do("party", "show"))
	if out, err := alice.try(nil, "relay", "check"); err == nil || strings.Count(out, "NOT admitted") != 2 {
		t.Errorf("the new key at the relay: %v\n%s", err, out)
	}
	dir := filepath.Join(t.TempDir(), "out")
	alice.do("outbox", "export", dir, "--yes")
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("%v %v", files, err)
	}
	bob.do(bob.g("inbox", "import", files[0])...)
	mustHave(t, bob.answer([]string{alice.groups, "y"}, "party", "rotation", "accept", "alice"),
		"no new link card is needed", "does not admit the new calls of alice", "spo relay pass FILE --overwrite")
	if out, err := bob.try(nil, "relay", "check"); err == nil || !strings.Contains(out, "NOT admitted  the calls of alice") {
		t.Errorf("alice's new calls at the relay: %v\n%s", err, out)
	}
	if allowed() != before {
		t.Fatal("the relay changed by itself")
	}

	w.admit(t, alice, bob)
	now := allowed()
	old := regexp.MustCompile(`[0-9a-f]{64}`).FindAllString(before[strings.Index(before, "members"):], -1)
	if len(old) != 4 {
		t.Fatalf("%d keys were admitted: %s", len(old), before)
	}
	kept := 0
	for _, k := range old {
		if strings.Contains(now, k) {
			kept++
		}
	}
	if kept != 1 { // bob's own listen key
		t.Errorf("%d of the four keys before are still admitted", kept)
	}
	a, b := alice.session("session"), bob.session("session")
	a.waitFor(t, "bob is online")
	b.waitFor(t, "alice is online")
	alice.do("message", "bob", "same device, new key")
	b.waitFor(t, "    | same device, new key")
	a.stop(t)
	b.stop(t)
	relay.stop(t)
}

// What goes wrong around the relay is said, and costs nothing: a second one on the
// same port, a relay that moved, the commands that know only maps, and a terminal
// window that is closed on a session.
//
// spec: SPO-Xrelay-INV-002, SPO-Xrelay-IF-003, SPO-Xmail-IF-024
func TestProcsRelayMistakes(t *testing.T) {
	w, r, alice, bob := pair(t)
	if out, err := w.run(t, "relay", w.relay, nil, "relay", "serve"); err == nil || !strings.Contains(out, "address already in use") {
		t.Errorf("a second relay: %v\n%s", err, out)
	}
	if out, err := w.run(t, "relay", w.relay, nil, "relay", "init", "--host", "127.0.0.1"); err == nil || !strings.Contains(out, "nothing was changed") {
		t.Errorf("a relay over a relay: %v\n%s", err, out)
	}
	for _, args := range [][]string{{"party", "serve"}, {"party", "connect", "bob"}} {
		if out, err := alice.try(nil, alice.g(args...)...); err == nil || !strings.Contains(out, "use spo session or spo serve") {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}

	// the window is closed: the session ends, and the next one opens at once
	s := alice.session("session")
	s.waitFor(t, "Session of ")
	s.signal(t, syscall.SIGHUP)
	s.done <- <-s.done
	s = alice.session("session")
	s.waitFor(t, "Session of ")
	s.stop(t)

	// another relay: nobody can call the old address, which is said once, and new
	// cards help
	r.stop(t)
	old := w.addr
	r = w.openRelay(t)
	for _, o := range []*operator{alice, bob} {
		file := filepath.Join(o.dir, "config.toml")
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, bytes.ReplaceAll(b, []byte(old), []byte(w.addr)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s = alice.session("session")
	s.waitFor(t, "--new-address")
	time.Sleep(10 * time.Second)
	s.stop(t)
	if n := strings.Count(s.out.String(), "--new-address"); n != 1 {
		t.Errorf("said %d times:\n%s", n, s.out.String())
	}
	dir := t.TempDir()
	for _, p := range [][2]*operator{{alice, bob}, {bob, alice}} {
		card := filepath.Join(dir, p[0].name+".card")
		p[0].do("party", "card", "export", card, "--for", p[1].name, "--new-address")
		p[1].do("party", "card", "import", card)
	}
	w.admit(t, alice, bob)
	a, b := alice.session("session"), bob.session("session")
	a.waitFor(t, "bob is online")
	alice.do("message", "bob", "we moved")
	b.waitFor(t, "    | we moved")
	b.stop(t)
	a.stop(t)
	r.stop(t)
}
