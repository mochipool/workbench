package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/objlease"
	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3client"
	"github.com/mochipool/workbench/spo/internal/app/workstate"
	"github.com/mochipool/workbench/spo/internal/domain/wsstate"
	"github.com/mochipool/workbench/spo/test/s3real"
)

// The program on a real object store (docs/development/real-service-tests.md). The
// authenticator is a stand-in (fakefido).

// realHome is remoteEnv on the real service: the location of a workspace of this
// test, or "" for a service that does not keep two writers apart. Such a one must be
// refused, which the caller then checks.
func realHome(t *testing.T) (s *s3real.Server, location string, honest bool) {
	t.Helper()
	s = s3real.Open(t)
	isolateTmp(t)
	for k, v := range s.Env() {
		t.Setenv(k, v)
	}
	realTimes(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := s3client.CheckConditionalWrites(ctx, s.Client(t, s.Bucket), s.Prefix+"/")
	if err != nil {
		t.Logf("this service is not one for a workspace: %v", err)
	}
	return s, "s3://" + s.Bucket + "/" + s.Prefix + "/ws", err == nil
}

// realTimes leave room for a service that takes its time.
func realTimes(t *testing.T) {
	leaseTimes = objlease.Times{Duration: 9 * time.Second, Margin: 3 * time.Second, Drain: 3100 * time.Millisecond, Poll: 200 * time.Millisecond, RequestTimeout: 3 * time.Second}
	turnTimes.Poll = 500 * time.Millisecond
	t.Cleanup(func() { leaseTimes, turnTimes = objlease.Times{}, workstate.DefaultTurnTimes() })
}

func TestRealS3Workspace(t *testing.T) {
	s, home, honest := realHome(t)
	rig := newDeviceRunner(t)
	desk, _ := toHardwareDR(t, rig)
	run := func(dir string, args ...string) (string, error) {
		t.Helper()
		return drCmd{t, rig, dir}.run(map[string]string{"--fido2-pin-fd": fidoPIN}, append([]string{"--fido2-device", dev0}, args...)...)
	}
	must := func(dir string, args ...string) string {
		t.Helper()
		out, err := run(dir, args...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	out, err := run(desk, "store", "move", home, "--device", "desk", "--yes")
	if !honest {
		if err == nil || !strings.Contains(err.Error(), "cannot hold a workspace") {
			t.Fatalf("a move to it: %v\n%s", err, out)
		}
		if !exists(filepath.Join(desk, "workspace.spo")) {
			t.Fatal("the workspace is gone")
		}
		must(desk, "store", "verify")
		t.Logf("refused, as it must be: %v", err)
		return
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	head := attachRE.FindStringSubmatch(out)
	if head == nil {
		t.Fatalf("%s", out)
	}
	sign := func(args ...string) string {
		t.Helper()
		out, err := drCmd{t, rig, desk}.run(map[string]string{"--fido2-pin-fd": fidoPIN, "--checkpoint-pin-fd": fidoPIN2}, append([]string{"--fido2-device", dev0}, args...)...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
		return out
	}
	sign("workspace", "checkpoint-key", "enroll", "--checkpoint-device", dev1)
	pin := longPinRE.FindStringSubmatch(sign("store", "checkpoint", "--checkpoint-device", dev1))
	if pin == nil {
		t.Fatal("no pin")
	}
	laptop := filepath.Join(t.TempDir(), "ws")
	must(laptop, "store", "attach", home, "--network", "preview", "--head", head[1], "--pin", pin[1], "--device", "laptop")

	// what a hostile store has kept: the pointer and the copy it names
	c := s.Client(t, s.Bucket)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	key := func(n string) string { return s.Prefix + "/ws/" + n }
	read := func(k string) []byte {
		t.Helper()
		o, err := c.Get(ctx, s3client.GetInput{Key: k, MaxBytes: 16 << 20})
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), o.Body...)
	}
	put := func(k string, b []byte) {
		t.Helper()
		if st, code, err := s.Overwrite(s.Bucket, k, b); err != nil || st != 200 {
			t.Fatalf("%d %s %v", st, code, err)
		}
	}
	old := read(key("state"))
	st, err := wsstate.Decode(old)
	if err != nil {
		t.Fatal(err)
	}
	oldCopy := read(key(st.Blob.Name))

	must(laptop, "pool", "vrf", "generate", "first")
	if out, err := run(desk, "pool", "vrf", "generate", "first"); err == nil {
		t.Fatalf("the desk does not see what the laptop stored:\n%s", out)
	}
	newest := headArg(t, must(desk, "store", "verify", "--head", head[1]))
	mustHave(t, must(desk, "store", "location"), home, "free", "Signed checkpoint: sequence ")
	if out, err := run(desk, "store", "convert", "--to-layout", filepath.Join(t.TempDir(), "layout")); err == nil {
		t.Errorf("a conversion of a workspace in a bucket:\n%s", out)
	}

	// the store goes back to the older state
	good := read(key("state"))
	put(key(st.Blob.Name), oldCopy)
	put(key("state"), old)
	for _, args := range [][]string{{"store", "slots"}, {"store", "verify"}, {"pool", "vrf", "generate", "second"}} {
		for _, dir := range []string{desk, laptop} {
			if out, err := run(dir, args...); err == nil || !strings.Contains(err.Error(), "older") {
				t.Errorf("%v of a workspace that was put back: %v\n%s", args, err, out)
			}
		}
	}
	if out, err := run(filepath.Join(t.TempDir(), "ws"), "store", "attach", home, "--network", "preview", "--head", newest); err == nil || !strings.Contains(err.Error(), "older state") {
		t.Errorf("an attach to it: %v\n%s", err, out)
	}
	put(key("state"), good)
	must(desk, "store", "verify", "--head", newest)

	// and home again, where it can be converted
	must(desk, "store", "move", desk, "--yes")
	must(desk, "store", "verify")
	must(desk, "store", "convert", "--to-layout", filepath.Join(t.TempDir(), "layout"), "--no-checkpoint")
	if out, err := run(laptop, "store", "verify"); err == nil || !strings.Contains(err.Error(), "moved away") {
		t.Errorf("the place it left: %v\n%s", err, out)
	}
}

const envRealSPO = "SPO_TEST_S3_SPO" // the JSON of a spoCall

type spoCall struct {
	Rig, Cfg string
	Args     []string
}

// TestRealS3SPO is a process of its own that runs one command of the program.
func TestRealS3SPO(t *testing.T) {
	raw := os.Getenv(envRealSPO)
	if raw == "" {
		t.Skip("a child of TestRealS3Turns")
	}
	var c spoCall
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	realTimes(t)
	ownRelays.Store(ownAddress(t), true) // the relay is the parent's (privateDERP)
	at := startOnBucket(t, &fidoRig{dir: c.Rig, cfg: c.Cfg}, c.Args[0], c.Args[1:]...)
	sent := 0
	flush := func() { // the parent waits for what a session says
		s := at.out.String()
		fmt.Print(s[sent:])
		sent = len(s)
	}
	for {
		select {
		case err := <-at.done:
			at.done <- err // the cleanup waits for it too
			flush()
			if err != nil {
				t.Fatal(err)
			}
			return
		case <-time.After(20 * time.Millisecond):
			flush()
		}
	}
}

// A session and writers beside it, each a process of the operating system, then a
// session that is killed.
func TestRealS3Turns(t *testing.T) {
	_, home, honest := realHome(t)
	if !honest {
		t.Skip("this service cannot hold a workspace; TestRealS3Workspace checks that it is refused")
	}
	derp := privateDERP(t)
	rig := newFidoRig(t, "realturns", "")
	desk, _ := toHardware(t, rig)
	mustOn(t, rig, desk, "party", "init", "--label", "desk", "--tailcat")
	head := attachRE.FindStringSubmatch(mustOn(t, rig, desk, "store", "move", home, "--device", "desk", "--yes"))
	if head == nil {
		t.Fatal("no head")
	}
	laptop := filepath.Join(t.TempDir(), "ws")
	mustOn(t, rig, laptop, "store", "attach", home, "--network", "preview", "--head", head[1], "--device", "laptop")
	goOnline(t, desk, derp)
	toml, err := os.ReadFile(filepath.Join(laptop, "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(toml), `mode = "offline"`) {
		goOnline(t, laptop, derp)
	} else if err := os.WriteFile(filepath.Join(laptop, "config.toml"), append(toml, "\n[tailcat]\nderp_map_url = \""+derp+"\"\n"...), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	spo := func(out *lockedBuf, args ...string) *osexec.Cmd {
		b, _ := json.Marshal(spoCall{Rig: rig.dir, Cfg: rig.cfg, Args: args})
		cmd := osexec.CommandContext(ctx, os.Args[0], "-test.run=^TestRealS3SPO$", "-test.count=1")
		cmd.Env = append(os.Environ(), envRealSPO+"="+string(b))
		cmd.Stdout, cmd.Stderr = out, out
		return cmd
	}
	genesis := writeGenesis(t)
	so := &lockedBuf{}
	session := spo(so, desk, "session", "--shelley-genesis", genesis)
	if err := session.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- session.Wait() }()
	defer func() { session.Process.Kill(); <-ended }()
	(&bg{out: so, done: ended}).waitFor(t, "Outbox: 0 waiting")

	const writers, each = 4, 3
	var wg sync.WaitGroup
	for i := range writers {
		dir := []string{desk, laptop}[i%2]
		wg.Go(func() {
			for n := range each {
				o := &lockedBuf{}
				if err := spo(o, dir, "pool", "vrf", "generate", fmt.Sprintf("w%dn%d", i, n)).Run(); err != nil {
					t.Errorf("writer %d: %v\n%s", i, err, o.String())
				}
			}
		})
	}
	wg.Wait()
	mustOn(t, rig, laptop, "store", "verify", "--head", head[1])
	for i := range writers {
		for n := range each {
			if out, err := newKeys(t, rig, laptop, fmt.Sprintf("w%dn%d", i, n)); err == nil {
				t.Errorf("what writer %d stored is lost:\n%s", i, out)
			}
		}
	}

	o := &lockedBuf{}
	if err := spo(o, laptop, "session", "--shelley-genesis", genesis).Run(); err == nil || !strings.Contains(o.String(), `already running at "desk"`) {
		t.Fatalf("a second session: %v\n%s", err, o.String())
	}
	select {
	case err := <-ended:
		ended <- err
		t.Fatalf("the session ended by itself: %v\n%s", err, so.String())
	default:
	}
	session.Process.Kill() // a crash: its place is free when its lease has lapsed
	killed := time.Now()
	next := startOnBucket(t, rig, laptop, "session", "--shelley-genesis", genesis)
	next.waitFor(t, "Outbox: 0 waiting")
	if d := time.Since(killed); d < leaseTimes.Term() {
		t.Errorf("the next session began %v after the crash", d)
	} else {
		t.Logf("the next session began %v after the crash", d.Round(time.Second))
	}
	next.stop(t)
}

func TestRealS3Backup(t *testing.T) {
	s := s3real.Open(t)
	bucket := s.LockBucket(t)
	isolateTmp(t)
	for k, v := range s.Env() {
		t.Setenv(k, v)
	}
	rig := newFidoRig(t, "realsink", "")
	dir, _ := toHardware(t, rig)
	url := "s3://" + bucket + "/" + s.Prefix
	var pins []string
	for _, pool := range []string{"one", "two"} {
		if out, err := newKeys(t, rig, dir, pool); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		pins = append(pins, pinOf(t, mustOn(t, rig, dir, "store", "backup", "--sink", url)))
	}
	list, err := exec(t, nil, "-C", dir, "store", "backups", "--sink", url)
	if err != nil || strings.Count(list, "backups/") < 2 {
		t.Fatalf("%v\n%s", err, list)
	}
	for i, pin := range pins {
		fresh := t.TempDir()
		mustOn(t, rig, fresh, "store", "restore", "--sink", url, "--pin", pin, "--network", "preview")
		mustOn(t, rig, fresh, "store", "verify")
		if out, err := newKeys(t, rig, fresh, "two"); (err == nil) != (i == 0) {
			t.Errorf("backup %d: %v\n%s", i, err, out)
		}
	}
	// a backup cannot be deleted before its time, by the credential that wrote it
	c := s.Client(t, bucket)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	vs, err := c.ListAllVersions(ctx, s.Prefix+"/", 100)
	if err != nil || len(vs) == 0 {
		t.Fatalf("%d versions: %v", len(vs), err)
	}
	for _, v := range vs {
		if _, err := c.DeleteVersion(ctx, v.Key, v.VersionID); err == nil {
			t.Errorf("%s was deleted", v.Key)
		} else if errors.Is(err, s3client.ErrOutcomeUnknown) {
			t.Error(err)
		}
	}
	// long-lived keys, and a bucket without Object Lock
	if out, err := onComputer(t, rig, dir, "store", "backup", "--sink", "s3://"+s.Bucket+"/"+s.Prefix); err == nil || !strings.Contains(err.Error(), "Object Lock") {
		t.Errorf("a bucket without Object Lock: %v\n%s", err, out)
	}
	t.Setenv("AWS_SESSION_TOKEN", "")
	if out, err := onComputer(t, rig, dir, "store", "backup", "--sink", url); err == nil {
		t.Errorf("a static key was used:\n%s", out)
	} else {
		t.Logf("a static key: %v", err)
	}
}
