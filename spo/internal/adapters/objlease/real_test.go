package objlease_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/objlease"
	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3client"
	"github.com/mochipool/workbench/spo/internal/adapters/systemclock"
	"github.com/mochipool/workbench/spo/test/s3real"
)

// The lease against a real service (docs/development/real-service-tests.md): many
// processes, each a holder of its own, that take turns on one object.

const (
	envChild  = "SPO_TEST_LEASE_CHILD" // the file of the history
	envTurns  = "SPO_TEST_LEASE_TURNS" // how many turns the child takes
	envCrash  = "SPO_TEST_LEASE_CRASH" // the turn in which it is killed, 0 for none
	leaseWS   = "0123456789abcdef0123456789abcdef"
	processes = 8
	turnsEach = 200
)

// realTimes make a crashed holder cost eight seconds and the drain.
var realTimes = objlease.Times{Duration: 6 * time.Second, Margin: 2 * time.Second, Drain: 2100 * time.Millisecond, Poll: 20 * time.Millisecond, RequestTimeout: 2 * time.Second}

// turn is one line of the history. The times are of one computer's clock.
type turn struct {
	Pid      int
	Gen      uint64
	From, To int64 // from after the take was confirmed to before the release
	Count    int   // what the shared counter was made
	Killed   bool
	Sent     int64 // of a killed holder: when its last confirmed lease write was sent
}

func TestRealS3LeaseUnderContention(t *testing.T) {
	s := s3real.Open(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if err := objlease.Init(ctx, s.Client(t, s.Bucket), objlease.Key(s.Prefix), leaseWS); err != nil {
		t.Fatal(err)
	}
	history := filepath.Join(t.TempDir(), "history")
	child := func(turns, crash int) (string, error) {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRealS3LeaseChild$", "-test.count=1", "-test.timeout=20m")
		cmd.Env = append(append(os.Environ(), s.ChildEnv()...), envChild+"="+history, envTurns+"="+strconv.Itoa(turns), envCrash+"="+strconv.Itoa(crash))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	start := time.Now()
	var wg sync.WaitGroup
	for i := range processes {
		wg.Go(func() {
			left := turnsEach
			if i < 3 { // killed in the middle of a turn, and started again
				crash := 40 * (i + 1)
				if out, err := child(left, crash); err == nil {
					t.Errorf("the process was not killed:\n%s", out)
				}
				left -= crash
			}
			if out, err := child(left, 0); err != nil {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	lost := 0
	for running := true; running; {
		select {
		case <-done:
			running = false
		case <-time.After(150 * time.Millisecond):
			if s.Front != nil { // an answer is lost now and then, whosesoever it is
				s.Front.LoseAnswers(1)
				lost++
			}
		}
	}
	if s.Front != nil {
		s.Front.Heal()
	}

	f, err := os.Open(history)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var h []turn
	for sc := bufio.NewScanner(f); sc.Scan(); {
		var e turn
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("%q: %v", sc.Text(), err)
		}
		h = append(h, e)
	}
	t.Logf("%d turns of %d processes in %v, about %d answers lost", len(h), processes, time.Since(start).Round(time.Second), lost)
	if len(h) != processes*turnsEach {
		t.Errorf("%d turns, want %d", len(h), processes*turnsEach)
	}
	slices.SortFunc(h, func(a, b turn) int { return int(a.From - b.From) })
	kills := 0
	for i, e := range h {
		if e.Count != i+1 {
			t.Fatalf("turn %d made the counter %d: an update was lost, or two were made at once: %+v after %+v", i+1, e.Count, e, h[max(i-1, 0)])
		}
		if i == 0 {
			continue
		}
		p := h[i-1]
		if e.Gen <= p.Gen {
			t.Errorf("generation %d after %d", e.Gen, p.Gen)
		}
		if e.From <= p.To {
			t.Errorf("two held at once: %+v and %+v", p, e)
		}
		if p.Killed {
			kills++
			if d := time.Duration(e.From - p.Sent); d < realTimes.TakeAfter() {
				t.Errorf("a killed holder was passed over %v after its last sign of life, not %v", d, realTimes.TakeAfter())
			} else {
				t.Logf("a killed holder was passed over after %v", d.Round(time.Millisecond))
			}
		}
	}
	if kills != 3 {
		t.Errorf("%d killed holders were passed over, want 3", kills)
	}
}

// TestRealS3LeaseChild is one process of TestRealS3LeaseUnderContention.
func TestRealS3LeaseChild(t *testing.T) {
	history := os.Getenv(envChild)
	if history == "" {
		t.Skip("a child of TestRealS3LeaseUnderContention")
	}
	turns, _ := strconv.Atoi(os.Getenv(envTurns))
	crash, _ := strconv.Atoi(os.Getenv(envCrash))
	s := s3real.Open(t)
	c := s.Client(t, s.Bucket)
	counter := s.Prefix + "/counter"
	ctx := context.Background()
	for n := 1; n <= turns; n++ {
		l := acquire(t, ctx, c, s)
		from := time.Now().UnixNano()
		_, gen := l.Writer()
		// The counter is overwritten without a condition: only the lease keeps two
		// processes from making it the same number.
		mine, count := "", 0
		for mine == "" {
			o, err := get(ctx, c, counter)
			if err != nil {
				continue
			}
			was, of, _ := strings.Cut(string(o), " ")
			v, _ := strconv.Atoi(was)
			if of == fmt.Sprint(gen) { // written, and the answer was lost
				mine, count = of, v
				break
			}
			if _, held := l.Until(); !held {
				t.Fatalf("the lease was lost within a turn")
			}
			st, code, err := s.Overwrite(s.Bucket, counter, fmt.Appendf(nil, "%d %d", v+1, gen))
			if err == nil && st != 200 {
				t.Fatalf("%d %s", st, code)
			}
		}
		e := turn{Pid: os.Getpid(), Gen: gen, From: from, Count: count}
		if e.Killed = n == crash; e.Killed {
			for l.Renew(ctx) != nil {
				if _, held := l.Until(); !held {
					t.Fatal("the lease was lost before the crash")
				}
			}
			until, _ := l.Until()
			e.Sent = until.Add(-realTimes.Term()).UnixNano()
		}
		e.To = time.Now().UnixNano()
		if _, held := l.Until(); !held {
			t.Fatal("the lease was lost within a turn")
		}
		b, _ := json.Marshal(e)
		f, err := os.OpenFile(history, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		f.Close()
		if e.Killed {
			self, _ := os.FindProcess(os.Getpid())
			self.Kill()
			select {}
		}
		if err := l.Release(ctx); err != nil && !errors.Is(err, s3client.ErrOutcomeUnknown) {
			t.Fatal(err)
		}
	}
}

func acquire(t *testing.T, ctx context.Context, c *s3client.Client, s *s3real.Server) *objlease.Lease {
	t.Helper()
	for {
		l, err := objlease.New(objlease.Config{Store: c, Key: objlease.Key(s.Prefix), Workspace: leaseWS, Device: "p" + strconv.Itoa(os.Getpid()),
			Clock: systemclock.Clock{}, Times: realTimes, Tick: 5 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		if err = l.Acquire(ctx); err == nil {
			return l
		}
		t.Logf("not taken, once more: %v", err) // the term ended while an answer was waited for
	}
}

func get(ctx context.Context, c *s3client.Client, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	o, err := c.Get(ctx, s3client.GetInput{Key: key, MaxBytes: 64})
	if errors.Is(err, s3client.ErrNotFound) {
		return []byte("0 none"), nil
	}
	return bytes.Clone(o.Body), err
}
