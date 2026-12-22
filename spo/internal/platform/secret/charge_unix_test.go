//go:build unix

package secret

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

const chargeChild = "SPO_TEST_CHARGE_CHILD"

// chargePages is the locked-memory limit of the child, in pages.
const chargePages = 64

// The budget counts, for each buffer, the pages memguard locks: the inner
// pages, not the two guard pages around them, and nothing once a buffer is
// gone. That is right only if the system charges a process the same. A child
// with a limit of 64 pages measures it: how many single pages it can lock, how
// many pages inside a mapping of three with the outer two closed (the shape of
// a guarded buffer), the same again after everything was released, and whether
// half the limit can be locked in one piece.
func TestTheSystemChargesTheLockedPagesOnly(t *testing.T) {
	ps := os.Getpagesize()
	if os.Getenv(chargeChild) != "" {
		measureCharge(ps)
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTheSystemChargesTheLockedPagesOnly$", "-test.count=1")
	cmd.Env = append(os.Environ(), chargeChild+"=1")
	out, err := cmd.CombinedOutput()
	m := regexp.MustCompile(`charge: single=(\d+) shaped=(\d+) again=(\d+) big=(\d)`).FindSubmatch(out)
	if err != nil || m == nil {
		t.Fatalf("the measuring child: %v\n%s", err, out)
	}
	n := func(i int) int { v, _ := strconv.Atoi(string(m[i])); return v }
	single, shaped, again, big := n(1), n(2), n(3), n(4) == 1
	t.Logf("with a limit of %d pages of %d bytes: %d single pages, %d guarded shapes, %d single pages after release, half the limit at once: %v%s",
		chargePages, ps, single, shaped, again, big, systemLimits())
	if single >= 4*chargePages {
		t.Skip("this user is not held to the limit (root may lock past it), so there is nothing to measure")
	}
	if single != chargePages || shaped != chargePages || again != chargePages || !big {
		t.Errorf("the system does not charge what the budget counts: want %d, %d, %d and true", chargePages, chargePages, chargePages)
	}
}

// measureCharge is the child: it lowers its limit, measures and prints.
func measureCharge(ps int) {
	lim := uint64(chargePages * ps)
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: lim, Max: lim}); err != nil {
		fmt.Println("setrlimit:", err)
		os.Exit(1)
	}
	const most = 4 * chargePages
	type held struct{ whole, locked []byte }
	release := func(hs []held) {
		for _, h := range hs {
			unix.Munlock(h.locked)
			unix.Mprotect(h.whole, unix.PROT_READ|unix.PROT_WRITE)
			unix.Munmap(h.whole)
		}
	}
	fill := func(guards int) int {
		var hs []held
		defer func() { release(hs) }()
		for len(hs) < most {
			mem, err := unix.Mmap(-1, 0, (1+2*guards)*ps, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
			if err != nil {
				break
			}
			inner := mem[guards*ps : (guards+1)*ps]
			if err := unix.Mlock(inner); err != nil {
				unix.Munmap(mem)
				break
			}
			inner[0] = 1
			if guards == 1 {
				unix.Mprotect(mem[:ps], unix.PROT_NONE)
				unix.Mprotect(mem[2*ps:], unix.PROT_NONE)
			}
			hs = append(hs, held{mem, inner})
		}
		return len(hs)
	}
	single := fill(0)
	shaped := fill(1)
	again := fill(0)
	big := 0
	if mem, err := unix.Mmap(-1, 0, chargePages/2*ps, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON); err == nil {
		if unix.Mlock(mem) == nil {
			big = 1
			unix.Munlock(mem)
		}
		unix.Munmap(mem)
	}
	fmt.Printf("charge: single=%d shaped=%d again=%d big=%d\n", single, shaped, again, big)
	os.Exit(0)
}
