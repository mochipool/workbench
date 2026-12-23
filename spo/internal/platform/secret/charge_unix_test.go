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

// chargePages is the locked-memory limit of the child, in pages, and
// chargeWide the larger one it measures under first.
const (
	chargePages = 64
	chargeWide  = 512
)

// The budget counts, for each buffer, the pages memguard locks: the inner
// pages, not the two guard pages around them, and nothing once a buffer is
// gone. That is right only if the system charges a process the same. A child
// measures it under a limit of 512 pages and then of 64: how many single pages
// it can lock, how many pages inside a mapping of three with the outer two
// closed (the shape of a guarded buffer), the same again after everything was
// released, whether half the limit can be locked in one piece, and what
// measuredLimit finds. On Linux all of the limit can be locked. On macOS some
// of it cannot (systemShare says how much is allowed for), which is why the
// budget there starts from the measured limit. A limit the user may not set is
// left out, and so is everything for a user who is not held to limits.
func TestTheSystemChargesTheLockedPagesOnly(t *testing.T) {
	ps := os.Getpagesize()
	if os.Getenv(chargeChild) != "" {
		var rl unix.Rlimit
		if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &rl); err != nil {
			fmt.Println("getrlimit:", err)
			os.Exit(1)
		}
		for _, pages := range []int{chargeWide, chargePages} {
			if uint64(rl.Max) < uint64(pages*ps) {
				fmt.Printf("charge: a limit of %d pages is above the hard limit of %d bytes\n", pages, uint64(rl.Max))
				continue
			}
			measureCharge(ps, pages)
		}
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTheSystemChargesTheLockedPagesOnly$", "-test.count=1")
	cmd.Env = append(os.Environ(), chargeChild+"=1")
	out, err := cmd.CombinedOutput()
	ms := regexp.MustCompile(`charge: limit=(\d+) single=(\d+) shaped=(\d+) again=(\d+) big=(\d) measured=(\d+)`).FindAllSubmatch(out, -1)
	if err != nil {
		t.Fatalf("the measuring child: %v\n%s", err, out)
	}
	if len(ms) == 0 {
		t.Skipf("the hard limit of this user is below %d pages, so no limit can be set to measure under:\n%s", chargePages, out)
	}
	for _, m := range ms {
		n := func(i int) int { v, _ := strconv.Atoi(string(m[i])); return v }
		limit, single, shaped, again, big, measured := n(1), n(2), n(3), n(4), n(5) == 1, n(6)
		t.Logf("with a limit of %d pages of %d bytes: %d single pages, %d guarded shapes, %d single pages after release, half the limit at once: %v, measured limit: %d pages%s",
			limit, ps, single, shaped, again, big, measured, systemLimits())
		if single >= 4*limit {
			t.Skip("this user is not held to the limit (root may lock past it), so there is nothing to measure")
		}
		if shaped != single || again != single || !big {
			t.Errorf("limit %d: the system does not charge what the budget counts: %d single pages, so want %d, %d and true", limit, single, single, single)
		}
		if missing := (limit - single) * ps; missing < 0 || missing > systemShare {
			t.Errorf("limit %d: %d bytes of the limit cannot be locked, and MinimumBudget allows for %d", limit, missing, systemShare)
		}
		if measured != single {
			t.Errorf("limit %d: measuredLimit says %d pages, and %d single pages could be locked", limit, measured, single)
		}
	}
}

// measureCharge is the child: it lowers its limit to pages pages, measures and
// prints.
func measureCharge(ps, pages int) {
	lim := uint64(pages * ps)
	if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &unix.Rlimit{Cur: lim, Max: lim}); err != nil {
		fmt.Println("setrlimit:", err)
		os.Exit(1)
	}
	most := 4 * pages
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
	if mem, err := unix.Mmap(-1, 0, pages/2*ps, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON); err == nil {
		if unix.Mlock(mem) == nil {
			big = 1
			unix.Munlock(mem)
		}
		unix.Munmap(mem)
	}
	measured := measuredLimit(lim, uint64(ps), lockableBySystem) / uint64(ps)
	fmt.Printf("charge: limit=%d single=%d shaped=%d again=%d big=%d measured=%d\n", pages, single, shaped, again, big, measured)
}
