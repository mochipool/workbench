package main

import (
	"context"
	"image"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/camera"
	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

var (
	qrLineRE = regexp.MustCompile(`M(\d+) (\d+)([hv])(\d+)`)
	qrPathRE = regexp.MustCompile(`<path id="code" [^>]* d="([^"]+)"`)
)

// screenshot is what a person sees of the QR code of an SVG: the squares that are drawn,
// and not the copy of the card inside the file.
func screenshot(t *testing.T, svg string, scale int) *image.Gray {
	t.Helper()
	raw, err := os.ReadFile(svg)
	if err != nil {
		t.Fatal(err)
	}
	m := qrPathRE.FindSubmatch(raw)
	if m == nil {
		t.Fatal("no QR code is drawn")
	}
	n := func(s string) int { v, _ := strconv.Atoi(s); return v }
	type square struct{ x, y int }
	var dots []square
	side := 0
	for _, l := range qrLineRE.FindAllStringSubmatch(string(m[1]), -1) {
		for k := range n(l[4]) + 1 {
			d := square{n(l[1]) + k, n(l[2])}
			if l[3] == "v" {
				d = square{n(l[1]), n(l[2]) + k}
			}
			dots, side = append(dots, d), max(side, d.x+1, d.y+1)
		}
	}
	t.Logf("%s: a QR code of %d squares a side", filepath.Base(svg), side)
	const edge = 4
	img := image.NewGray(image.Rect(0, 0, (side+2*edge)*scale, (side+2*edge)*scale))
	for i := range img.Pix {
		img.Pix[i] = 240
	}
	ring := func(x, y, from, to float64) { // in squares of the code
		s := float64(scale)
		for py := int((y - to + edge) * s); py < int((y+to+edge)*s); py++ {
			for px := int((x - to + edge) * s); px < int((x+to+edge)*s); px++ {
				if d := math.Hypot((float64(px)+.5)/s-edge-x, (float64(py)+.5)/s-edge-y); d >= from && d <= to {
					img.Pix[py*img.Stride+px] = 50
				}
			}
		}
	}
	for _, d := range dots {
		ring(float64(d.x)+.5, float64(d.y)+.5, 0, .47)
	}
	far := float64(side) - 3.5
	for _, e := range [][2]float64{{3.5, 3.5}, {far, 3.5}, {3.5, far}} {
		for d := 0.0; d <= 3; d += .25 { // the eyes, as squares
			if d > 1 && d < 3 {
				continue
			}
			for k := -d; k <= d; k += .25 {
				ring(e[0]+k, e[1]-d, 0, .5)
				ring(e[0]+k, e[1]+d, 0, .5)
				ring(e[0]-d, e[1]+k, 0, .5)
				ring(e[0]+d, e[1]+k, 0, .5)
			}
		}
	}
	return img
}

// table is a camera that sees nothing at first, and then a card.
type table struct {
	card   *image.Gray
	show   chan struct{} // when set, the card is not there before it is closed
	n      atomic.Int32
	closed atomic.Bool
}

func (c *table) Open(string) (peerport.Shots, error) { return c, nil }
func (c *table) Name() string                        { return "test camera" }
func (c *table) Close() error                        { c.closed.Store(true); return nil }
func (c *table) Next(ctx context.Context) (*image.Gray, error) {
	n := c.n.Add(1)
	wait := n < 4
	if c.show != nil {
		time.Sleep(5 * time.Millisecond)
		select {
		case <-c.show:
			wait = false
		default:
			wait = true
		}
	}
	if wait { // a lighter right half, and a dark table
		img := image.NewGray(image.Rect(0, 0, 64, 48))
		for i := range img.Pix {
			img.Pix[i] = uint8(i % 64 / 32 * 200)
		}
		return img, ctx.Err()
	}
	return c.card, ctx.Err()
}

// Two people meet with cards as pictures: one is scanned with a camera, the other comes
// as a screenshot. A card is of a person: no wallet is on it.
//
// spec: SPO-Xpeerlink-OUT-212, SPO-Xpeerlink-IF-210, SPO-Xpeerlink-INV-210
func TestJourney02CardsAsPictures(t *testing.T) {
	standIns(t)
	ps := newPeers(t, privateDERP(t), "alice", "bob")
	alice, bob := ps[0], ps[1]
	addr, _ := bob.wallet("bpay")
	alice.identity()
	bob.identity()
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }

	mustHave(t, alice.do("party", "card", "export", at("alice.svg"), "--title", "Quartz pool & $alice"), "taken until", "stays good when your wallets change", "FIRST FOUR groups")
	bob.do("party", "card", "export", at("bob.svg"))
	if keep := os.Getenv("SPO_CARD_DIR"); keep != "" {
		for _, n := range []string{"alice.svg", "bob.svg"} {
			b, _ := os.ReadFile(at(n))
			os.WriteFile(filepath.Join(keep, n), b, 0o600)
		}
	}
	for o, n := range map[*operator]string{alice: "alice.svg", bob: "bob.svg"} {
		raw, _ := os.ReadFile(at(n))
		if strings.Contains(string(raw), strings.Fields(o.groups)[0]) || strings.Contains(string(raw), addr) {
			t.Errorf("%s shows what belongs to the call, or an address", n)
		}
	}

	// the picture is checked against the signed card inside it
	svg, _ := os.ReadFile(at("alice.svg"))
	mustHave(t, string(svg), "<dc:creator>alice</dc:creator>", "<dc:description>Quartz pool &amp; $alice</dc:description>")
	for n, c := range map[string][3]string{
		"letters.svg": {">Quartz pool &amp; $alice</text>", ">Topaz pool</text>", "does not show what the signed card"},
		"details.svg": {"<dc:creator>alice", "<dc:creator>carol", "does not show what the signed card"},
		"mark.svg":    {"spo card, drawing", "another drawing", "not compared"},
	} {
		if !strings.Contains(string(svg), c[0]) {
			t.Fatalf("%s: no %q", n, c[0])
		}
		if err := os.WriteFile(at(n), []byte(strings.ReplaceAll(string(svg), c[0], c[1])), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := bob.try([]string{bob.groups}, "party", "enroll", at(n), "--as", "alice", "--role", "signer") // the wrong groups
		if err == nil || !strings.Contains(out+err.Error(), c[2]) {
			t.Errorf("%s: %v\n%s", n, err, out)
		}
	}

	// bob's card before alice's camera
	cam := &table{card: screenshot(t, at("bob.svg"), 5)}
	scanCamera = cam
	t.Cleanup(func() { scanCamera = camera.Camera{} })
	mustHave(t, alice.do("party", "card", "scan", at("bob.card")), "A card was read", "Nothing is trusted yet", "spo party enroll")
	if !cam.closed.Load() {
		t.Error("the camera stayed on")
	}
	alice.refused("exists", "party", "card", "scan", at("bob.card"))
	mustHave(t, alice.do("party", "list"), "No party is enrolled")
	if out, err := alice.try([]string{alice.groups}, "party", "enroll", at("bob.card"), "--as", "bob", "--role", "signer"); err == nil {
		t.Fatalf("a scanned card was taken on the wrong groups:\n%s", out)
	}
	mustHave(t, alice.answer([]string{bob.groups}, "party", "enroll", at("bob.card"), "--as", "bob", "--role", "signer"), "Enrolled bob.", "Imported the link card of bob")

	// alice's card as a screenshot, half a year later
	moveClock(t, 180*24*time.Hour)
	f, err := os.Create(at("screenshot.png"))
	if err != nil {
		t.Fatal(err)
	}
	if err := png.Encode(f, screenshot(t, at("alice.svg"), 4)); err != nil {
		t.Fatal(err)
	}
	f.Close()
	mustHave(t, bob.answer([]string{alice.groups}, "party", "enroll", at("screenshot.png"), "--as", "alice", "--role", "signer"), `OPERATOR CARD, "alice", "Quartz pool & $alice", until `, "only its QR code was read", "Enrolled alice.", "Imported the link card of alice")

	a, b := alice.start("session"), bob.start("session")
	a.waitFor(t, "bob is online")
	b.waitFor(t, "alice is online")
	b.stop(t)
	a.stop(t)

	// the SVG itself is a card too, until its year is over
	moveClock(t, 366*24*time.Hour)
	alice.refused("the time of this card is over", "party", "card", "import", at("bob.svg"))
}

// jump is a clock that is set forward while programs run.
type jump struct{ by atomic.Int64 }

func (j *jump) Now() time.Time { return time.Now().Add(time.Duration(j.by.Load())) }

// Somebody is let in for a few hours: from an access card, on both sides, and it ends by
// itself in a session that runs.
//
// spec: SPO-Xparty-INV-404, SPO-Xpeerlink-OUT-211
func TestJourney02AccessForAnAfternoon(t *testing.T) {
	standIns(t)
	was := wallClock
	clock := &jump{}
	wallClock = clock
	t.Cleanup(func() { wallClock = was })
	ps := newPeers(t, privateDERP(t), "alice", "bob", "carol")
	alice, bob, carol := ps[0], ps[1], ps[2]
	for _, p := range ps {
		p.identity()
	}
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	bob.do("party", "card", "export", at("bob.svg"))
	alice.refused("Enroll them first", "party", "card", "access", "bob", at("x.svg"), "--valid-for", "4h")
	mustHave(t, alice.answer([]string{bob.groups}, "party", "enroll", at("bob.svg"), "--as", "guest", "--role", "signer", "--valid-for", "2h"), "temporary access until")
	mustHave(t, alice.do("party", "card", "access", "guest", at("for-bob.svg"), "--valid-for", "4h"), "lets guest in until", "sealed: only guest can open it")
	screenshot(t, at("for-bob.svg"), 1)
	if keep := os.Getenv("SPO_CARD_DIR"); keep != "" {
		b, _ := os.ReadFile(at("for-bob.svg"))
		os.WriteFile(filepath.Join(keep, "for-bob.svg"), b, 0o600)
	}
	raw, _ := os.ReadFile(at("for-bob.svg"))
	mustHave(t, string(raw), "ACCESS CARD", ">for bob<", ">until ")
	if strings.Contains(string(raw), "guest") {
		t.Error("the card shows what alice calls bob")
	}
	// it is of no use to carol
	if out, err := carol.try([]string{alice.groups}, "party", "enroll", at("for-bob.svg"), "--as", "alice", "--role", "signer"); err == nil {
		t.Errorf("carol took bob's access card:\n%s", out)
	}
	mustHave(t, bob.answer([]string{alice.groups}, "party", "enroll", at("for-bob.svg"), "--as", "alice", "--role", "signer"), "checked: it shows exactly what its maker signed", `ACCESS CARD, "alice", "for bob", until `, "access      until", "temporary access until", "Imported the link card of alice")

	a, b := alice.start("session"), bob.start("session")
	a.waitFor(t, "guest is online")
	b.waitFor(t, "alice is online")
	clock.by.Store(int64(4*time.Hour + time.Minute))
	a.waitFor(t, "guest is offline")
	b.stop(t)
	a.stop(t)
	mustHave(t, alice.do("party", "list"), "guest  ended", "access ended")
	alice.refused("", "message", "guest", "still there?")

	// more time, without the groups again
	alice.do("party", "access", "guest", "--valid-for", "1h", "--yes")
	mustHave(t, alice.do("party", "list"), "guest  active", "temporary access until")
	alice.do("party", "access", "guest", "--always", "--yes")
	notLeaked(t, alice.do("party", "list"), "temporary access")
	alice.refused("has access with no end already", "party", "card", "access", "guest", at("y.svg"), "--valid-for", "4h")
}

// In the TUI each picture of the camera takes the place of the one before.
//
// spec: SPO-Xpeerlink-IF-210
func TestTheTUIShowsWhatTheCameraSees(t *testing.T) {
	ps := newPeers(t, privateDERP(t), "bob")
	ps[0].identity()
	dir := t.TempDir()
	svg, out := filepath.Join(dir, "bob.svg"), filepath.Join(dir, "bob.card")
	ps[0].do("party", "card", "export", svg)
	cam := &table{card: screenshot(t, svg, 5), show: make(chan struct{})}
	scanCamera = cam
	t.Cleanup(func() { scanCamera = camera.Camera{} })

	d := newTUI(t, ps[0].dir)
	d.Resize(100, 40)
	if err := d.Open("party", "card", "scan"); err != nil {
		t.Fatal(err)
	}
	if err := d.Set("FILE", out); err != nil {
		t.Fatal(err)
	}
	if err := d.Run(); err != nil {
		t.Fatal(err)
	}
	last := ""
	if err := d.Until(20*time.Second, func(s string) bool { last = s; return cam.n.Load() > 20 && strings.Contains(s, "Camera test camera") }); err != nil {
		t.Fatalf("%v\n%s", err, last)
	}
	t.Log("\n" + last)
	if n := strings.Count(d.State().Out, "Camera test camera"); n != 1 || !strings.Contains(last, "█") {
		t.Errorf("%d pictures are kept", n)
	}
	close(cam.show)
	st, err := d.Await(20 * time.Second)
	if err != nil || st.Err != nil || !st.Done {
		t.Fatalf("%v %+v", err, st)
	}
	mustHave(t, d.Screen(), "A card was read")
	notLeaked(t, st.Out, "Camera test camera")
	if _, err := os.Stat(out); err != nil {
		t.Error(err)
	}
}
