package tui

import (
	"image"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
)

// liveRig is a session whose peers say what the test sets, and that keeps what is told.
type liveRig struct {
	*deskRig
	told   []uidesk.Doing
	others []uidesk.Doing
	clock  time.Time
}

func (r *liveRig) Tell(d uidesk.Doing)   { r.told = append(r.told, d) }
func (r *liveRig) Doing() []uidesk.Doing { return r.others }

const reqID = "00112233445566778899aabbccddeeff"

func newLiveRig(t *testing.T) *liveRig {
	r := &liveRig{deskRig: newDeskRig(t, false), clock: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)}
	r.m.opts.Desk, r.m.opts.Activity = r, true
	r.m.now = func() time.Time { return r.clock }
	r.m.look.Motion = true
	r.m.setLook()
	peer := uidesk.Peer{ID: "b0b0", Name: "bob", Online: true, Fingerprint: "abcd 1234", Show: &uidesk.Command{Path: []string{"pool"}},
		Card: func(w int) (image.Image, error) { return image.NewRGBA(image.Rect(0, 0, w, w)), nil }}
	r.view = uidesk.View{Peers: []uidesk.Peer{peer}, Inbox: []uidesk.Item{request(reqID)},
		Outbox: []uidesk.Out{{ID: "ff" + reqID[2:], Peer: "bob", What: "signing request", Waiting: true, Status: "waits"}}}
	r.press("s")
	r.shows("Passphrase: ")
	r.press("pw", "enter")
	r.shows("session ON")
	return r
}

func (r *liveRig) look() { r.m.live(liveMsg{r.m.extra.gen}) }

func (r *liveRig) last() (d uidesk.Doing) {
	r.look()
	if n := len(r.told); n > 0 {
		d = r.told[n-1]
	}
	return d
}

// What is said is one word, to the one peer it is for, and only what the screen shows:
// no command, no key and no text of the operator's is in it.
//
// spec: SPO-Xmail-SEC-724
func TestWhatIsSaidOfTheOperator(t *testing.T) {
	r := newLiveRig(t)
	if r.look(); len(r.told) != 0 {
		t.Fatalf("said with nothing to say: %+v", r.told)
	}
	// a command of the operator's own is nobody's business
	r.press("2", "1")
	r.m.launch(r.m.top.find([]string{"status"}), "status", []string{"status"}, nil)
	r.shows("Nothing needs attention.")
	if r.look(); len(r.told) != 0 {
		t.Fatalf("a command of one's own was said: %+v", r.told)
	}
	r.m.dropRun()
	r.m.screen = scMenu

	r.press("4", "enter")
	if r.look(); len(r.told) != 0 {
		t.Fatalf("an open conversation was said: %+v", r.told)
	}
	r.press("h", "i")
	if d := r.last(); d != (uidesk.Doing{What: uidesk.DoingWriting, Peer: "b0b0"}) {
		t.Fatalf("writing: %+v", d)
	}
	n := len(r.told)
	if r.look(); len(r.told) != n {
		t.Error("said again at once")
	}
	r.clock = r.clock.Add(sayEvery + time.Second) // no key any more
	if d := r.last(); d != (uidesk.Doing{Peer: "b0b0"}) {
		t.Fatalf("the end of writing: %+v", d)
	}
	r.press("esc", "2", "enter")
	r.shows("review "+reqID, "a approve")
	if d := r.last(); d != (uidesk.Doing{What: uidesk.DoingReading, Request: reqID}) {
		t.Fatalf("reading: %+v", d)
	}
	r.press("a")
	r.shows("? [y/N]")
	if d := r.last(); d.What != uidesk.DoingReading {
		t.Fatalf("the question: %+v", d)
	}
	r.m.run.yes = true // answered, and the signature is being made
	r.look()
	if d := r.last(); d != (uidesk.Doing{What: uidesk.DoingSigning, Request: reqID}) {
		t.Fatalf("signing: %+v", d)
	}
	r.m.opts.Lock = &LockOptions{Command: []string{"unlock-check"}}
	r.m.engage()
	if d := r.last(); d.What != uidesk.DoingNothing || d.Request != reqID {
		t.Fatalf("behind the lock: %+v", d)
	}
	n = len(r.told)
	r.press("x", "y")
	if r.look(); len(r.told) != n {
		t.Fatalf("said behind the lock: %+v", r.told[n:])
	}
}

// Answering the question with yes is signing, with anything else it is not.
//
// spec: SPO-Xmail-SEC-724
func TestOnlyAYesIsSigning(t *testing.T) {
	for ans, want := range map[string]bool{"y": true, "YES": true, "n": false, "": false} {
		r := newLiveRig(t)
		r.press("2", "enter")
		r.shows("review "+reqID, "a approve")
		r.press("a")
		r.shows("? [y/N]")
		run := r.m.run
		if ans != "" {
			r.press(ans)
		}
		r.press("enter")
		if run.yes != want {
			t.Errorf("%q: %v", ans, run.yes)
		}
	}
}

// Off, nothing is said or asked, whatever the session offers.
//
// spec: SPO-Xmail-IF-730
func TestTheExtrasAreOff(t *testing.T) {
	r := newLiveRig(t)
	r.m.opts.Activity = false
	r.others = []uidesk.Doing{{What: uidesk.DoingWriting, Peer: "b0b0"}}
	r.press("4", "enter", "h")
	r.look()
	if s := r.m.render(); len(r.told) != 0 || strings.Contains(s, "says:") || strings.Contains(s, "/\\_/\\") {
		t.Errorf("%v\n%s", r.told, s)
	}
	if r.m.liveTick(time.Second) != nil {
		t.Error("the clock of the extras runs")
	}
	r.press("esc", "v")
	r.shows("the cards are off")
	if r.m.View().Images != nil {
		t.Error("a picture")
	}
}

// What the peers say stands on every screen and at the line it is about; with no motion
// the words stay and nothing moves.
//
// spec: SPO-Xmail-IF-733
func TestWhatThePeersSay(t *testing.T) {
	r := newLiveRig(t)
	r.others = []uidesk.Doing{{What: uidesk.DoingSigning, Peer: "b0b0", Request: "ff" + reqID[2:]}}
	r.look()
	first := r.m.render()
	for _, k := range []string{"1", "2", "3", "4", "5"} {
		r.press(k)
		r.shows("bob says: signing your request")
	}
	r.press("3")
	r.shows("they say: signing it")
	r.press("4", "enter")
	r.shows("bob says: signing your request")
	r.press("esc", "1")
	if r.look(); r.m.render() == first {
		t.Error("nothing moved")
	}
	r.m.look.Motion = false
	r.m.setLook()
	r.look()
	still := r.m.render()
	if r.look(); r.m.render() != still || !strings.Contains(still, "bob says: signing your request") {
		t.Errorf("without motion:\n%s", still)
	}
	r.others = nil
	if r.look(); strings.Contains(r.m.render(), "says:") {
		t.Error("it stays when the peer has stopped")
	}
}

// The card stands in the body beside its words, which say what the terminal can draw,
// and goes with the screen.
//
// spec: SPO-Xmail-IF-731
func TestTheCardOfAPeer(t *testing.T) {
	r := newLiveRig(t)
	r.m.opts.Cards = true
	r.press("4")
	r.shows("v shows their card")
	r.press("v")
	r.shows("has not said yet", "abcd 1234", "It proves nothing")
	for p, want := range map[tea.ImageProtocol]string{tea.ImageProtocolKitty: "Kitty graphics: available", tea.ImageProtocolHalfBlocks: "coloured blocks", tea.ImageProtocolSixel: "with Sixel"} {
		r.m.Update(tea.ImageSupportMsg{Protocol: p, CellWidth: 9, CellHeight: 18})
		r.shows(want)
	}
	for end := time.Now().Add(5 * time.Second); r.m.extra.card.img == nil && time.Now().Before(end); {
		r.m.Update(<-r.ch)
	}
	for _, size := range [][2]int{{140, 34}, {80, 24}, {40, 10}} {
		r.m.Update(tea.WindowSizeMsg{Width: size[0], Height: size[1]})
		is := r.m.View().Images
		if len(is) != 1 {
			t.Fatalf("%v: %d pictures", size, len(is))
		}
		i := is[0]
		if i.X+i.Width > size[0]/2+2 || i.Y+i.Height > size[1]-2 || i.Width < 1 || i.Height < 1 {
			t.Errorf("%v: the card is at %d,%d, %dx%d", size, i.X, i.Y, i.Width, i.Height)
		}
	}
	r.m.Update(tea.WindowSizeMsg{Width: 140, Height: 34})
	r.press("esc")
	if r.m.View().Images != nil {
		t.Error("the picture stays")
	}
	r.press("v")
	r.m.opts.Lock = &LockOptions{Command: []string{"unlock-check"}}
	r.m.engage()
	if r.m.extra.card != nil || r.m.View().Images != nil {
		t.Error("the card is there behind the lock")
	}
}

// The cat sits in a blank place, changes nothing else of the screen, and is not there
// where something is asked, reviewed or typed in secret.
//
// spec: SPO-Xmail-IF-732
func TestTheCat(t *testing.T) {
	r := newLiveRig(t)
	const ears = `/\_/\`
	for _, w := range []int{60, 90, 140} {
		r.m.Update(tea.WindowSizeMsg{Width: w, Height: 34})
		for _, k := range []string{"1", "2", "4"} {
			r.press(k)
			r.m.opts.Companion = false
			without := strings.Split(ansi.Strip(r.m.render()), "\n")
			r.m.opts.Companion = true
			with := strings.Split(ansi.Strip(r.m.render()), "\n")
			if len(with) != len(without) {
				t.Fatalf("%d rows, not %d", len(with), len(without))
			}
			if !strings.Contains(strings.Join(with, "\n"), ears) {
				t.Logf("no place for the cat: %d columns, key %s", w, k)
			}
			for i := range with {
				for _, word := range strings.Fields(without[i]) {
					if !strings.Contains(with[i], word) {
						t.Errorf("the cat covers %q in %q", word, with[i])
					}
				}
			}
		}
	}
	r.press("1")
	r.look()
	r.clock = r.clock.Add(time.Second)
	idle := r.m.render()
	if !strings.Contains(idle, ears) {
		t.Fatalf("no cat:\n%s", idle)
	}
	r.press("down", "up")
	if r.m.render() == idle {
		t.Error("no paw came down")
	}
	r.press("2", "enter")
	r.shows("review "+reqID, "a approve")
	r.press("a")
	r.shows("? [y/N]")
	paw := r.m.extra.paw
	r.press("x")
	if strings.Contains(r.m.render(), ears) || r.m.extra.paw != paw {
		t.Error("the cat is at a question")
	}
}
