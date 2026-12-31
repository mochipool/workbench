package linkcard

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// the text of a card and that of an access card are about this long
var (
	long   = "SPO-CARD:2:" + strings.Repeat("7WE%FCOJ-R AWE", 34)
	longer = "SPO-CARD:2:" + strings.Repeat("7WE%FCOJ-R AWE", 85)
)

var (
	lineRE  = regexp.MustCompile(`M([0-9.]+) ([0-9.]+)([hv])(\d+)`)
	pathRE  = regexp.MustCompile(`<path[^>]* stroke-width="([0-9.]+)" stroke-linecap="round" d="([^"]*)"`)
	placeRE = regexp.MustCompile(`<g transform="translate\(([0-9.]+) ([0-9.]+)\) scale\(([0-9.]+)\)">`)
	eyeRE   = regexp.MustCompile(`<g class="eye" transform="translate\((\d+) (\d+)\)">`)
)

// drawn is the disc of a card in grey, as the SVG has it: its strokes and eyes, and the dark
// card round it. It is discR*2*grain points wide.
func drawn(t *testing.T, text string, grain float64) *image.Gray {
	t.Helper()
	f := face()
	f.Text = text
	b, err := Pictures{}.Draw(f)
	if err != nil {
		t.Fatal(err)
	}
	num := func(b []byte) float64 { v, _ := strconv.ParseFloat(string(b), 64); return v }
	side := int(2 * discR * grain)
	out := image.NewGray(image.Rect(0, 0, side, side))
	disc := func(x, y, from, to float64, c uint8) { // in units of the card
		x, y, from, to = (x-discX+discR)*grain, (y-discY+discR)*grain, from*grain, to*grain
		for py := max(int(y-to), 0); py < min(int(y+to)+1, side); py++ {
			for px := max(int(x-to), 0); px < min(int(x+to)+1, side); px++ {
				if d := math.Hypot(float64(px)+.5-x, float64(py)+.5-y); d >= from && d <= to {
					out.Pix[py*out.Stride+px] = c
				}
			}
		}
	}
	for i := range out.Pix {
		out.Pix[i] = 50
	}
	disc(discX, discY, 0, discR, 235)
	at := placeRE.FindSubmatch(b)
	paths := pathRE.FindAllSubmatch(b, -1)
	eyes := eyeRE.FindAllSubmatch(b, -1)
	if at == nil || len(paths) != 1 || len(eyes) != 3 {
		t.Fatalf("not drawn as expected: %d paths, %d eyes", len(paths), len(eyes))
	}
	ox, oy, u := num(at[1]), num(at[2]), num(at[3])
	for _, l := range lineRE.FindAllSubmatch(paths[0][2], -1) {
		for k := 0.0; k <= num(l[4]); k += .125 {
			x, y := num(l[1])+.5, num(l[2])+.5
			if l[3][0] == 'h' {
				x += k
			} else {
				y += k
			}
			disc(ox+x*u, oy+y*u, 0, num(paths[0][1])/2*u, 65)
		}
	}
	box := func(x, y, half, r float64, c uint8) { // a rounded square
		for d := 0.1; d < half; d += .1 {
			for k := -(half - r); k <= half-r; k += .1 {
				for _, s := range []float64{d - half, half - d} {
					disc(x+k*u, y+s*u, 0, .1*u, c)
					disc(x+s*u, y+k*u, 0, .1*u, c)
				}
			}
		}
		for _, sx := range []float64{r - half, half - r} {
			for _, sy := range []float64{r - half, half - r} {
				disc(x+sx*u, y+sy*u, 0, r*u, c)
			}
		}
	}
	for _, e := range eyes {
		x, y := ox+(num(e[1])+3.5)*u, oy+(num(e[2])+3.5)*u
		box(x, y, 3.5, 2.5, 50)
		box(x, y, 2.5, 1.5, 235)
		box(x, y, 1.5, 1.1, 50)
	}
	return out
}

// photo is the disc of a card as a camera sees it: turned, tilted, lit from one side,
// with noise. part is how much of the picture's height the disc takes.
func photo(card *image.Gray, w, h int, part, turn, tilt, noise float64) *image.Gray {
	n := float64(card.Rect.Dx())
	size := part * float64(min(w, h))
	rnd := rand.New(rand.NewPCG(1, 2))
	out := image.NewGray(image.Rect(0, 0, w, h))
	sin, cos := math.Sincos(turn)
	for y := range h {
		for x := range w {
			sum := 0.0
			for _, o := range [][2]float64{{.25, .25}, {.75, .25}, {.25, .75}, {.75, .75}} { // a lens mixes neighbours
				u, v := (float64(x)+o[0]-float64(w)/2)/size, (float64(y)+o[1]-float64(h)/2)/size
				u, v = u*cos+v*sin, v*cos-u*sin
				d := 1 - tilt*v // farther away, smaller
				u, v = u/d+.5, v/d+.5
				c := 90.0 // the table
				if u >= 0 && v >= 0 && u < 1 && v < 1 {
					c = float64(card.Pix[int(v*n)*card.Stride+int(u*n)])
				}
				sum += c / 4
			}
			sum = sum*(0.65+0.35*float64(x)/float64(w)) + rnd.NormFloat64()*noise
			out.SetGray(x, y, color.Gray{Y: uint8(min(max(sum, 0), 255))})
		}
	}
	return out
}

// spec: SPO-Xpeerlink-OUT-212
func TestACameraReadsACard(t *testing.T) {
	for name, text := range map[string]string{"card": long, "access card": longer} {
		card := drawn(t, text, 4)
		for _, h := range []int{480, 720, 1080} {
			if h == 480 && name != "card" {
				continue // too coarse for so many squares
			}
			for _, part := range []float64{.75, .85, .95} {
				for look, c := range map[string][3]float64{"straight": {}, "tilted": {.03, .05, 8}, "turned": {.45, 0, 8}, "more tilted": {.1, .12, 8}, "upside down": {math.Pi, .05, 8}} {
					got, err := Pictures{}.ReadImage(photo(card, h*4/3, h, part, c[0], c[1], c[2]))
					if err != nil || got != text {
						t.Errorf("%s, %d lines, %.2f of them, %s: %v", name, h, part, look, err)
					}
				}
			}
		}
	}
	if _, err := (Pictures{}).ReadImage(image.NewGray(image.Rect(0, 0, 640, 480))); !errors.Is(err, peerport.ErrNoCardSeen) {
		t.Errorf("a black picture: %v", err)
	}
}

func face() peerport.CardFace {
	return peerport.CardFace{Kind: "OPERATOR CARD", Name: `Zoë <script>"&' of the lake`, Title: "Quartz pool · $zoe", Lines: []string{"Taken until 2027-12-30", "Then ask me for four groups"},
		Art: sha256.Sum256([]byte("zoë")), Text: long, Inside: "SPO-CARD:1:abc_-9"}
}

// spec: SPO-Xpeerlink-OUT-212
func TestThePictureIsWellFormedAndSafe(t *testing.T) {
	b, err := Pictures{}.Draw(face())
	if err != nil {
		t.Fatal(err)
	}
	if f := os.Getenv("SPO_CARD_OUT"); f != "" {
		os.WriteFile(f, b, 0o600)
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if e, ok := tok.(xml.StartElement); ok {
			if e.Name.Local == "script" || e.Name.Local == "image" || e.Name.Local == "foreignObject" {
				t.Errorf("the picture has a <%s>", e.Name.Local)
			}
			for _, a := range e.Attr {
				if strings.HasPrefix(a.Name.Local, "on") || a.Name.Local == "href" {
					t.Errorf("the picture has %s=%q", a.Name.Local, a.Value)
				}
			}
		}
	}
	text, inside, picture, err := Pictures{}.ReadFile(b)
	if err != nil || !inside || !picture || text != "SPO-CARD:1:abc_-9" {
		t.Errorf("read back %q %v %v %v", text, inside, picture, err)
	}
	if _, _, _, err := (Pictures{}).ReadFile([]byte("<svg></svg>")); !errors.Is(err, peerport.ErrNoCardSeen) {
		t.Errorf("another SVG: %v", err)
	}
}

// The code is dark enough for a camera in every colour a card can have.
//
// spec: SPO-Xpeerlink-OUT-212
func TestTheInkIsDarkInEveryColour(t *testing.T) {
	for hue := range 360 {
		var h int
		var l float64
		if _, err := fmt.Sscanf(ink(hue, inkLight), "hsl(%d 72%% %f%%)", &h, &l); err != nil || h != hue {
			t.Fatal(err)
		}
		if b := brightness(float64(h), .72, l/100); b > inkLight+.01 {
			t.Errorf("hue %d is %.2f bright", hue, b)
		}
		if b := brightness(float64(hue), .65, .92); b < 0.85 {
			t.Errorf("the ground of hue %d is %.2f bright", hue, b)
		}
	}
}

// spec: SPO-Xpeerlink-INV-213
func TestAChangedPictureIsSeen(t *testing.T) {
	f := face()
	b, err := Pictures{}.Draw(f)
	if err != nil {
		t.Fatal(err)
	}
	if same, known, err := (Pictures{}).Same(b, f); !same || !known || err != nil {
		t.Errorf("the picture as drawn: %v %v %v", same, known, err)
	}
	for name, c := range map[string][2]string{"the title": {"Quartz pool", "Topaz pool"}, "a date in the details": {"0001-01-01", "2030-01-01"}, "one stroke": {"h1M", "h2M"}, "a colour": {"42%", "43%"}} {
		if !bytes.Contains(b, []byte(c[0])) {
			t.Fatalf("%s: no %q in the picture", name, c[0])
		}
		if same, known, err := (Pictures{}).Same(bytes.Replace(b, []byte(c[0]), []byte(c[1]), 1), f); same || !known || err != nil {
			t.Errorf("%s was changed: %v %v %v", name, same, known, err)
		}
	}
	if same, known, _ := (Pictures{}).Same(bytes.Replace(b, []byte(mark()), nil, 1), f); same || known {
		t.Error("a picture without the number of its drawing is compared")
	}
	// A picture that somebody has is compared with what Draw gives today. When this
	// fails, Draw changed: raise drawing, and put the new sum here.
	const number, want = 4, "7ef1464c70e5a39bf08d12277364fe2afa5ff9e8ad26ff1076828a295404a023"
	if got := fmt.Sprintf("%x", sha256.Sum256(b)); drawing != number || got != want {
		t.Errorf("drawing %d is %s", drawing, got)
	}
}

func TestPictureFiles(t *testing.T) {
	img := photo(drawn(t, long, 4), 1000, 1000, .86, 0, 0, 0)
	var p, j bytes.Buffer
	png.Encode(&p, img)
	jpeg.Encode(&j, img, &jpeg.Options{Quality: 60})
	for name, b := range map[string][]byte{"png": p.Bytes(), "jpeg": j.Bytes()} {
		if text, inside, picture, err := (Pictures{}).ReadFile(b); err != nil || inside || !picture || text != long {
			t.Errorf("%s: %v %v %v", name, inside, picture, err)
		}
	}
	if _, _, picture, err := (Pictures{}).ReadFile([]byte(`{"spoLinkCard":2}`)); picture || err != nil {
		t.Errorf("a card file is taken for a picture: %v", err)
	}
	// a small file that says it is a huge picture
	big := append([]byte{}, p.Bytes()...)
	copy(big[16:24], []byte{0, 1, 0, 0, 0, 1, 0, 0})
	if _, _, _, err := (Pictures{}).ReadFile(big); err == nil {
		t.Error("a huge picture was taken")
	}
}

// The card is as large as the cards in a wallet, corners included.
//
// spec: SPO-Xpeerlink-OUT-212
func TestTheCardFitsAWallet(t *testing.T) {
	b, err := Pictures{}.Draw(face())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b[:300], []byte(`width="53.98mm" height="85.60mm"`)) {
		t.Errorf("another size: %s", b[:300])
	}
	const unit = mmW / cardW
	if d := cardH*unit - mmH; math.Abs(d) > .01 {
		t.Errorf("the picture is stretched by %.3f mm", d)
	}
	if r := corner * unit; r < 2.88 || r > 3.48 {
		t.Errorf("corners of %.2f mm", r)
	}
	if discY+discR+18 > cardH-20 || discX+discR+18 > cardW-8 {
		t.Error("the round frame leaves the card")
	}
}

// Every pattern and face that an identity can get is well formed.
//
// spec: SPO-Xpeerlink-OUT-212
func TestEveryLookIsDrawn(t *testing.T) {
	for i := range 60 {
		f := face()
		f.Art = sha256.Sum256([]byte{byte(i)})
		for k := range 5 {
			f.Art[20+k] = byte(i)
		}
		f.Art[3] = byte(i)
		b, err := Pictures{}.Draw(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := xml.Unmarshal(b, new(struct{})); err != nil {
			t.Errorf("look %d: %v", i, err)
		}
		if bytes.Contains(b, []byte("%!")) {
			t.Errorf("look %d: a number is missing", i)
		}
	}
}

// What a screen shows is the picture that is printed: every look can be drawn as points,
// a camera reads the code of it, and the corners are open.
//
// spec: SPO-Xpeerlink-OUT-215
func TestTheCardOnAScreen(t *testing.T) {
	for i := range 20 {
		f := face()
		f.Art = sha256.Sum256([]byte{byte(i)})
		f.Art[3] = byte(i)
		img, err := Pictures{}.Show(f, 900)
		if err != nil {
			t.Fatal(err)
		}
		if b := img.Bounds(); b.Dx() != 900 || b.Dy() != 1427 {
			t.Fatalf("%v", b)
		}
		if _, _, _, a := img.At(0, 0).RGBA(); a != 0 {
			t.Error("the corner is not open")
		}
		if text, err := (Pictures{}).ReadImage(img); err != nil || text != f.Text {
			t.Errorf("look %d: %v", i, err)
		}
		f.Text = ""
		if img, err = (Pictures{}).Show(f, 300); err != nil {
			t.Fatal(err)
		}
		if _, err := (Pictures{}).ReadImage(img); err == nil {
			t.Error("a card without its code has one")
		}
		if d := os.Getenv("SPO_SHOWN_DIR"); d != "" {
			var b bytes.Buffer
			png.Encode(&b, img)
			os.WriteFile(fmt.Sprintf("%s/shown-%d.png", d, i), b.Bytes(), 0o600)
		}
	}
	if _, err := raster([]byte(`<svg><image/></svg>`), 100); !errors.Is(err, errCanvas) {
		t.Errorf("an element that is not drawn: %v", err)
	}
}
