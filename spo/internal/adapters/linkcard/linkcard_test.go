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

// a card's text is about this long
var long = "SPO-CARD:1:" + strings.Repeat("7WE%FCOJ-R AWE", 60)

var (
	dotRE   = regexp.MustCompile(`M(-?\d+) (-?\d+)h0`)
	pathRE  = regexp.MustCompile(`<path[^>]* stroke-width="([0-9.]+)" stroke-linecap="round" d="([^"]*)"`)
	placeRE = regexp.MustCompile(`<g transform="translate\(([0-9.]+) ([0-9.]+)\) scale\(([0-9.]+)\)">`)
	eyeRE   = regexp.MustCompile(`<g class="eye" transform="translate\((\d+) (\d+)\)">`)
)

// drawn is the disc of a card in grey, as the SVG has it: its dots and eyes, and the dark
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
	if at == nil || len(paths) != 2 || len(eyes) != 3 {
		t.Fatalf("not drawn as expected: %d paths, %d eyes", len(paths), len(eyes))
	}
	ox, oy, u := num(at[1]), num(at[2]), num(at[3])
	for i, p := range paths {
		for _, d := range dotRE.FindAllSubmatch(p[2], -1) {
			disc(ox+(num(d[1])+.5)*u, oy+(num(d[2])+.5)*u, 0, num(p[1])/2*u, []uint8{185, 60}[i])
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
	// the text of an access card is longer, and its dots are smaller
	for name, text := range map[string]string{"card": long, "access card": long + long[11:len(long)*3/5]} {
		card := drawn(t, text, 4)
		for _, h := range []int{480, 720, 1080} {
			if h == 480 && name != "card" {
				continue // too coarse for so many dots
			}
			for _, part := range []float64{.75, .85, .95} {
				if h == 480 && part < .8 {
					continue // the dots are three points wide
				}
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
		if _, err := fmt.Sscanf(ink(hue, 0.24), "hsl(%d 72%% %f%%)", &h, &l); err != nil || h != hue {
			t.Fatal(err)
		}
		if b := brightness(float64(h), .72, l/100); b > 0.25 {
			t.Errorf("hue %d is %.2f bright", hue, b)
		}
		if b := brightness(float64(hue), .65, .92); b < 0.85 {
			t.Errorf("the ground of hue %d is %.2f bright", hue, b)
		}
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
