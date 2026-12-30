package linkcard

import (
	"bytes"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// a card's text is about this long
var long = "SPO-CARD:1:" + strings.Repeat("7WE%FCOJ-R AWE", 60)

// photo is a QR code as a camera sees it: turned, tilted, lit from one side, with noise.
func photo(t *testing.T, text string, w, h int, part, turn, tilt, noise float64) *image.Gray {
	t.Helper()
	m, err := matrix(text)
	if err != nil {
		t.Fatal(err)
	}
	n := float64(m.GetWidth() + 2*quiet)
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
					c = 235
					if qx, qy := int(u*n)-quiet, int(v*n)-quiet; qx >= 0 && qy >= 0 && qx < m.GetWidth() && qy < m.GetHeight() && m.Get(qx, qy) == 1 {
						c = 25
					}
				}
				sum += c / 4
			}
			sum = sum*(0.65+0.35*float64(x)/float64(w)) + rnd.NormFloat64()*noise
			out.SetGray(x, y, color.Gray{Y: uint8(min(max(sum, 0), 255))})
		}
	}
	return out
}

// spec: SPO-Xpeerlink-OUT-210
func TestACameraReadsACard(t *testing.T) {
	for name, c := range map[string]struct {
		w, h                    int
		part, turn, tilt, noise float64
	}{
		"straight": {1280, 720, .86, 0, 0, 0},
		"noise":    {1280, 720, .86, 0, 0, 14},
		"turned":   {1280, 720, .7, 0.45, 0, 8},
		"tilted":   {1280, 720, .75, 0.1, 0.12, 8},
		"upside":   {1280, 720, .8, math.Pi, 0.1, 8},
		"small":    {640, 480, .86, 0.03, 0.05, 6},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Pictures{}.ReadImage(photo(t, long, c.w, c.h, c.part, c.turn, c.tilt, c.noise))
			if err != nil || got != long {
				t.Fatalf("%v, %d characters of %d", err, len(got), len(long))
			}
		})
	}
	if _, err := (Pictures{}).ReadImage(image.NewGray(image.Rect(0, 0, 640, 480))); !errors.Is(err, peerport.ErrNoCardSeen) {
		t.Errorf("a black picture: %v", err)
	}
}

func face() peerport.CardFace {
	return peerport.CardFace{Kind: "OPERATOR CARD", Name: `Zoë <script>"&' of the lake`, Title: "Quartz pool · $zoe", Lines: []string{"Taken until 2027-12-30", "Then ask me for four groups"},
		Art: sha256.Sum256([]byte("zoë")), Text: long, Inside: "SPO-CARD:1:abc_-9"}
}

// spec: SPO-Xpeerlink-OUT-210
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

func TestPictureFiles(t *testing.T) {
	img := photo(t, long, 1000, 1000, .86, 0, 0, 0)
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
