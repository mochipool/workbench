package linkcard

import (
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// The size of a card, in the units of the SVG.
const (
	cardW, cardH = 480.0, 800.0
	// the light disc that holds the QR code, and its middle
	discR, discX, discY = 212.0, cardW / 2, 488.0
	// quiet is how many empty squares stand between the QR code and anything else
	quiet = 3
	// dot is how wide a dark square is drawn, as a dot
	dot   = 1.0
	fonts = "ui-sans-serif, system-ui, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"
)

func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s)) // a strings.Builder does not fail
	return b.String()
}

// clip shortens a text to n characters.
func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return strings.TrimSpace(string([]rune(s)[:n-1])) + "…"
}

// fit is the size at which a line of text is no wider than w: a bold letter is taken as
// 0.62 of its height, and the letters of East Asia as their height.
func fit(s string, size, w float64) float64 {
	width := 0.0
	for _, r := range s {
		if r > 0x2e80 {
			width++
		} else {
			width += 0.62
		}
	}
	return min(size, w/max(width, 1))
}

// Draw implements peerport.CardPictures. The file refers to nothing outside itself and
// holds no script.
//
// spec: SPO-Xpeerlink-OUT-212
func (Pictures) Draw(f peerport.CardFace) ([]byte, error) {
	m, err := matrix(f.Text)
	if err != nil {
		return nil, err
	}
	name, title := clip(f.Name, 32), clip(f.Title, 48)
	hue := int(f.Art[0]) * 360 / 256
	hue2 := (hue + 40 + int(f.Art[1])%80) % 360
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %g %g" width="%g" height="%g" role="img" aria-label="%s of %s">`, cardW, cardH, cardW, cardH, esc(f.Kind), esc(name))
	w(`<metadata id="spo-card">%s</metadata>`, esc(f.Inside))
	w(`<title>%s: %s</title>`, esc(f.Kind), esc(name))
	w(`<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="hsl(%d 62%% 26%%)"/><stop offset="0.55" stop-color="hsl(%d 58%% 14%%)"/><stop offset="1" stop-color="hsl(%d 60%% 22%%)"/></linearGradient>`, hue, (hue+hue2)/2, hue2)
	w(`<clipPath id="edge"><rect width="%g" height="%g" rx="28"/></clipPath></defs>`, cardW, cardH)
	w(`<g clip-path="url(#edge)"><rect width="%g" height="%g" fill="url(#bg)"/>`, cardW, cardH)
	for i := range 3 {
		w(`<path d="%s" fill="none" stroke="hsl(%d 80%% 78%%)" stroke-opacity="0.22" stroke-width="0.8"/>`, rosette(f.Art, i), (hue+i*30)%360)
	}
	w(`</g><rect x="8" y="8" width="%g" height="%g" rx="22" fill="none" stroke="hsl(%d 70%% 80%%)" stroke-opacity="0.55" stroke-width="1.5"/>`, cardW-16, cardH-16, hue)
	w(`<g font-family="%s" fill="#fff">`, esc(fonts))
	w(`<text x="48" y="70" font-size="13" font-weight="600" letter-spacing="3" fill-opacity="0.8">%s</text>`, esc(f.Kind))
	crest(w, f.Art, 380, 40, 52, hue)
	w(`<text x="48" y="150" font-size="%.1f" font-weight="700">%s</text>`, fit(name, 42, cardW-96), esc(name))
	if title != "" {
		w(`<text x="48" y="184" font-size="%.1f" fill-opacity="0.85">%s</text>`, fit(title, 18, cardW-96), esc(title))
	}
	for i, l := range f.Lines {
		if y := discY + discR + 52 + float64(i)*22; y < cardH-20 {
			w(`<text x="%g" y="%g" font-size="%.1f" text-anchor="middle" letter-spacing="1" fill-opacity="0.8">%s</text>`, cardW/2, y, fit(l, 13, cardW-140), esc(l))
		}
	}
	w(`</g>`)
	frame(w, f.Art, hue, hue2)
	code(w, m.GetWidth(), func(x, y int) bool { return m.Get(x, y) == 1 }, f.Art, hue, hue2)
	w(`</svg>`)
	return []byte(b.String()), nil
}

// ink is a dark colour of that hue. Yellow and green look lighter than blue at the same
// lightness, so each hue is made as dark as a camera needs it.
func ink(hue int, dark float64) string {
	l := 40.0
	for ; l > 8 && brightness(float64(hue), 0.72, l/100) > dark; l-- {
	}
	return fmt.Sprintf("hsl(%d 72%% %g%%)", hue, l)
}

// brightness is how light a camera sees a colour, 0 to 1.
func brightness(h, s, l float64) float64 {
	part := func(n float64) float64 {
		k := math.Mod(n+h/30, 12)
		return l - s*min(l, 1-l)*max(-1, min(k-3, 9-k, 1))
	}
	return 0.299*part(0) + 0.587*part(8) + 0.114*part(4)
}

// frame is the round frame: a ring of waves, as on a coin, and the light disc in it.
func frame(w func(string, ...any), art [32]byte, hue, hue2 int) {
	for i := range 3 {
		waves, depth := float64(36+12*(int(art[25+i])%4)), 3.5
		var b strings.Builder
		for k := range 1081 {
			a := float64(k) * 2 * math.Pi / 1080
			d := discR + 9 + depth*math.Cos(waves*a+float64(i)*2.1)
			c := "L"
			if k == 0 {
				c = "M"
			}
			fmt.Fprintf(&b, "%s%.1f %.1f", c, discX+d*math.Cos(a), discY+d*math.Sin(a))
		}
		w(`<path d="%s" fill="none" stroke="hsl(%d 80%% 78%%)" stroke-opacity="0.6" stroke-width="0.9"/>`, b.String(), (hue+i*(hue2-hue)/2+360)%360)
	}
	w(`<defs><radialGradient id="disc"><stop offset="0.6" stop-color="hsl(%d 60%% 97%%)"/><stop offset="1" stop-color="hsl(%d 65%% 92%%)"/></radialGradient></defs>`, hue, hue2)
	w(`<circle cx="%g" cy="%g" r="%g" fill="url(#disc)"/>`, discX, discY, discR)
}

// code draws the QR code of n squares a side as dots, with its three eyes as rounded squares (a
// camera finds round ones less often), and
// dots that mean nothing in what is left of the disc.
func code(w func(string, ...any), n int, dark func(x, y int) bool, art [32]byte, hue, hue2 int) {
	half := float64(n) / 2
	unit := discR / (math.Sqrt2 * (half + 1)) // the corners stay inside the disc
	eye := func(x, y int) bool { return (x < 7 || x >= n-7) && y < 7 || x < 7 && y >= n-7 }
	w(`<defs><linearGradient id="ink" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="%d" y2="%d"><stop offset="0" stop-color="%s"/><stop offset="0.5" stop-color="%s"/><stop offset="1" stop-color="%s"/></linearGradient></defs>`,
		n, n, ink(hue, 0.24), ink((hue+hue2)/2, 0.18), ink(hue2, 0.24))
	w(`<g transform="translate(%.4f %.4f) scale(%.5f)">`, discX-half*unit, discY-half*unit, unit)
	var in, out strings.Builder
	lo, hi := int(half-discR/unit), int(half+discR/unit)+1
	seed := binary.LittleEndian.Uint64(art[:8])
	for y := lo; y < hi; y++ {
		for x := lo; x < hi; x++ {
			switch {
			case x >= 0 && y >= 0 && x < n && y < n:
				if dark(x, y) && !eye(x, y) {
					fmt.Fprintf(&in, "M%d %dh0", x, y)
				}
			case x >= -quiet && y >= -quiet && x < n+quiet && y < n+quiet:
			default:
				seed = seed*6364136223846793005 + 1442695040888963407
				if math.Hypot(float64(x)+.5-half, float64(y)+.5-half) < discR/unit-1.5 && seed>>62 != 0 {
					fmt.Fprintf(&out, "M%d %dh0", x, y)
				}
			}
		}
	}
	// a line of no length with round ends is a dot
	w(`<path transform="translate(.5 .5)" fill="none" stroke="hsl(%d 60%% 62%%)" stroke-opacity="0.55" stroke-width="0.7" stroke-linecap="round" d="%s"/>`, hue, out.String())
	w(`<path id="dots" transform="translate(.5 .5)" fill="none" stroke="url(#ink)" stroke-width="%g" stroke-linecap="round" d="%s"/>`, dot, in.String())
	for i, e := range [][2]int{{0, 0}, {n - 7, 0}, {0, n - 7}} {
		c := ink([]int{hue, (hue + hue2) / 2, hue2}[i], 0.2)
		w(`<g class="eye" transform="translate(%d %d)"><rect x=".5" y=".5" width="6" height="6" rx="2" fill="none" stroke="%s"/><rect x="2" y="2" width="3" height="3" rx="1.1" fill="%s"/></g>`, e[0], e[1], c, c)
	}
	w(`</g>`)
}

// rosette is a line of the pattern behind the card: a circle with waves on it, as on a
// banknote.
func rosette(art [32]byte, i int) string {
	p := art[4+i*5:]
	cx, cy := cardW*(0.1+0.8*float64(p[0])/255), cardH*(0.05+0.4*float64(p[1])/255)
	r, waves := 130+float64(p[2]), float64(5+int(p[3])%8)
	depth := 0.18 + 0.25*float64(p[4])/255
	var b strings.Builder
	for turn := range 4 {
		rr := r * (1 - 0.13*float64(turn))
		for k := range 361 {
			a := float64(k) * 2 * math.Pi / 360
			d := rr * (1 + depth*math.Cos(waves*a+float64(turn)*0.35))
			c := "L"
			if k == 0 {
				c = "M"
			}
			fmt.Fprintf(&b, "%s%.1f %.1f", c, cx+d*math.Cos(a), cy+d*math.Sin(a))
		}
	}
	return b.String()
}

// crest is a small mirrored figure in the corner.
func crest(w func(string, ...any), art [32]byte, x, y, size float64, hue int) {
	const n = 5
	s := size / n
	for row := range n {
		for col := range n {
			c := min(col, n-1-col)
			if art[20+row]>>uint(c)&1 == 1 {
				w(`<circle cx="%.1f" cy="%.1f" r="%.1f" fill="hsl(%d 85%% %d%%)"/>`, x+(float64(col)+.5)*s, y+(float64(row)+.5)*s, s/2-.6, hue, 72+4*c)
			}
		}
	}
}
