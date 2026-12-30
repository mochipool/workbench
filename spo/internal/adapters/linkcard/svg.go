package linkcard

import (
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
	panel        = 384.0 // the white square of the QR code
	panelY       = 244.0
	quiet        = 4 // the empty squares round a QR code
	fonts        = "ui-sans-serif, system-ui, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"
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
// spec: SPO-Xpeerlink-OUT-210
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
	x := (cardW - panel) / 2
	w(`<rect x="%g" y="%g" width="%g" height="%g" rx="16" fill="#fff"/>`, x, panelY, panel, panel)
	w(`<path transform="translate(%g %g) scale(%.5f)" fill="#000" shape-rendering="crispEdges" d="%s"/>`, x, panelY, panel/float64(m.GetWidth()+2*quiet), squares(m.GetWidth(), func(x, y int) bool { return m.Get(x, y) == 1 }))
	for i, l := range f.Lines {
		if y := panelY + panel + 40 + float64(i)*24; y < cardH-24 {
			w(`<text x="48" y="%g" font-size="%.1f" fill-opacity="0.9">%s</text>`, y, fit(l, 15, cardW-96), esc(l))
		}
	}
	w(`</g></svg>`)
	return []byte(b.String()), nil
}

// squares is the dark squares of a QR code as one path, a run at a time.
func squares(n int, dark func(x, y int) bool) string {
	var b strings.Builder
	for y := range n {
		for x := 0; x < n; {
			run := 0
			for x+run < n && dark(x+run, y) {
				run++
			}
			if run > 0 {
				fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", x+quiet, y+quiet, run, run)
			}
			x += run + 1
		}
	}
	return b.String()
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
				w(`<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="2" fill="hsl(%d 85%% %d%%)"/>`, x+float64(col)*s, y+float64(row)*s, s-1.5, s-1.5, hue, 72+4*c)
			}
		}
	}
}
