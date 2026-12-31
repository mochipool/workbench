package linkcard

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/makiuchi-d/gozxing/qrcode/encoder"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// The size of a card, in the units of the SVG. On paper it is a wallet card, upright: 53.98
// by 85.60 mm with corners of 3.18 mm (ID-1 of ISO/IEC 7810).
const (
	mmW, mmH = 53.98, 85.60
	cardW    = 480.0
	cardH    = 761.2 // cardW * mmH / mmW
	corner   = 28.3  // 3.18 mm
	// the light disc that holds the QR code, and its middle
	discR, discX, discY = 212.0, cardW / 2, 454.0
	// stroke is how wide a line of dark squares is drawn, in squares
	stroke = 0.9
	// inkLight is how bright the strokes are, 0 to 1
	inkLight = 0.27
	fonts    = "ui-sans-serif, system-ui, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif"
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

// drawing is the number of the way Draw draws. It is in the file, and Same compares only
// pictures of the same number: raise it with every change of what Draw writes.
const drawing = 4

func mark() string { return fmt.Sprintf("<dc:format>spo card, drawing %d</dc:format>", drawing) }

// Same implements peerport.CardPictures.
//
// spec: SPO-Xpeerlink-INV-213
func (p Pictures) Same(file []byte, f peerport.CardFace) (same, known bool, err error) {
	if !bytes.Contains(file, []byte(mark())) {
		return false, false, nil
	}
	b, err := p.Draw(f)
	return bytes.Equal(b, file), true, err
}

// details are the words of the card for programs that list files, in the terms of Dublin
// Core. The fingerprint is not among them: it is heard, not read (SPO-Xparty-PR-001).
func details(w func(string, ...any), f peerport.CardFace) {
	w(`<metadata id="spo-details"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"><rdf:Description rdf:about="">`)
	w(`<dc:type>%s</dc:type><dc:creator>%s</dc:creator><dc:description>%s</dc:description>`, esc(f.Kind), esc(f.Name), esc(f.Title))
	w(`<dcterms:created>%s</dcterms:created><dcterms:valid>%s</dcterms:valid>%s`, f.Made.UTC().Format(time.RFC3339), f.Until.UTC().Format(time.RFC3339), mark())
	w(`</rdf:Description></rdf:RDF></metadata>`)
}

// metal is the finish: a dark metal of the card's two hues, brushed from side to side,
// with the bands of light that such a surface throws back.
func metal(w func(string, ...any), art [32]byte, hue, hue2 int) {
	w(`<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">`)
	for i, l := range []int{34, 20, 30, 17, 27, 15, 25} {
		w(`<stop offset="%.2f" stop-color="hsl(%d 42%% %d%%)"/>`, float64(i)/6, (hue+(hue2-hue)*i/6)%360, l)
	}
	w(`</linearGradient><linearGradient id="shine" x1="0" y1="0.12" x2="1" y2="0.55">`)
	at := 0.10 + 0.15*float64(art[28])/255
	for _, b := range [][2]float64{{0, 0}, {at, .02}, {at + .09, .26}, {at + .13, .08}, {at + .17, .16}, {at + .3, 0}, {at + .47, .03}, {at + .55, .17}, {at + .6, .03}, {1, 0}} {
		w(`<stop offset="%.3f" stop-color="#fff" stop-opacity="%g"/>`, b[0], b[1])
	}
	w(`</linearGradient><pattern id="brush" width="%g" height="64" patternUnits="userSpaceOnUse">`, cardW)
	seed := binary.LittleEndian.Uint64(art[:8])
	for i := range 110 {
		seed = seed*6364136223846793005 + 1442695040888963407
		r := func(shift, bits int) float64 { return float64(seed >> shift & (1<<bits - 1)) }
		colour := []string{"#fff", "#000"}[i%2]
		w(`<path d="M%g %.1fh%g" stroke="%s" stroke-opacity="%.3f" stroke-width="%.2f"/>`, r(20, 9)-160, r(30, 10)/16, 90+r(40, 9), colour, 0.03+r(50, 4)/200, 0.3+r(56, 3)/12)
	}
	w(`</pattern><linearGradient id="bevel" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="hsl(%[1]d 60%% 92%%)"/><stop offset="0.3" stop-color="hsl(%[1]d 35%% 50%%)"/><stop offset="0.5" stop-color="hsl(%[1]d 60%% 85%%)"/><stop offset="0.75" stop-color="hsl(%[2]d 40%% 32%%)"/><stop offset="1" stop-color="hsl(%[2]d 60%% 80%%)"/></linearGradient>`, hue, hue2%360)
	w(`<linearGradient id="letters" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#fff"/><stop offset="0.55" stop-color="hsl(%[1]d 40%% 92%%)"/><stop offset="1" stop-color="hsl(%[1]d 35%% 76%%)"/></linearGradient>`, hue)
}

// raised is a line of text that stands out of the metal: it has a shadow below it.
func raised(w func(string, ...any), fill, attributes, text string) {
	w(`<text transform="translate(0 1.5)" fill="#000" fill-opacity="0.5" %s>%s</text><text fill="%s" %s>%s</text>`, attributes, esc(text), fill, attributes, esc(text))
}

// Draw implements peerport.CardPictures. The file refers to nothing outside itself and
// holds no script.
//
// spec: SPO-Xpeerlink-OUT-212
func (Pictures) Draw(f peerport.CardFace) ([]byte, error) {
	var m *encoder.ByteMatrix
	if f.Text != "" {
		var err error
		if m, err = matrix(f.Text); err != nil {
			return nil, err
		}
	}
	name, title := clip(f.Name, 32), clip(f.Title, 48)
	hue := int(f.Art[0]) * 360 / 256
	hue2 := hue + 40 + int(f.Art[1])%80 // may be past 360, so that what lies between is between
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %g %g" width="%.2fmm" height="%.2fmm" role="img" aria-label="%s of %s">`, cardW, cardH, mmW, mmH, esc(f.Kind), esc(name))
	w(`<metadata id="spo-card">%s</metadata>`, esc(f.Inside))
	w(`<title>%s: %s</title>`, esc(f.Kind), esc(name))
	details(w, f)
	metal(w, f.Art, hue, hue2)
	w(`<clipPath id="edge"><rect width="%g" height="%g" rx="%g"/></clipPath></defs>`, cardW, cardH, corner)
	w(`<g clip-path="url(#edge)"><rect width="%[1]g" height="%[2]g" fill="url(#bg)"/><rect width="%[1]g" height="%[2]g" fill="url(#brush)"/><rect width="%[1]g" height="%[2]g" fill="url(#shine)"/>`, cardW, cardH)
	foil(w, f.Art, hue)
	w(`</g><rect x="2" y="2" width="%g" height="%g" rx="26" fill="none" stroke="url(#bevel)" stroke-width="4"/>`, cardW-4, cardH-4)
	w(`<rect x="10" y="10" width="%g" height="%g" rx="20" fill="none" stroke="#000" stroke-opacity="0.35"/><rect x="11" y="11" width="%g" height="%g" rx="19" fill="none" stroke="#fff" stroke-opacity="0.25" stroke-width="0.8"/>`, cardW-20, cardH-20, cardW-22, cardH-22)
	w(`<g font-family="%s" fill="#fff">`, esc(fonts))
	raised(w, "#fff", `x="48" y="70" font-size="13" font-weight="600" letter-spacing="3"`, f.Kind)
	creature(w, f.Art, 390, 80, hue)
	raised(w, "url(#letters)", fmt.Sprintf(`x="48" y="150" font-size="%.1f" font-weight="700"`, fit(name, 42, cardW-96)), name)
	if title != "" {
		raised(w, "#fff", fmt.Sprintf(`x="48" y="184" font-size="%.1f"`, fit(title, 18, cardW-96)), title)
	}
	for i, l := range f.Lines {
		if y := discY + discR + 50 + float64(i)*20; y < cardH-20 {
			raised(w, "#fff", fmt.Sprintf(`x="%g" y="%g" font-size="%.1f" text-anchor="middle" letter-spacing="1"`, cardW/2, y, fit(l, 13, cardW-140)), l)
		}
	}
	w(`</g>`)
	frame(w, f.Art, hue, hue2)
	if m != nil {
		code(w, m.GetWidth(), func(x, y int) bool { return m.Get(x, y) == 1 }, hue, hue2)
	} else {
		w(`<g transform="translate(%g %g) scale(4)">`, discX, discY)
		creature(w, f.Art, 0, 2, hue)
		w(`</g>`)
	}
	w(`</svg>`)
	return []byte(b.String()), nil
}

// ink is a dark colour of that hue. Yellow and green look lighter than blue at the same
// lightness, so each hue is made as dark as a camera needs it.
func ink(hue int, dark float64) string {
	l := 40.0
	for ; l > 8 && brightness(float64(hue), 0.72, l/100) > dark; l-- {
	}
	return fmt.Sprintf("hsl(%d 72%% %g%%)", hue%360, l)
}

// brightness is how light a camera sees a colour, 0 to 1.
func brightness(h, s, l float64) float64 {
	part := func(n float64) float64 {
		k := math.Mod(n+h/30, 12)
		return l - s*min(l, 1-l)*max(-1, min(k-3, 9-k, 1))
	}
	return 0.299*part(0) + 0.587*part(8) + 0.114*part(4)
}

// frame is the round frame: a polished ring with waves cut in, as on a coin, and the light disc in it.
func frame(w func(string, ...any), art [32]byte, hue, hue2 int) {
	w(`<circle cx="%g" cy="%g" r="%g" fill="none" stroke="#000" stroke-opacity="0.35" stroke-width="22"/>`, discX, discY+2, discR+9)
	w(`<circle cx="%g" cy="%g" r="%g" fill="none" stroke="url(#bevel)" stroke-width="18"/>`, discX, discY, discR+9)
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
		w(`<path d="%s" fill="none" stroke="hsl(%d 60%% 14%%)" stroke-opacity="0.65" stroke-width="0.8"/>`, b.String(), (hue+i*(hue2-hue)/2+360)%360)
	}
	w(`<defs><radialGradient id="disc"><stop offset="0.6" stop-color="hsl(%d 60%% 97%%)"/><stop offset="1" stop-color="hsl(%d 65%% 92%%)"/></radialGradient></defs>`, hue, hue2%360)
	w(`<circle cx="%g" cy="%g" r="%g" fill="url(#disc)"/>`, discX, discY, discR)
}

// code draws the QR code of n squares a side as strokes that run into each other, with its
// three eyes as rounded squares (a camera finds round ones less often). The disc
// round it stays empty.
func code(w func(string, ...any), n int, dark func(x, y int) bool, hue, hue2 int) {
	half := float64(n) / 2
	unit := discR / (math.Sqrt2 * (half + 1)) // the corners stay inside the disc
	eye := func(x, y int) bool { return (x < 7 || x >= n-7) && y < 7 || x < 7 && y >= n-7 }
	w(`<defs><linearGradient id="ink" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="%d" y2="%d"><stop offset="0" stop-color="%s"/><stop offset="0.5" stop-color="%s"/><stop offset="1" stop-color="%s"/></linearGradient></defs>`,
		n, n, ink(hue, inkLight), ink((hue+hue2)/2, inkLight), ink(hue2, inkLight))
	w(`<g transform="translate(%.4f %.4f) scale(%.5f)">`, discX-half*unit, discY-half*unit, unit)
	w(`<path id="code" transform="translate(.5 .5)" fill="none" stroke="url(#ink)" stroke-width="%g" stroke-linecap="round" d="%s"/>`, stroke,
		strokes(n, func(x, y int) bool { return x >= 0 && y >= 0 && x < n && y < n && dark(x, y) && !eye(x, y) }))
	for i, e := range [][2]int{{0, 0}, {n - 7, 0}, {0, n - 7}} {
		c := ink([]int{hue, (hue + hue2) / 2, hue2}[i], inkLight)
		w(`<g class="eye" transform="translate(%d %d)"><rect x=".5" y=".5" width="6" height="6" rx="2" fill="none" stroke="%s"/><rect x="2" y="2" width="3" height="3" rx="1.1" fill="%s"/></g>`, e[0], e[1], c, c)
	}
	w(`</g>`)
}

// strokes is the path of the dark squares of n by n: a line with round ends along each
// row and each column of them, and a dot for one that stands alone.
func strokes(n int, dark func(x, y int) bool) string {
	var b strings.Builder
	for y := range n {
		for x := range n {
			if !dark(x, y) {
				continue
			}
			alone := !dark(x-1, y) && !dark(x+1, y) && !dark(x, y-1) && !dark(x, y+1)
			run := func(dx, dy int) (l int) { // from its first square
				for !dark(x-dx, y-dy) && dark(x+(l+1)*dx, y+(l+1)*dy) {
					l++
				}
				return l
			}
			if l := run(1, 0); l > 0 || alone {
				fmt.Fprintf(&b, "M%d %dh%d", x, y, l)
			}
			if l := run(0, 1); l > 0 {
				fmt.Fprintf(&b, "M%d %dv%d", x, y, l)
			}
			if dark(x+1, y) && dark(x, y+1) && dark(x+1, y+1) { // the hole between four lines
				fmt.Fprintf(&b, "M%d.5 %d.5h0", x, y)
			}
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

// foils are the patterns that catch the light, one to a card.
var foils = []func(w func(string, ...any), art [32]byte, hue int){waves, stars, rays, shards}

// foil is the pattern behind the card, in the colours of a holographic print. Which one
// it is comes from the identity and says nothing about its holder.
func foil(w func(string, ...any), art [32]byte, hue int) {
	w(`<defs><linearGradient id="foil" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="%g" y2="%g">`, cardW, cardH)
	for i := range 9 {
		w(`<stop offset="%.3f" stop-color="hsl(%d 90%% 76%%)"/>`, float64(i)/8, (hue+i*75)%360)
	}
	w(`</linearGradient></defs>`)
	foils[int(art[3])%len(foils)](w, art, hue)
}

// dice are the numbers of a pattern, each from 0 to 1.
func dice(art [32]byte) func() float64 {
	seed := binary.LittleEndian.Uint64(art[8:16])
	return func() float64 {
		seed = seed*6364136223846793005 + 1442695040888963407
		return float64(seed>>33) / (1 << 31)
	}
}

func waves(w func(string, ...any), art [32]byte, _ int) {
	for i := range 3 {
		w(`<path d="%s" fill="none" stroke="url(#foil)" stroke-opacity="0.34" stroke-width="0.9"/>`, rosette(art, i))
	}
}

// stars is a night sky: rings, discs and stars with four points.
func stars(w func(string, ...any), art [32]byte, _ int) {
	r := dice(art)
	for i := range 90 {
		x, y, size, light := r()*cardW, r()*cardH, r(), 0.12+0.3*r()
		switch i % 3 {
		case 0:
			w(`<circle cx="%.1f" cy="%.1f" r="%.1f" fill="url(#foil)" fill-opacity="%.2f"/>`, x, y, 2+size*size*20, light*.7)
		case 1:
			w(`<circle cx="%.1f" cy="%.1f" r="%.1f" fill="none" stroke="url(#foil)" stroke-opacity="%.2f" stroke-width="1.2"/>`, x, y, 5+size*22, light)
		default:
			a := 3 + size*11
			w(`<path d="M%.1f %.1fq0 %.1f %.1f %.1fq%.1f 0 %.1f %.1fq0 %.1f %.1f %.1fq%.1f 0 %.1f %.1fz" fill="url(#foil)" fill-opacity="%.2f"/>`,
				x, y-a, a, a, a, -a, -a, a, -a, -a, -a, a, a, -a, light+.2)
		}
	}
}

// rays is a burst of light from behind the frame.
func rays(w func(string, ...any), art [32]byte, _ int) {
	r := dice(art)
	n := 26 + int(r()*14)
	for i := range n {
		a := (float64(i) + r()*.5) * 2 * math.Pi / float64(n)
		b := a + (0.25+0.5*r())*2*math.Pi/float64(n)
		w(`<path d="M%g %gL%.1f %.1fL%.1f %.1fz" fill="url(#foil)" fill-opacity="%.2f"/>`, discX, discY,
			discX+900*math.Cos(a), discY+900*math.Sin(a), discX+900*math.Cos(b), discY+900*math.Sin(b), 0.07+0.17*r())
	}
}

// shards is broken glass: triangles between the points of a grid that was shaken.
func shards(w func(string, ...any), art [32]byte, _ int) {
	const nx, ny = 6, 10
	r := dice(art)
	var at [ny + 1][nx + 1][2]float64
	for y := range at {
		for x := range at[y] {
			at[y][x] = [2]float64{(float64(x) + (r()-.5)*.8) * cardW / nx, (float64(y) + (r()-.5)*.8) * cardH / ny}
			if x == 0 || x == nx { // the pattern reaches over the edge
				at[y][x][0] += float64(2*x/nx-1) * 60
			}
			if y == 0 || y == ny {
				at[y][x][1] += float64(2*y/ny-1) * 60
			}
		}
	}
	for y := range ny {
		for x := range nx {
			a, b, c, d := at[y][x], at[y][x+1], at[y+1][x+1], at[y+1][x]
			for _, t := range [][3][2]float64{{a, b, c}, {a, c, d}} {
				w(`<path d="M%.1f %.1fL%.1f %.1fL%.1f %.1fz" fill="url(#foil)" fill-opacity="%.2f" stroke="#fff" stroke-opacity="0.13" stroke-width="0.7"/>`,
					t[0][0], t[0][1], t[1][0], t[1][1], t[2][0], t[2][1], 0.02+0.2*r()*r())
			}
		}
	}
}

// creature is the small face in the corner, put together from the identity: its ears, its
// eyes, its mouth and its marks. It helps to tell two cards apart and proves nothing.
func creature(w func(string, ...any), art [32]byte, x, y float64, hue int) {
	pick := func(i int, of ...string) string { return of[int(art[i])%len(of)] }
	dark := fmt.Sprintf("hsl(%d 60%% 11%%)", hue)
	w(`<g transform="translate(%g %g)" stroke-linecap="round" stroke-linejoin="round">`, x, y)
	ears := pick(20,
		"M-30-8L-29-38L-9-25M30-8L29-38L9-25",                                                     // a cat's
		"M-20-20C-34-62-12-62-7-24M20-20C34-62 12-62 7-24",                                        // a hare's
		"M-22-18a11 11 0 1 1 13-9M22-18a11 11 0 1 0-13-9",                                         // a bear's
		"M-24-14C-46-22-42-40-34-42C-32-32-24-28-12-25M24-14C46-22 42-40 34-42C32-32 24-28 12-25", // horns
		"M-31-2L-44-22L-24-18L-20-38L-7-25L0-42L7-25L20-38L24-18L44-22L31-2",                      // a crest of spikes
	)
	w(`<path d="%s" fill="url(#bevel)" stroke="%s" stroke-width="2"/>`, ears, dark)
	w(`<path d="%s" fill="url(#bevel)" stroke="%s" stroke-width="2"/>`, pick(21,
		"M0-28C22-28 34-14 34 4C34 24 18 34 0 34C-18 34-34 24-34 4C-34-14-22-28 0-28z",
		"M0-28C20-28 32-18 32-2C32 16 14 26 0 36C-14 26-32 16-32-2C-32-18-20-28 0-28z",
		"M-16-28H16Q34-28 34-8V12Q34 33 14 33H-14Q-34 33-34 12V-8Q-34-28-16-28z"), dark)
	if m := pick(24, "", "M0-26V-13M-9-24L-6-14M9-24L6-14", "M0-25L5-17L0-9L-5-17z", "M-31 8L-21 10M-31 16L-21 15M31 8L21 10M31 16L21 15"); m != "" {
		w(`<path d="%s" fill="%s" fill-opacity="0.55" stroke="%s" stroke-opacity="0.7" stroke-width="2.4"/>`, m, dark, dark)
	}
	for _, side := range []string{"", ` transform="scale(-1 1)"`} {
		switch int(art[22]) % 3 {
		case 0:
			w(`<g%s><circle cx="13" cy="1" r="6.5" fill="%s"/><circle cx="15" cy="-1.5" r="2.1" fill="#fff"/></g>`, side, dark)
		case 1:
			w(`<path%s d="M7 3Q13-6 20 2" fill="none" stroke="%s" stroke-width="3.2"/>`, side, dark)
		default:
			w(`<g%s><path d="M6 1Q14-8 22-3Q18 8 6 1z" fill="%s"/><circle cx="14.5" cy="-1" r="1.8" fill="#fff"/></g>`, side, dark)
		}
	}
	w(`<path d="%s" fill="%s" fill-opacity="0.9" stroke="%s" stroke-width="2.4"/>`, pick(23,
		"M-3 12H3L0 15zM0 15Q-4 22-9 18M0 15Q4 22 9 18", "M-7 15Q0 22 7 15Q0 18-7 15z", "M-6 13L0 21L6 13Q0 10-6 13z"), dark, dark)
	w(`</g>`)
}
