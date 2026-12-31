package linkcard

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/sfnt"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// The card on a screen: Draw's own SVG, made into points here. The reader knows the
// elements that Draw writes and refuses every other, and it is never given a file from
// outside, so what a screen shows is what the printed card shows.

// maxShown bounds the width of a card on a screen.
const maxShown = 1600

// Show implements peerport.CardPictures.
//
// spec: SPO-Xpeerlink-OUT-215
func (p Pictures) Show(f peerport.CardFace, width int) (image.Image, error) {
	svg, err := p.Draw(f)
	if err != nil {
		return nil, err
	}
	return raster(svg, min(max(width, 16), maxShown))
}

type point struct{ x, y float64 }

// matrixOf is a transform: x' = a*x + c*y + e, y' = b*x + d*y + f.
type matrixOf [6]float64

func (m matrixOf) at(p point) point {
	return point{m[0]*p.x + m[2]*p.y + m[4], m[1]*p.x + m[3]*p.y + m[5]}
}

func (m matrixOf) then(n matrixOf) matrixOf { // n first
	return matrixOf{m[0]*n[0] + m[2]*n[1], m[1]*n[0] + m[3]*n[1], m[0]*n[2] + m[2]*n[3], m[1]*n[2] + m[3]*n[3],
		m[0]*n[4] + m[2]*n[5] + m[4], m[1]*n[4] + m[3]*n[5] + m[5]}
}

func (m matrixOf) scale() float64 { return math.Sqrt(math.Abs(m[0]*m[3] - m[1]*m[2])) }

type rgba [4]float64 // 0 to 1, not multiplied by the last

type stopAt struct {
	at float64
	c  rgba
}

type gradient struct {
	radial, user bool
	a, b         point // the line, in the box of the shape or, for user, in units of the card
	stops        []stopAt
}

func (g *gradient) colour(t float64) rgba {
	s := g.stops
	if len(s) == 0 {
		return rgba{}
	}
	if t <= s[0].at {
		return s[0].c
	}
	for i := 1; i < len(s); i++ {
		if t <= s[i].at {
			k := (t - s[i-1].at) / max(s[i].at-s[i-1].at, 1e-9)
			var c rgba
			for j := range c {
				c[j] = s[i-1].c[j] + k*(s[i].c[j]-s[i-1].c[j])
			}
			return c
		}
	}
	return s[len(s)-1].c
}

type attrs map[string]string

func (a attrs) num(k string, def float64) float64 {
	if v, err := strconv.ParseFloat(strings.TrimSuffix(a[k], "mm"), 64); err == nil {
		return v
	}
	return def
}

type canvas struct {
	img   *image.RGBA64
	unit  float64 // points to a unit of the card
	grads map[string]*gradient
	brush []func(m matrixOf) error // the lines of the pattern, drawn again for each tile
	tile  float64
	ras   vector.Rasterizer
	mask  *image.Alpha
}

var errCanvas = errors.New("linkcard: the drawing holds something that this program does not draw")

func raster(svg []byte, width int) (image.Image, error) {
	unit := float64(width) / cardW
	c := &canvas{unit: unit, img: image.NewRGBA64(image.Rect(0, 0, width, int(math.Round(cardH*unit)))), grads: map[string]*gradient{}, mask: image.NewAlpha(image.Rect(0, 0, 0, 0))}
	d := xml.NewDecoder(bytes.NewReader(svg))
	type level struct {
		m    matrixOf
		a    attrs
		name string
	}
	stack := []level{{m: matrixOf{unit, 0, 0, unit, 0, 0}, a: attrs{}}}
	var grad *gradient
	inBrush := false
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			switch t.Name.Local {
			case "pattern":
				inBrush = false
			case "linearGradient", "radialGradient":
				grad = nil
			}
			stack = stack[:len(stack)-1]
		case xml.StartElement:
			top := stack[len(stack)-1]
			own := attrs{}
			for _, x := range t.Attr {
				own[x.Name.Local] = x.Value
			}
			all := attrs{} // text takes the font of the group round it
			for _, k := range []string{"stroke-linecap", "stroke-linejoin"} {
				if v, ok := top.a[k]; ok {
					all[k] = v
				}
			}
			for k, v := range own {
				all[k] = v
			}
			m := top.m
			if s := own["transform"]; s != "" {
				n, err := transform(s)
				if err != nil {
					return nil, err
				}
				m = m.then(n)
			}
			name := t.Name.Local
			shape := func(sub [][]point, closed bool) error {
				if !inBrush {
					return c.shape(sub, closed, m, all)
				}
				c.brush = append(c.brush, func(up matrixOf) error { return c.shape(sub, closed, up, all) })
				return nil
			}
			var err error
			switch name {
			case "svg", "g", "defs":
			case "metadata", "title", "clipPath": // the edge is cut at the end
				if err := d.Skip(); err != nil {
					return nil, err
				}
				continue
			case "linearGradient", "radialGradient":
				grad = &gradient{radial: name == "radialGradient", user: own["gradientUnits"] == "userSpaceOnUse",
					a: point{own.num("x1", 0), own.num("y1", 0)}, b: point{own.num("x2", 1), own.num("y2", 0)}}
				c.grads[own["id"]] = grad
			case "stop":
				col, e := colour(own["stop-color"], own.num("stop-opacity", 1))
				if err = e; grad != nil {
					grad.stops = append(grad.stops, stopAt{own.num("offset", 0), col})
				}
			case "pattern":
				inBrush, c.tile = true, own.num("height", 64)
			case "rect":
				err = shape([][]point{roundRect(own.num("x", 0), own.num("y", 0), own.num("width", 0), own.num("height", 0), own.num("rx", 0))}, true)
			case "circle":
				err = shape([][]point{circle(own.num("cx", 0), own.num("cy", 0), own.num("r", 0))}, true)
			case "path":
				sub, closed, e := path(own["d"])
				if err = e; err == nil {
					err = shape(sub, closed)
				}
			case "text":
				var s string
				if err := d.DecodeElement(&s, &t); err != nil {
					return nil, err
				}
				if err := c.text(s, m, own); err != nil {
					return nil, err
				}
				continue
			default:
				return nil, fmt.Errorf("%w: <%s>", errCanvas, name)
			}
			if err != nil {
				return nil, err
			}
			stack = append(stack, level{m, all, name})
		}
	}
	return c.cut(), nil
}

// cut gives the card its round corners.
func (c *canvas) cut() image.Image {
	b := c.img.Bounds()
	out := image.NewRGBA(b)
	r := corner * c.unit
	w, h := float64(b.Dx()), float64(b.Dy())
	for y := range b.Dy() {
		for x := range b.Dx() {
			px, py := float64(x)+.5, float64(y)+.5
			dx, dy := max(r-px, px-(w-r), 0), max(r-py, py-(h-r), 0)
			k := min(max(r-math.Hypot(dx, dy)+.5, 0), 1)
			p := c.img.RGBA64At(x, y)
			out.SetRGBA(x, y, color.RGBA{uint8(float64(p.R>>8) * k), uint8(float64(p.G>>8) * k), uint8(float64(p.B>>8) * k), uint8(float64(p.A>>8) * k)})
		}
	}
	return out
}

// shape fills and strokes the lines of one element, which are in its own units.
func (c *canvas) shape(sub [][]point, closed bool, m matrixOf, a attrs) error {
	fill, ok := a["fill"]
	if !ok {
		fill = "#000"
	}
	lo, hi := point{math.Inf(1), math.Inf(1)}, point{math.Inf(-1), math.Inf(-1)}
	for _, s := range sub {
		for _, p := range s {
			lo, hi = point{min(lo.x, p.x), min(lo.y, p.y)}, point{max(hi.x, p.x), max(hi.y, p.y)}
		}
	}
	if fill == "url(#brush)" {
		for y := 0.0; y < cardH; y += c.tile {
			for _, line := range c.brush {
				if err := line(m.then(matrixOf{1, 0, 0, 1, 0, y})); err != nil {
					return err
				}
			}
		}
	} else if fill != "none" {
		at := make([][]point, len(sub))
		for i, s := range sub {
			for _, p := range s {
				at[i] = append(at[i], m.at(p))
			}
		}
		if err := c.paint(at, fill, a.num("fill-opacity", 1), m, lo, hi); err != nil {
			return err
		}
	}
	stroke := a["stroke"]
	if stroke == "" || stroke == "none" {
		return nil
	}
	return c.paint(outline(sub, closed, a.num("stroke-width", 1)/2, m, a["stroke-linecap"] == "round"), stroke, a.num("stroke-opacity", 1), m, lo, hi)
}

// outline is a line as wide as 2*half: a box for each piece and a disc at each bend, all
// turned the same way, so that they add up.
func outline(sub [][]point, closed bool, half float64, m matrixOf, round bool) (out [][]point) {
	half *= m.scale()
	for _, s := range sub {
		var at []point
		for _, p := range s {
			if q := m.at(p); len(at) == 0 || math.Hypot(q.x-at[len(at)-1].x, q.y-at[len(at)-1].y) > 1e-6 {
				at = append(at, q)
			}
		}
		if closed && len(at) > 2 {
			at = append(at, at[0])
		}
		for i, p := range at {
			if half > .6 && (round || i > 0 && i < len(at)-1 || closed) {
				out = append(out, circle(p.x, p.y, half))
			}
			if i == 0 {
				continue
			}
			q := at[i-1]
			l := math.Hypot(p.x-q.x, p.y-q.y)
			nx, ny := (p.y-q.y)/l*half, (q.x-p.x)/l*half
			out = append(out, []point{{q.x + nx, q.y + ny}, {p.x + nx, p.y + ny}, {p.x - nx, p.y - ny}, {q.x - nx, q.y - ny}})
		}
	}
	return out
}

// paint lays a colour or a gradient through the shape at, given in points.
func (c *canvas) paint(at [][]point, with string, opacity float64, m matrixOf, lo, hi point) error {
	x0, y0, x1, y1 := math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	for _, s := range at {
		for _, p := range s {
			x0, y0, x1, y1 = min(x0, p.x), min(y0, p.y), max(x1, p.x), max(y1, p.y)
		}
	}
	b := c.img.Bounds()
	ox, oy := int(math.Floor(max(x0, 0))), int(math.Floor(max(y0, 0)))
	w, h := int(math.Ceil(min(x1, float64(b.Dx()))))-ox, int(math.Ceil(min(y1, float64(b.Dy()))))-oy
	if w <= 0 || h <= 0 {
		return nil
	}
	c.ras.Reset(w, h)
	for _, s := range at {
		for i, p := range s {
			x, y := float32(p.x-float64(ox)), float32(p.y-float64(oy))
			if i == 0 {
				c.ras.MoveTo(x, y)
			} else {
				c.ras.LineTo(x, y)
			}
		}
		c.ras.ClosePath()
	}
	if n := w * h; cap(c.mask.Pix) < n {
		c.mask.Pix = make([]uint8, n)
	}
	c.mask.Pix, c.mask.Stride, c.mask.Rect = c.mask.Pix[:w*h], w, image.Rect(0, 0, w, h)
	clear(c.mask.Pix)
	c.ras.Draw(c.mask, c.mask.Rect, image.Opaque, image.Point{})

	var g *gradient
	var one rgba
	if id, ok := strings.CutPrefix(with, "url(#"); ok {
		if g = c.grads[strings.TrimSuffix(id, ")")]; g == nil {
			return fmt.Errorf("%w: %s", errCanvas, with)
		}
	} else {
		var err error
		if one, err = colour(with, 1); err != nil {
			return err
		}
	}
	var table [512]rgba
	var line func(x, y float64) float64
	if g != nil {
		for i := range table {
			table[i] = g.colour(float64(i) / 511)
		}
		p, q := g.a, g.b
		if !g.user {
			size := point{hi.x - lo.x, hi.y - lo.y}
			p, q = point{lo.x + p.x*size.x, lo.y + p.y*size.y}, point{lo.x + q.x*size.x, lo.y + q.y*size.y}
		}
		if g.radial {
			mid := m.at(point{(lo.x + hi.x) / 2, (lo.y + hi.y) / 2})
			r := (hi.x - lo.x) / 2 * m.scale()
			line = func(x, y float64) float64 { return math.Hypot(x-mid.x, y-mid.y) / r }
		} else {
			// the transforms of a card turn nothing, so the line keeps its direction but for
			// a stretched box, whose bands stay at right angles in the units of the box
			u := matrixOf{1, 0, 0, 1, 0, 0}
			if !g.user {
				u = matrixOf{hi.x - lo.x, 0, 0, hi.y - lo.y, lo.x, lo.y}
				p, q = g.a, g.b
			}
			inv := inverse(m.then(u))
			dx, dy := q.x-p.x, q.y-p.y
			l := dx*dx + dy*dy
			line = func(x, y float64) float64 {
				s := inv.at(point{x, y})
				return ((s.x-p.x)*dx + (s.y-p.y)*dy) / l
			}
		}
	}
	for y := range h {
		for x := range w {
			cover := c.mask.Pix[y*w+x]
			if cover == 0 {
				continue
			}
			col := one
			if g != nil {
				t := line(float64(ox+x)+.5, float64(oy+y)+.5)
				col = table[int(min(max(t, 0), 1)*511+.5)]
			}
			k := col[3] * opacity * float64(cover) / 255
			i := c.img.PixOffset(ox+x, oy+y)
			px := c.img.Pix[i : i+8 : i+8]
			for j := range 4 {
				old := float64(uint16(px[2*j])<<8 | uint16(px[2*j+1]))
				v := uint16(old*(1-k) + 65535*k*[4]float64{col[0], col[1], col[2], 1}[j] + .5)
				px[2*j], px[2*j+1] = uint8(v>>8), uint8(v)
			}
		}
	}
	return nil
}

func inverse(m matrixOf) matrixOf {
	d := m[0]*m[3] - m[1]*m[2]
	if d == 0 {
		return matrixOf{}
	}
	return matrixOf{m[3] / d, -m[1] / d, -m[2] / d, m[0] / d, (m[2]*m[5] - m[3]*m[4]) / d, (m[1]*m[4] - m[0]*m[5]) / d}
}

func transform(s string) (matrixOf, error) {
	out := matrixOf{1, 0, 0, 1, 0, 0}
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		name, rest, _ := strings.Cut(s, "(")
		in, after, ok := strings.Cut(rest, ")")
		var v []float64
		for _, f := range strings.Fields(strings.ReplaceAll(in, ",", " ")) {
			n, err := strconv.ParseFloat(f, 64)
			ok = ok && err == nil
			v = append(v, n)
		}
		switch {
		case ok && name == "translate" && len(v) == 2:
			out = out.then(matrixOf{1, 0, 0, 1, v[0], v[1]})
		case ok && name == "scale" && len(v) == 1:
			out = out.then(matrixOf{v[0], 0, 0, v[0], 0, 0})
		case ok && name == "scale" && len(v) == 2:
			out = out.then(matrixOf{v[0], 0, 0, v[1], 0, 0})
		default:
			return out, fmt.Errorf("%w: transform %q", errCanvas, s)
		}
		s = after
	}
	return out, nil
}

func colour(s string, opacity float64) (rgba, error) {
	switch s {
	case "#fff":
		return rgba{1, 1, 1, opacity}, nil
	case "#000":
		return rgba{0, 0, 0, opacity}, nil
	}
	var h int
	var sat, l float64
	if _, err := fmt.Sscanf(s, "hsl(%d %f%% %f%%)", &h, &sat, &l); err != nil {
		return rgba{}, fmt.Errorf("%w: colour %q", errCanvas, s)
	}
	sat, l = sat/100, l/100
	part := func(n float64) float64 {
		k := math.Mod(n+float64(h)/30, 12)
		return l - sat*min(l, 1-l)*max(-1, min(k-3, 9-k, 1))
	}
	return rgba{part(0), part(8), part(4), opacity}, nil
}

func circle(x, y, r float64) (out []point) {
	n := min(max(int(r*1.5), 16), 180)
	for i := range n {
		sin, cos := math.Sincos(2 * math.Pi * float64(i) / float64(n))
		out = append(out, point{x + r*cos, y + r*sin})
	}
	return out
}

func roundRect(x, y, w, h, r float64) []point {
	if r <= 0 {
		return []point{{x, y}, {x + w, y}, {x + w, y + h}, {x, y + h}}
	}
	var out []point
	for i, o := range []point{{x + w - r, y + h - r}, {x + r, y + h - r}, {x + r, y + r}, {x + w - r, y + r}} {
		for k := range 13 {
			sin, cos := math.Sincos((float64(i) + float64(k)/12) * math.Pi / 2)
			out = append(out, point{o.x + r*cos, o.y + r*sin})
		}
	}
	return out
}

// path reads the letters that Draw uses, and makes curves into short lines.
func path(d string) (sub [][]point, closed bool, err error) {
	bad := func() ([][]point, bool, error) { return nil, false, fmt.Errorf("%w: path", errCanvas) }
	i := 0
	number := func() (float64, bool) {
		for i < len(d) && (d[i] == ' ' || d[i] == ',') {
			i++
		}
		from := i
		for i < len(d) && (d[i] >= '0' && d[i] <= '9' || d[i] == '-' && i == from || d[i] == '.' && !strings.Contains(d[from:i], ".")) {
			i++
		}
		v, err := strconv.ParseFloat(d[from:i], 64)
		return v, err == nil
	}
	more := func() bool {
		for i < len(d) && (d[i] == ' ' || d[i] == ',') {
			i++
		}
		return i < len(d) && (d[i] >= '0' && d[i] <= '9' || d[i] == '-' || d[i] == '.')
	}
	var at, start, bend point
	add := func(p point) { sub[len(sub)-1] = append(sub[len(sub)-1], p); at = p }
	need := map[byte]int{'m': 2, 'l': 2, 'h': 1, 'v': 1, 'q': 4, 'c': 6, 's': 4, 'a': 7, 'z': 0}
	for i < len(d) {
		if d[i] == ' ' {
			i++
			continue
		}
		letter := d[i]
		low := letter | 0x20
		n, ok := need[low]
		if !ok || low != 'm' && len(sub) == 0 {
			return bad()
		}
		i++
		if low == 'z' {
			closed = true
			at = start
			continue
		}
		for first := true; first || more(); first = false {
			var v [7]float64
			for k := range n {
				if v[k], ok = number(); !ok {
					return bad()
				}
			}
			from := at
			if letter < 'a' { // absolute
				from = point{}
			}
			p := func(k int) point { return point{from.x + v[k], from.y + v[k+1]} }
			switch low {
			case 'm':
				if first {
					q := p(0)
					sub = append(sub, nil)
					start = q
					add(q)
				} else {
					add(p(0))
				}
			case 'l':
				add(p(0))
			case 'h':
				add(point{from.x + v[0], at.y})
			case 'v':
				add(point{at.x, from.y + v[0]})
			case 'q':
				a, c, e := at, p(0), p(2)
				for k := 1; k <= 16; k++ {
					t := float64(k) / 16
					s := 1 - t
					add(point{s*s*a.x + 2*s*t*c.x + t*t*e.x, s*s*a.y + 2*s*t*c.y + t*t*e.y})
				}
			case 'c', 's':
				a, c1, c2, e := at, point{2*at.x - bend.x, 2*at.y - bend.y}, p(0), p(2)
				if low == 'c' {
					c1, c2, e = p(0), p(2), p(4)
				}
				for k := 1; k <= 24; k++ {
					t := float64(k) / 24
					s := 1 - t
					add(point{s*s*s*a.x + 3*s*s*t*c1.x + 3*s*t*t*c2.x + t*t*t*e.x, s*s*s*a.y + 3*s*s*t*c1.y + 3*s*t*t*c2.y + t*t*t*e.y})
				}
				bend = c2
			case 'a': // a part of a circle
				a, r, e := at, v[0], p(5)
				large, sweep := v[3] != 0, v[4] != 0
				dx, dy := (e.x-a.x)/2, (e.y-a.y)/2
				l := math.Hypot(dx, dy)
				if l == 0 {
					continue
				}
				r = max(r, l)
				k := math.Sqrt(max(r*r-l*l, 0)) / l
				if large == sweep {
					k = -k
				}
				mid := point{a.x + dx - k*dy, a.y + dy + k*dx}
				from, to := math.Atan2(a.y-mid.y, a.x-mid.x), math.Atan2(e.y-mid.y, e.x-mid.x)
				if sweep && to < from {
					to += 2 * math.Pi
				}
				if !sweep && to > from {
					to -= 2 * math.Pi
				}
				for k := 1; k <= 32; k++ {
					sin, cos := math.Sincos(from + (to-from)*float64(k)/32)
					add(point{mid.x + r*cos, mid.y + r*sin})
				}
				at = e
			}
		}
	}
	return sub, closed, nil
}

var fontsOnce = sync.OnceValues(func() ([2]*sfnt.Font, error) {
	a, err := sfnt.Parse(goregular.TTF)
	b, err2 := sfnt.Parse(gobold.TTF)
	return [2]*sfnt.Font{a, b}, errors.Join(err, err2)
})

// text draws one line of letters.
func (c *canvas) text(s string, m matrixOf, a attrs) error {
	fs, err := fontsOnce()
	if err != nil {
		return err
	}
	f := fs[0]
	if a.num("font-weight", 400) >= 600 {
		f = fs[1]
	}
	const em = 1000
	k, gap := a.num("font-size", 16)/em, a.num("letter-spacing", 0)
	var buf sfnt.Buffer
	num := func(v fixed.Int26_6) float64 { return float64(v) / 64 * k }
	var sub [][]point
	x := 0.0
	for _, r := range s {
		g, err := f.GlyphIndex(&buf, r)
		if err != nil {
			return err
		}
		segs, err := f.LoadGlyph(&buf, g, fixed.I(em), nil)
		if err != nil {
			return err
		}
		for _, seg := range segs {
			var p [3]point
			for i := range p {
				p[i] = point{x + num(seg.Args[i].X), num(seg.Args[i].Y)}
			}
			switch seg.Op {
			case sfnt.SegmentOpMoveTo:
				sub = append(sub, []point{p[0]})
			case sfnt.SegmentOpLineTo:
				sub[len(sub)-1] = append(sub[len(sub)-1], p[0])
			case sfnt.SegmentOpQuadTo:
				l := &sub[len(sub)-1]
				a := (*l)[len(*l)-1]
				for i := 1; i <= 8; i++ {
					t := float64(i) / 8
					s := 1 - t
					*l = append(*l, point{s*s*a.x + 2*s*t*p[0].x + t*t*p[1].x, s*s*a.y + 2*s*t*p[0].y + t*t*p[1].y})
				}
			default:
				return errCanvas
			}
		}
		w, err := f.GlyphAdvance(&buf, g, fixed.I(em), 0)
		if err != nil {
			return err
		}
		x += num(w) + gap
	}
	if a["text-anchor"] == "middle" {
		x /= 2
	} else {
		x = 0
	}
	from := matrixOf{1, 0, 0, 1, a.num("x", 0) - x, a.num("y", 0)}
	return c.shape(sub, true, m.then(from), attrs{"fill": a["fill"], "fill-opacity": a["fill-opacity"]})
}
