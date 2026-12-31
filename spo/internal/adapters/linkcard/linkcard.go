// Package linkcard draws a link card as an SVG picture with a QR code, and reads the
// QR code of a picture back (spec: SPO-Xpeerlink-OUT-212). It is the only importer of
// github.com/makiuchi-d/gozxing (internal/archtest).
//
// It has nothing to do with adapters/qrcode, which draws a secret (a voting key) and
// for that reason can write no image: a link card holds no secret key.
package linkcard

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"regexp"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/makiuchi-d/gozxing/qrcode/decoder"
	"github.com/makiuchi-d/gozxing/qrcode/encoder"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Limits of a picture, checked before it is decoded: it comes from a stranger.
const (
	maxPixels = 40_000_000
	maxSide   = 20_000
	// readSide is the longest side a picture is read at. A photograph has far more
	// than a QR code needs, and the time to look for one grows with it.
	readSide = 1600
)

// Pictures implements peerport.CardPictures.
type Pictures struct{}

var _ peerport.CardPictures = Pictures{}

// matrix is the QR code of a text: as few squares as hold it, so that they are large, and
// in those the most error correction that fits.
func matrix(text string) (*encoder.ByteMatrix, error) {
	var best *encoder.ByteMatrix
	for _, level := range []decoder.ErrorCorrectionLevel{decoder.ErrorCorrectionLevel_L, decoder.ErrorCorrectionLevel_M,
		decoder.ErrorCorrectionLevel_Q, decoder.ErrorCorrectionLevel_H} {
		code, err := encoder.Encoder_encode(text, level, nil)
		if best == nil && err != nil {
			return nil, fmt.Errorf("linkcard: the card does not fit a QR code: %w", err)
		}
		if err != nil || best != nil && code.GetMatrix().GetWidth() > best.GetWidth() {
			break
		}
		best = code.GetMatrix()
	}
	return best, nil
}

var insideRE = regexp.MustCompile(`<metadata id="spo-card">([A-Za-z0-9:_-]+)</metadata>`)

// ReadFile implements peerport.CardPictures. An SVG is not drawn: the card is taken
// from the inside of the file, where Draw put it.
func (p Pictures) ReadFile(file []byte) (text string, inside, picture bool, err error) {
	if head := file[:min(len(file), 1024)]; bytes.Contains(head, []byte("<svg")) {
		m := insideRE.FindSubmatch(file)
		if m == nil {
			return "", true, true, fmt.Errorf("%w: the SVG was not made by spo, or was saved again by another program. Ask its maker for the file again, or give a screenshot of it", peerport.ErrNoCardSeen)
		}
		return string(m[1]), true, true, nil
	}
	c, _, err := image.DecodeConfig(bytes.NewReader(file))
	if errors.Is(err, image.ErrFormat) {
		return "", false, false, nil
	}
	if err != nil {
		return "", false, true, fmt.Errorf("the picture cannot be read: %w", err)
	}
	if c.Width <= 0 || c.Height <= 0 || c.Width > maxSide || c.Height > maxSide || c.Width*c.Height > maxPixels {
		return "", false, true, fmt.Errorf("the picture is too large (%d by %d)", c.Width, c.Height)
	}
	img, _, err := image.Decode(bytes.NewReader(file))
	if err != nil {
		return "", false, true, fmt.Errorf("the picture cannot be read: %w", err)
	}
	text, err = p.ReadImage(img)
	return text, false, true, err
}

// ReadImage implements peerport.CardPictures. The picture may be turned, tilted or
// unevenly lit.
func (Pictures) ReadImage(img image.Image) (text string, err error) {
	// the reader is a port of a Java library and is given strangers' pictures: a
	// fault in it is a picture that was not read, not the end of the program
	defer func() {
		if r := recover(); r != nil {
			text, err = "", peerport.ErrNoCardSeen
		}
	}()
	if img == nil || img.Bounds().Empty() {
		return "", peerport.ErrNoCardSeen
	}
	g := grey(img)
	// the code of a card is drawn as thin strokes and dots. In a small or noisy picture the
	// gaps between them are taken for light squares, until the picture is softened
	for _, look := range []func() *image.Gray{
		func() *image.Gray { return g },
		func() *image.Gray { return soften(double(g)) },
		func() *image.Gray { return double(g) },
		func() *image.Gray { return soften(g) },
	} {
		g := look()
		src := gozxing.NewLuminanceSourceFromImage(g)
		for _, hints := range []map[gozxing.DecodeHintType]any{nil, {gozxing.DecodeHintType_TRY_HARDER: true}} {
			for _, bin := range []gozxing.Binarizer{gozxing.NewHybridBinarizer(src), gozxing.NewGlobalHistgramBinarizer(src)} {
				bmp, err := gozxing.NewBinaryBitmap(bin)
				if err != nil {
					continue
				}
				if res, err := qrcode.NewQRCodeReader().Decode(bmp, hints); err == nil {
					return res.GetText(), nil
				}
			}
		}
	}
	return "", peerport.ErrNoCardSeen
}

// double is the picture at twice its size, with the steps between two points smoothed.
func double(g *image.Gray) *image.Gray {
	w, h := g.Rect.Dx(), g.Rect.Dy()
	out := image.NewGray(image.Rect(0, 0, 2*w, 2*h))
	at := func(x, y int) int { return int(g.Pix[min(y, h-1)*g.Stride+min(x, w-1)]) }
	for y := range 2 * h {
		for x := range 2 * w {
			a, b := x/2, y/2
			c, d := a+x%2, b+y%2
			out.Pix[y*out.Stride+x] = uint8((at(a, b) + at(c, b) + at(a, d) + at(c, d)) / 4)
		}
	}
	return out
}

// soften gives each point the mean of the five by five round it.
func soften(g *image.Gray) *image.Gray {
	const r = 2
	pass := func(in *image.Gray, n, lines, step, line int) *image.Gray { // along one direction
		out := image.NewGray(image.Rect(0, 0, in.Rect.Dx(), in.Rect.Dy()))
		for l := range lines {
			at := func(i int) int { return int(in.Pix[l*line+min(max(i, 0), n-1)*step]) }
			sum := 0
			for i := -r; i <= r; i++ {
				sum += at(i)
			}
			for i := range n {
				out.Pix[l*line+i*step] = uint8(sum / (2*r + 1))
				sum += at(i+r+1) - at(i-r)
			}
		}
		return out
	}
	w, h := g.Rect.Dx(), g.Rect.Dy()
	if g.Stride != w { // a part of a larger picture
		c := image.NewGray(image.Rect(0, 0, w, h))
		for y := range h {
			copy(c.Pix[y*w:(y+1)*w], g.Pix[y*g.Stride:])
		}
		g = c
	}
	return pass(pass(g, w, h, 1, w), h, w, w, 1)
}

// grey is the picture in grey, made smaller by whole steps (the mean of each step) when
// it is larger than it needs to be. What is transparent is white, as a viewer shows it.
func grey(img image.Image) *image.Gray {
	b := img.Bounds()
	if g, ok := img.(*image.Gray); ok && max(b.Dx(), b.Dy()) <= readSide {
		return g
	}
	step := (max(b.Dx(), b.Dy()) + readSide - 1) / readSide
	out := image.NewGray(image.Rect(0, 0, max(b.Dx()/step, 1), max(b.Dy()/step, 1)))
	for y := range out.Rect.Dy() {
		for x := range out.Rect.Dx() {
			sum, n := uint64(0), uint64(0)
			for dy := range step {
				for dx := range step {
					px, py := b.Min.X+x*step+dx, b.Min.Y+y*step+dy
					if px >= b.Max.X || py >= b.Max.Y {
						continue
					}
					r, gg, bb, a := img.At(px, py).RGBA()
					sum += (299*uint64(r)+587*uint64(gg)+114*uint64(bb))/1000 + 0xffff - uint64(a)
					n++
				}
			}
			out.Pix[y*out.Stride+x] = uint8(sum / max(n, 1) >> 8)
		}
	}
	return out
}
