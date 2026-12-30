// Package camera takes pictures with a camera of this computer, to scan a link card
// (spec: SPO-Xpeerlink-IF-210). On Linux it speaks to the kernel's video devices
// (Video4Linux2) itself; elsewhere there is no camera, and a card is given as a file.
package camera

import (
	"errors"
	"image"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// ErrNone: this computer has no camera that can be used.
var ErrNone = errors.New("there is no camera that spo can use here. Take a picture of the card with a telephone, or a screenshot, and give the file: spo party enroll PICTURE --as NAME --role ROLE")

// Camera implements peerport.Camera.
type Camera struct{}

var _ peerport.Camera = Camera{}

// greyOfYUYV is the brightness of a picture in the YUYV form: every second byte.
func greyOfYUYV(dst *image.Gray, b []byte, stride int) error {
	w, h := dst.Rect.Dx(), dst.Rect.Dy()
	if stride < 2*w || len(b) < stride*(h-1)+2*w {
		return errors.New("camera: a picture came short")
	}
	for y := range h {
		row := b[y*stride:]
		out := dst.Pix[y*dst.Stride : y*dst.Stride+w]
		for x := range out {
			out[x] = row[2*x]
		}
	}
	return nil
}
