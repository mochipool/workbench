package camera

import (
	"image"
	"testing"
)

func TestGreyOfYUYV(t *testing.T) {
	img := image.NewGray(image.Rect(0, 0, 2, 2))
	// two bytes at the end of each row that are no picture
	b := []byte{10, 128, 20, 128, 0, 0, 30, 128, 40, 128, 0, 0}
	if err := greyOfYUYV(img, b, 6); err != nil || img.Pix[0] != 10 || img.Pix[1] != 20 || img.Pix[2] != 30 || img.Pix[3] != 40 {
		t.Errorf("%v %v", img.Pix, err)
	}
	if err := greyOfYUYV(img, b[:8], 6); err == nil {
		t.Error("a short picture was taken")
	}
}

func TestOnlyADeviceIsOpened(t *testing.T) {
	for _, d := range []string{"/etc/passwd", "/dev/../etc/passwd", "video0"} {
		if s, err := (Camera{}).Open(d); err == nil {
			s.Close()
			t.Errorf("%s was opened as a camera", d)
		}
	}
}
