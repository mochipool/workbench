//go:build linux && (amd64 || arm64)

package camera

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/mochipool/workbench/spo/internal/ports/peerport"
)

// Requests of the kernel's videodev2.h, and the sizes they contain, for the 64-bit
// layout that amd64 and arm64 share.
const (
	vidiocQueryCap  = 0x80685600 // 104 bytes
	vidiocSFmt      = 0xc0d05605 // 208 bytes
	vidiocReqBufs   = 0xc0145608 // 20 bytes
	vidiocQueryBuf  = 0xc0585609 // 88 bytes
	vidiocQBuf      = 0xc058560f
	vidiocDQBuf     = 0xc0585611
	vidiocStreamOn  = 0x40045612
	vidiocStreamOff = 0x40045613

	capCapture    = 0x00000001
	capStreaming  = 0x04000000
	capDeviceCaps = 0x80000000

	typeCapture = 1 // V4L2_BUF_TYPE_VIDEO_CAPTURE
	memoryMmap  = 1
	fieldNone   = 1
)

var (
	native = binary.NativeEndian
	yuyv   = binary.LittleEndian.Uint32([]byte("YUYV"))
)

func ioctl(fd int, req uint, p unsafe.Pointer) error {
	for {
		_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(p))
		switch e {
		case 0:
			return nil
		case unix.EINTR:
			continue
		}
		return e
	}
}

type shots struct {
	fd     int
	name   string
	bufs   [][]byte
	img    *image.Gray
	stride int
	on     bool
}

// Open implements peerport.Camera. For "" it tries the video devices in order: a
// computer often has several, of which one takes pictures.
func (Camera) Open(device string) (peerport.Shots, error) {
	if device != "" {
		if !strings.HasPrefix(filepath.Clean(device), "/dev/") {
			return nil, fmt.Errorf("%q is no camera: name a device such as /dev/video0", device)
		}
		s, err := open(filepath.Clean(device))
		if err != nil {
			return nil, fmt.Errorf("the camera %s: %w", device, err)
		}
		return s, nil
	}
	devices, _ := filepath.Glob("/dev/video[0-9]*") // the pattern is well-formed
	number := func(s string) int { n, _ := strconv.Atoi(strings.TrimPrefix(s, "/dev/video")); return n }
	slices.SortFunc(devices, func(a, b string) int { return number(a) - number(b) })
	var why error
	for _, d := range devices {
		s, err := open(d)
		if err == nil {
			return s, nil
		}
		why = errors.Join(why, fmt.Errorf("%s: %w", d, err))
	}
	if why != nil {
		return nil, fmt.Errorf("%w\n%w", ErrNone, why)
	}
	return nil, ErrNone
}

func open(device string) (_ *shots, err error) {
	fd, err := unix.Open(device, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.EACCES) {
			return nil, errors.New("this user may not use it (the group is usually called video)")
		}
		return nil, err
	}
	s := &shots{fd: fd}
	defer func() {
		if err != nil {
			s.Close()
		}
	}()
	var caps [104]byte
	if err := ioctl(fd, vidiocQueryCap, unsafe.Pointer(&caps)); err != nil {
		return nil, errors.New("it is no video device")
	}
	has := native.Uint32(caps[84:])
	if has&capDeviceCaps != 0 {
		has = native.Uint32(caps[88:])
	}
	if has&capCapture == 0 || has&capStreaming == 0 {
		return nil, errors.New("it takes no pictures")
	}
	card, _, _ := bytes.Cut(caps[16:48], []byte{0})
	s.name = string(card)

	// 1280 by 720 in the one form that every USB camera has and that needs no
	// decoding; the driver answers with the nearest it can do
	var f [208]byte
	native.PutUint32(f[0:], typeCapture)
	native.PutUint32(f[8:], 1280)
	native.PutUint32(f[12:], 720)
	native.PutUint32(f[16:], yuyv)
	native.PutUint32(f[20:], fieldNone)
	if err := ioctl(fd, vidiocSFmt, unsafe.Pointer(&f)); err != nil {
		if errors.Is(err, unix.EBUSY) {
			return nil, errors.New("another program uses it")
		}
		return nil, fmt.Errorf("it refuses the size of picture: %w", err)
	}
	w, h := int(native.Uint32(f[8:])), int(native.Uint32(f[12:]))
	if native.Uint32(f[16:]) != yuyv || w < 160 || h < 120 || w > 8192 || h > 8192 {
		return nil, errors.New("it gives pictures in a form that spo does not read")
	}
	s.stride = max(int(native.Uint32(f[24:])), 2*w)
	s.img = image.NewGray(image.Rect(0, 0, w, h))

	var req [20]byte
	native.PutUint32(req[0:], 4)
	native.PutUint32(req[4:], typeCapture)
	native.PutUint32(req[8:], memoryMmap)
	if err := ioctl(fd, vidiocReqBufs, unsafe.Pointer(&req)); err != nil {
		return nil, fmt.Errorf("it gives no memory for pictures: %w", err)
	}
	for i := range native.Uint32(req[0:]) {
		b := buffer(i)
		if err := ioctl(fd, vidiocQueryBuf, unsafe.Pointer(&b)); err != nil {
			return nil, err
		}
		m, err := unix.Mmap(fd, int64(native.Uint32(b[64:])), int(native.Uint32(b[72:])), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
		if err != nil {
			return nil, err
		}
		s.bufs = append(s.bufs, m)
		if err := ioctl(fd, vidiocQBuf, unsafe.Pointer(&b)); err != nil {
			return nil, err
		}
	}
	if len(s.bufs) == 0 {
		return nil, errors.New("it gives no memory for pictures")
	}
	kind := int32(typeCapture)
	if err := ioctl(fd, vidiocStreamOn, unsafe.Pointer(&kind)); err != nil {
		return nil, fmt.Errorf("it does not start: %w", err)
	}
	s.on = true
	return s, nil
}

// buffer is a struct v4l2_buffer: index, type, ..., memory at 60, the offset at 64 and
// the length at 72.
func buffer(index uint32) (b [88]byte) {
	native.PutUint32(b[0:], index)
	native.PutUint32(b[4:], typeCapture)
	native.PutUint32(b[60:], memoryMmap)
	return b
}

func (s *shots) Name() string { return s.name }

// Next implements peerport.Shots: of the pictures that wait it takes the newest.
func (s *shots) Next(ctx context.Context) (*image.Gray, error) {
	quiet := time.Now()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		got := false
		var bad error
		for {
			b := buffer(0)
			err := ioctl(s.fd, vidiocDQBuf, unsafe.Pointer(&b))
			if errors.Is(err, unix.EAGAIN) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("the camera stopped: %w", err)
			}
			i, n := int(native.Uint32(b[0:])), int(native.Uint32(b[8:]))
			if i >= len(s.bufs) {
				return nil, errors.New("camera: the driver names a picture that is not there")
			}
			bad = greyOfYUYV(s.img, s.bufs[i][:min(n, len(s.bufs[i]))], s.stride)
			got = got || bad == nil
			if err := ioctl(s.fd, vidiocQBuf, unsafe.Pointer(&b)); err != nil {
				return nil, fmt.Errorf("the camera stopped: %w", err)
			}
		}
		if got {
			return s.img, nil
		}
		if time.Since(quiet) > 5*time.Second {
			if bad != nil {
				return nil, bad
			}
			return nil, errors.New("the camera sends no picture")
		}
		if _, err := unix.Poll([]unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}}, 200); err != nil && !errors.Is(err, unix.EINTR) {
			return nil, err
		}
	}
}

func (s *shots) Close() error {
	if s.fd < 0 {
		return nil
	}
	if s.on {
		kind := int32(typeCapture)
		_ = ioctl(s.fd, vidiocStreamOff, unsafe.Pointer(&kind)) // closing the device ends it too
	}
	for _, m := range s.bufs {
		_ = unix.Munmap(m)
	}
	err := unix.Close(s.fd)
	s.fd, s.bufs = -1, nil
	return err
}
