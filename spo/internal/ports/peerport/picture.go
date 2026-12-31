package peerport

import (
	"context"
	"errors"
	"image"
	"time"
)

// A link card as a picture: what is printed on it, the drawing and the reading of it,
// and the camera that sees one (SPO-Xpeerlink-OUT-212). The picture carries the text of
// a card and decides nothing: what was read is checked like a card file.

// ErrNoCardSeen: there is no readable card in the picture.
var ErrNoCardSeen = errors.New("no card was found in the picture")

// CardFace is what a picture of a card shows. All of it is worked out from the
// signed content of the card, so that whoever has the card can draw the picture again.
type CardFace struct {
	Kind  string   // "OPERATOR CARD"
	Name  string   // who it is of
	Title string   // a line under the name, "" for none
	Lines []string // what to do with it and until when, a short line each
	// Made and Until are the dates of the card, for the details inside the file.
	Made, Until time.Time
	// Art chooses the colours and the pattern, so that the cards of two people look
	// different. It is no proof of anything: a pattern can be copied.
	Art [32]byte
	// Text is what the QR code holds, Inside the same card for programs that read the
	// file and not the picture.
	Text, Inside string
}

// CardPictures draws cards and reads them.
type CardPictures interface {
	// Draw gives the SVG of a card.
	Draw(CardFace) ([]byte, error)
	// Show gives the same picture as points, that many wide, for a screen. With no Text
	// in the face there is no code on it, and its creature stands in the round frame.
	Show(f CardFace, width int) (image.Image, error)
	// Same reports that an SVG is, byte for byte, the picture that Draw gives for that
	// face. known is false for a picture that was not drawn in the way Draw draws now,
	// by another version for one: then same says nothing.
	Same(file []byte, f CardFace) (same, known bool, err error)
	// ReadFile reads a picture file (SVG, PNG, JPEG or GIF). inside reports that the
	// text is the one from the inside of an SVG. picture is false for a file that is
	// no picture at all.
	ReadFile(file []byte) (text string, inside, picture bool, err error)
	// ReadImage reads what a camera saw; ErrNoCardSeen when there is no QR code in it.
	ReadImage(image.Image) (string, error)
}

// Camera takes pictures.
type Camera interface {
	// Open starts a camera, the first one for "".
	Open(device string) (Shots, error)
}

// Shots are the pictures of a camera that runs.
type Shots interface {
	// Name is the camera, for the operator.
	Name() string
	// Next is the newest picture. It is valid until the next call.
	Next(ctx context.Context) (*image.Gray, error)
	Close() error
}
