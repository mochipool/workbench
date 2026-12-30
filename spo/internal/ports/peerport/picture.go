package peerport

import (
	"context"
	"errors"
	"image"
)

// A link card as a picture: what is printed on it, the drawing and the reading of it,
// and the camera that sees one (SPO-Xpeerlink-OUT-210). The picture carries the text of
// a card and decides nothing: what was read is checked like a card file.

// ErrNoCardSeen: there is no readable card in the picture.
var ErrNoCardSeen = errors.New("no card was found in the picture")

// CardFace is what a picture of a card shows. Name, Title and For are texts of the
// card's maker, for a person to look at; nothing reads them back.
type CardFace struct {
	Kind  string   // "OPERATOR CARD"
	Name  string   // who it is of
	Title string   // a line under the name, "" for none
	Lines []string // what to do with it and until when, a short line each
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
