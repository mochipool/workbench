package transfer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Witness files travel in the transfer file as attachments, as upstream's
// `01_workOffline attach` and the offers of 05c and 05d store them
// (SPO-Ptransfer-OUT-017, SPO-Ptransfer-OUT-018): the content of the file, under
// its name. So an upstream machine can extract, sign and attach one, and the other
// way round.

// WitnessSuffix ends the name of an attachment that is a witness file.
const WitnessSuffix = ".witness"

// MaxWitnessBytes bounds a witness file: an unsigned transaction and three small
// envelopes. A transaction has at most 16 KiB on the chain.
const MaxWitnessBytes = 1 << 20

// ErrAttachmentChanged: the attachment is not the one that was read.
var ErrAttachmentChanged = errors.New("the attached file was changed meanwhile; nothing was written, try again")

// WitnessFiles lists the attachments that are witness files by their name,
// ascending by key.
func (b *Bundle) WitnessFiles() ([]FileInfo, error) {
	files, err := b.Files()
	if err != nil {
		return nil, err
	}
	var out []FileInfo
	for _, f := range files {
		if strings.HasSuffix(f.Key, WitnessSuffix) {
			out = append(out, f)
		}
	}
	return out, nil
}

// WitnessContent decodes a witness file, within its bound.
//
// spec: SPO-Xparty-SEC-585
func (b *Bundle) WitnessContent(key string) ([]byte, error) {
	if _, err := SafeName(key); err != nil {
		return nil, err
	}
	files, err := b.root.Child("files")
	if err != nil {
		return nil, err
	}
	if raw, ok := files.Get(key); ok && len(raw) > base64.StdEncoding.EncodedLen(MaxWitnessBytes)+4096 {
		return nil, fmt.Errorf("%w: a witness file has at most %s", ErrOverLimit, sizeWord(MaxWitnessBytes))
	}
	c, err := b.FileContent(key)
	if err == nil && len(c) > MaxWitnessBytes {
		return nil, fmt.Errorf("%w: a witness file has at most %s", ErrOverLimit, sizeWord(MaxWitnessBytes))
	}
	return c, err
}

// ReplaceWitness stores the signed form of a witness file in the place of the
// request that was read, as attaching it again does.
func (b *Bundle) ReplaceWitness(key string, was, content []byte, date string) error {
	if err := b.same(key, was); err != nil {
		return err
	}
	return b.Attach(key, content, date)
}

// TakeWitness removes a witness file that was imported and records it.
func (b *Bundle) TakeWitness(key string, was []byte, date string) error {
	if err := b.same(key, was); err != nil {
		return err
	}
	files, err := b.root.Child("files")
	if err != nil {
		return err
	}
	files.Delete(key)
	b.root.Set("files", json.RawMessage(files.Compact()))
	return b.AddHistory(date, "imported witness file '"+key+"'")
}

func (b *Bundle) same(key string, was []byte) error {
	now, err := b.WitnessContent(key)
	if err != nil {
		return err
	}
	if !bytes.Equal(now, was) {
		return fmt.Errorf("%w: %q", ErrAttachmentChanged, key)
	}
	return nil
}
