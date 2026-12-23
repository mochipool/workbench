package config

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// The answer of getattrlist(2) for ATTR_CMN_EXTENDED_SECURITY, which is how
// macOS tells whether a file has an access control list: a length, then a
// reference (an offset from the reference itself, and a length) to a
// kauth_filesec, which is a magic number, two identifiers of 16 bytes and the
// list, whose first word is its number of entries.
const (
	filesecMagic   = 0x012cc16d // KAUTH_FILESEC_MAGIC
	filesecNoList  = 0xffffffff // KAUTH_FILESEC_NOACL as an entry count
	filesecEntries = 4 + 16 + 16
	// maxListEntries is KAUTH_ACL_MAX_ENTRIES: a larger count is not a list.
	maxListEntries = 128
)

// accessListEntries reads that answer and returns the number of entries of the
// access control list, 0 for a file that has none. Anything that is not exactly
// the form above is an error, and the caller trusts such a file with nothing:
// the check must never take an answer it does not understand for "no list".
func accessListEntries(buf []byte) (int, error) {
	if len(buf) < 12 {
		return 0, errors.New("the answer is shorter than its header")
	}
	total := binary.LittleEndian.Uint32(buf[0:4])
	if total < 12 || uint64(total) > uint64(len(buf)) {
		return 0, fmt.Errorf("the answer says it is %d bytes long, of %d read", total, len(buf))
	}
	offset := int32(binary.LittleEndian.Uint32(buf[4:8]))
	length := binary.LittleEndian.Uint32(buf[8:12])
	if length == 0 {
		return 0, nil // no list: the reference is empty
	}
	start := int64(4) + int64(offset)
	end := start + int64(length)
	if offset < 8 || end > int64(total) {
		return 0, fmt.Errorf("the reference (offset %d, length %d) points outside the answer of %d bytes", offset, length, total)
	}
	sec := buf[start:end]
	if len(sec) < filesecEntries+8 {
		return 0, fmt.Errorf("the security record is %d bytes long, shorter than its header", len(sec))
	}
	if m := binary.LittleEndian.Uint32(sec[0:4]); m != filesecMagic {
		return 0, fmt.Errorf("the security record starts with %#x, not with its magic number", m)
	}
	n := binary.LittleEndian.Uint32(sec[filesecEntries : filesecEntries+4])
	switch {
	case n == filesecNoList:
		return 0, nil
	case n > maxListEntries:
		return 0, fmt.Errorf("the list says it has %d entries", n)
	}
	return int(n), nil
}
