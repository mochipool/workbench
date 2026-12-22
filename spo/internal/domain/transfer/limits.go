package transfer

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// The bounds of a transfer file. It comes back from another machine, so what is in
// it is counted before anything is decoded. They are far above what the upstream
// scripts can write (an attachment there is bounded by the argument size of the
// kernel, about 96 KiB) and above every list that a chain provider's answer is
// allowed to have here.
const (
	// MaxFileBytes bounds the whole file.
	MaxFileBytes = 64 << 20
	// MaxDepth bounds the nesting of objects and arrays. The snapshot of an output
	// can carry somebody's inline datum, which nests as deep as its author likes.
	MaxDepth = 1000
	// maxSections bounds the keys of the document, and maxKeyBytes each of them as
	// it is written.
	maxSections = 64
	maxKeyBytes = 256
)

// ErrOverLimit: the file is larger than the bounds above.
var ErrOverLimit = errors.New("the offline transfer file is over a limit")

// bound is how many entries a section has at most, and how large one of them is.
type bound struct{ entries, bytes int }

// boundOf gives the bounds of a section. The whole snapshot of one address is one
// entry, so that one is bounded by the file alone.
func boundOf(section string) bound {
	switch section {
	case "transactions":
		return bound{1000, 1 << 20}
	case "files":
		return bound{256, 2 << 20} // 1.5 MiB of content, as base64
	case "address":
		return bound{10_000, MaxFileBytes}
	case "drep":
		return bound{10_000, 1 << 20}
	case "history":
		return bound{100_000, 1 << 20}
	}
	return bound{10_000, 4 << 20}
}

func sizeWord(n int) string {
	if n >= 1<<20 && n%(1<<20) == 0 {
		return strconv.Itoa(n>>20) + " MiB"
	}
	return strconv.Itoa(n) + " bytes"
}

// CheckSize refuses a file by its size alone, before it is read.
//
// spec: SPO-Xparty-SEC-585
func CheckSize(n int64) error {
	if n > MaxFileBytes {
		return fmt.Errorf("%w: it has %d bytes, the limit is %s", ErrOverLimit, n, sizeWord(MaxFileBytes))
	}
	return nil
}

// CheckLimits counts what is in the document: its size, how deep it nests, the
// entries of each section and the size of each entry. It goes over the bytes once
// and copies none of them but the names of the sections, so an oversized file costs
// nothing. It does not judge whether the document is JSON; the parser does.
//
// spec: SPO-Xparty-SEC-585
func CheckLimits(raw []byte) error {
	if err := CheckSize(int64(len(raw))); err != nil {
		return err
	}
	return check(raw, MaxDepth, boundOf)
}

func check(raw []byte, maxDepth int, boundOf func(section string) bound) error {
	var (
		depth, sections int
		section         string
		lim             bound
		n, start        int // entries of the section so far, and where the current one starts
		some            bool
		keyAt           = -1 // where the last string at depth 1 is
		keyEnd          int
	)
	// endEntry closes the entry that ends before i.
	endEntry := func(i int) error {
		if !some {
			return nil
		}
		n++
		some = false
		if n > lim.entries {
			return fmt.Errorf("%w: %q has more than %d entries", ErrOverLimit, section, lim.entries)
		}
		if i-start > lim.bytes {
			return fmt.Errorf("%w: entry %d of %q has %d bytes, the limit is %s", ErrOverLimit, n, section, i-start, sizeWord(lim.bytes))
		}
		return nil
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '"':
			at := i
			for i++; i < len(raw) && raw[i] != '"'; i++ {
				if raw[i] == '\\' {
					i++
				}
			}
			if depth == 1 {
				keyAt, keyEnd = at, min(i+1, len(raw))
			}
			if depth == 2 {
				some = true
			}
		case ':':
			if depth != 1 {
				continue
			}
			if sections++; sections > maxSections {
				return fmt.Errorf("%w: more than %d sections", ErrOverLimit, maxSections)
			}
			section = ""
			if keyAt >= 0 {
				if keyEnd-keyAt > maxKeyBytes {
					return fmt.Errorf("%w: the name of a section is longer than %d bytes", ErrOverLimit, maxKeyBytes)
				}
				_ = json.Unmarshal(raw[keyAt:keyEnd], &section) // an escaped name is the same name
			}
			lim, keyAt = boundOf(section), -1
		case '{', '[':
			if depth == 2 {
				some = true
			}
			if depth++; depth > maxDepth {
				return fmt.Errorf("%w: %q nests deeper than %d", ErrOverLimit, section, maxDepth)
			}
			if depth == 2 {
				n, start, some = 0, i+1, false
			}
		case '}', ']':
			if depth == 2 {
				if err := endEntry(i); err != nil {
					return err
				}
			}
			if depth--; depth <= 0 {
				return nil // what follows the document is for the parser to refuse
			}
		case ',':
			if depth == 2 {
				if err := endEntry(i); err != nil {
					return err
				}
				start = i + 1
			}
		default:
			if depth == 2 {
				some = true
			}
		}
	}
	return nil
}
