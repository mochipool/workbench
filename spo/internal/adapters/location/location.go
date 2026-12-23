//go:build linux || darwin

// Package location is where a workspace's sealed state is, as far as this computer
// has it: what a location's text says, the sealed file and the directory it lives
// in, this computer's record of the newest state it saw, and the private directory a
// command works in. The adapter of a bucket is objstate; which of them a command gets
// is the composition root's to choose (ADR 0016 decision 6).
package location

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Location is a parsed location.
type Location struct {
	Dir            string // absolute; "" for a bucket
	Bucket, Prefix string
}

// Parse reads a location; base is the directory a relative one is against.
func Parse(text, base string) (Location, error) {
	const usage = "a location is s3://bucket/prefix or a directory of this computer"
	if text == "" {
		return Location{}, errors.New("the location is empty: " + usage)
	}
	if rest, ok := strings.CutPrefix(text, "s3://"); ok {
		bucket, prefix, _ := strings.Cut(rest, "/")
		prefix = strings.Trim(prefix, "/")
		if bucket == "" {
			return Location{}, errors.New("the location names no bucket: " + usage)
		}
		for _, part := range strings.Split(prefix, "/") {
			if prefix != "" && (part == "" || part == "." || part == "..") {
				return Location{}, errors.New("the prefix has an empty, \".\" or \"..\" component")
			}
		}
		return Location{Bucket: bucket, Prefix: prefix}, nil
	}
	if strings.Contains(text, "://") {
		return Location{}, errors.New(usage)
	}
	if !filepath.IsAbs(text) {
		text = filepath.Join(base, text)
	}
	abs, err := filepath.Abs(text)
	if err != nil {
		return Location{}, err
	}
	return Location{Dir: abs}, nil
}

func (l Location) String() string {
	switch {
	case l.Dir != "":
		return l.Dir
	case l.Prefix == "":
		return "s3://" + l.Bucket
	}
	return "s3://" + l.Bucket + "/" + l.Prefix
}

// SameDirectory reports whether two paths are one directory.
func SameDirectory(a, b string) bool {
	if a == b {
		return true
	}
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}
