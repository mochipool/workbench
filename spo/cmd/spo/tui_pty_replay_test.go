//go:build linux

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestVTReplayFile replays bytes a pty test saved (SPO_PTY_CAPTURE, see
// keepBytes) through the emulator and prints the screen, to find where it parts
// from what the renderer meant: SPO_VT_REPLAY names the .bytes file and
// SPO_VT_REPLAY_AT lists the offsets to print the screen at (the end if none).
// It does nothing in an ordinary run.
func TestVTReplayFile(t *testing.T) {
	path := os.Getenv("SPO_VT_REPLAY")
	if path == "" {
		t.Skip("SPO_VT_REPLAY names a captured byte stream")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rows, cols := small, narrow
	if s, err := os.ReadFile(strings.TrimSuffix(path, ".bytes") + ".size"); err == nil {
		if f := strings.Fields(string(s)); len(f) >= 3 {
			rows, _ = strconv.Atoi(f[1])
			cols, _ = strconv.Atoi(f[2])
		}
	}
	var at []int
	for _, f := range strings.Split(os.Getenv("SPO_VT_REPLAY_AT"), ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(f)); err == nil {
			at = append(at, min(n, len(raw)))
		}
	}
	if len(at) == 0 {
		at = []int{len(raw)}
	}
	for _, n := range at {
		v := newVT(rows, cols)
		v.Write(raw[:n])
		fmt.Printf("=== at %d of %d, cursor %d,%d\n%s\n", n, len(raw), v.r, v.c, v.String())
	}
}
