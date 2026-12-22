//go:build !linux && !darwin

// This file is the whole program on a platform spo-node-keys does not support, Windows
// among them. spo-node-keys keeps keys and state behind file owners, mode bits, locks
// that the kernel drops with the process and opens that follow no link. Where
// these cannot be had it refuses to start rather than run without them.
package main

import (
	"fmt"
	"os"
	"runtime"
)

func main() {
	fmt.Fprintf(os.Stderr, "spo-node-keys: %s is not supported. spo-node-keys runs on Linux and macOS (on Windows, use it inside WSL 2). It refuses to run here because it cannot check who may read and write its files.\n", runtime.GOOS)
	os.Exit(1)
}
