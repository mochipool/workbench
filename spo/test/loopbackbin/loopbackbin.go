// Package loopbackbin builds the program for the tests that run it as a process
// of its own on one machine, with one variable set otherwise: its fetcher of
// pool metadata is the one of the operator's own host.
//
// The program reads pool metadata over https from a public address only
// (SPO-Xhosts-SEC-994, SPO-Xhosts-SEC-996), through no proxy, and one machine
// has no such address to publish a document at. The file is added to the build
// by `go build -overlay`: no source file of the program knows of it, no build of
// a release holds it, and TestTheWiredFetchersRefusePlainHTTP of cmd/spo holds
// what the program wires. It does for a separate process what loopbackFetches
// of cmd/spo does for the tests of one process.
package loopbackbin

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// fetcher is the one file the binary has more than the program.
const fetcher = `package main

import (
	"github.com/mochipool/workbench/spo/internal/adapters/httpfetch"
	"github.com/mochipool/workbench/spo/internal/domain/pool"
)

// Added by spo/test/loopbackbin to the binary that tests run as a process of
// its own, and to no other build.
func init() {
	metadataFetcher = httpfetch.Fetcher{Limit: pool.MaxMetadataBytes, OperatorHost: true}
}
`

// GoBuild is the `go` command line that builds the program of cmdDir (the
// directory of cmd/spo) into bin with the file above added to the package, to
// be run in dir. scratch is a directory of the caller's for the two files the
// build reads. The caller, a test, runs it: os/exec stays out of this package
// (internal/archtest, TestConfinedImports).
func GoBuild(cmdDir, scratch, bin string) (args []string, dir string, err error) {
	if dir, err = filepath.Abs(cmdDir); err != nil {
		return nil, "", err
	}
	src, overlay := filepath.Join(scratch, "loopback_fetcher.go"), filepath.Join(scratch, "overlay.json")
	doc, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(dir, "zz_loopback_fetcher.go"): src}})
	if err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(src, []byte(fetcher), 0o600); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(overlay, doc, 0o600); err != nil {
		return nil, "", err
	}
	return []string{"build", "-overlay", overlay, "-o", bin, "."}, dir, nil
}
