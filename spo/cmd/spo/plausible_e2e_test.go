package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/cli"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
)

// The composition holds the source it wires to the bounds of the protocol
// parameters: a transfer file whose fixed fee is 4000 ADA is refused when the
// parameters are read, before any use case computes with them, and the same file
// with the network's own value is read.
//
// spec: SPO-Xchain-PRE-990
func TestTheWiredParametersReaderRefusesAnAbsurdFee(t *testing.T) {
	file := filepath.Join(t.TempDir(), cli.TransferFileName)
	poolSnapshot(t, file)
	good, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	read := func() error {
		env, err := wire(nil, cli.WireOptions{Mode: cli.ModeOffline, Config: cli.WorkspaceConfig{Network: "preview"}, TransferFile: file})
		if err != nil {
			t.Fatal(err)
		}
		_, err = env.Params.ProtocolParameters(context.Background())
		return err
	}
	if err := read(); err != nil {
		t.Fatalf("the parameters of preview: %v", err)
	}
	bad := strings.Replace(string(good), `"txFeeFixed": 155381`, `"txFeeFixed": 4000000000`, 1)
	if bad == string(good) {
		t.Fatal("the transfer file has no txFeeFixed of 155381")
	}
	if err := os.WriteFile(file, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := read(); !errors.Is(err, chain.ErrImplausibleParameters) || !strings.Contains(err.Error(), "4000000000") {
		t.Fatalf("an absurd fee: %v", err)
	}
}
