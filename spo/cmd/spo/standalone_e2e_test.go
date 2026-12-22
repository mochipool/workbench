package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/adapters/config"
	"github.com/mochipool/workbench/spo/internal/adapters/toolchain"
)

// standaloneBinary is spo built from this directory, or SPO_PROCS_BIN: a released
// file, for example.
func standaloneBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("SPO_PROCS_BIN"); p != "" {
		return p
	}
	if testing.Short() {
		t.Skip("builds the binary")
	}
	p := filepath.Join(t.TempDir(), "spo")
	if out, err := osexec.Command("go", "build", "-o", p, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return p
}

// The binary alone, with an environment that holds nothing but a directory for
// temporary files: no tool manifest, no genesis file, no HOME, no PATH. On every
// network a workspace can name it makes a workspace, builds, signs and queues a
// payment, and the slot at which the payment ends is one of that network.
//
// spec: SPO-Xrelease-IN-640, SPO-Xrelease-IN-642, SPO-Xrelease-OUT-643
func TestTheBinaryAloneBuildsATransactionOnEveryNetwork(t *testing.T) {
	bin := standaloneBinary(t)
	tmp := t.TempDir()
	run := func(dir string, args ...string) (string, error) {
		pf, _ := fdIn(t, testPass+"\n")
		defer pf.Close()
		rr, rf, err := os.Pipe() // the recovery key fits its buffer and is not used
		if err != nil {
			t.Fatal(err)
		}
		defer rr.Close()
		defer rf.Close()
		cmd := osexec.Command(bin, append([]string{"-C", dir, "--passphrase-fd", "3"}, args...)...)
		cmd.Env, cmd.Dir, cmd.ExtraFiles = []string{"TMPDIR=" + tmp}, tmp, []*os.File{pf, rf}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// when the first Shelley slot of each network was
	first := map[string]struct {
		slot uint64
		at   int64
	}{"mainnet": {4492800, 1596059091}, "preprod": {86400, 1655769600}, "preview": {0, 1666656000}}
	for _, n := range config.Networks() {
		t.Run(n, func(t *testing.T) {
			dir := filepath.Join(tmp, n)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if out, err := run(dir, "init", "--network", n, "--recovery-key-fd", "4", "--yes"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			out, err := run(dir, "wallet", "new", walletName)
			hrp := map[bool]string{true: "addr", false: "addr_test"}[n == "mainnet"]
			addr := regexp.MustCompile(`\b` + hrp + `1[0-9a-z]{50,}`).FindString(out)
			if addr == "" {
				t.Fatalf("no address: %v\n%s", err, out)
			}
			transfer := filepath.Join(dir, "offlineTransfer.json")
			writeTransferFile(t, transfer, addr)
			if out, err = run(dir, "wallet", "send", walletName, addr, "15000000", "--yes"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			if strings.Contains(out, "warning: the genesis file") {
				t.Errorf("a warning about a file nobody gave:\n%s", out)
			}
			raw, err := os.ReadFile(transfer)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				Transactions []struct {
					TxJSON struct {
						CborHex string `json:"cborHex"`
					} `json:"txJSON"`
				} `json:"transactions"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Transactions) != 1 {
				t.Fatalf("transactions: %d (%v)", len(doc.Transactions), err)
			}
			txb, _ := hex.DecodeString(doc.Transactions[0].TxJSON.CborHex)
			var tx []cbor.RawMessage
			var body map[uint64]cbor.RawMessage
			var ttl uint64
			if err := errors.Join(cbor.Unmarshal(txb, &tx), cbor.Unmarshal(tx[0], &body), cbor.Unmarshal(body[3], &ttl)); err != nil {
				t.Fatal(err)
			}
			if id := blake2b.Sum256(tx[0]); !strings.Contains(out, hex.EncodeToString(id[:])) {
				t.Error("the printed id is not that of the queued transaction")
			}
			now := first[n].slot + uint64(time.Now().Unix()-first[n].at)
			if ttl <= now || ttl > now+7*86400 {
				t.Errorf("the payment ends at slot %d, and the network is at %d", ttl, now)
			}
		})
	}
	// what needs a program of its own names it and where to say so
	out, err := run(filepath.Join(tmp, "preview"), "capabilities")
	if err != nil || !regexp.MustCompile(`hardware-wallet\s+no: .*cardano-hw-cli.*SPO_TOOLCHAIN`).MatchString(out) {
		t.Errorf("%v\n%s", err, out)
	}
	out, err = run(tmp, "toolchain", "check")
	if err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	mustHave(t, out, "cardano-hw-cli", "fido2-token", "fido2-cred", "fido2-assert", "gpg")
	if strings.Contains(out, "cardano-cli ") || strings.Contains(out, "cardano-node") {
		t.Errorf("a tool that spo does not run is asked for:\n%s", out)
	}
}

// A genesis file with other values than the network's own is used, and said to be
// another network's, once.
//
// spec: SPO-Xrelease-PRE-641
func TestAPrivateGenesisFileIsReported(t *testing.T) {
	dir := copyWorkspace(t)
	_, addr := importWallet(t, dir)
	writeTransferFile(t, filepath.Join(dir, "offlineTransfer.json"), addr)
	p := filepath.Join(t.TempDir(), "private.json")
	if err := os.WriteFile(p, []byte(strings.ReplaceAll(previewGenesis, `"networkMagic":2`, `"networkMagic":42`)), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := withPass(t, dir, testPass, "wallet", "send", walletName, addr, "15000000", "--yes", "--shelley-genesis", p)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Count(out, "is not the one of preview: networkMagic is 42, not 2.") != 1 {
		t.Errorf("the difference is not said once:\n%s", out)
	}
	out, err = withPass(t, dir, testPass, "wallet", "send", walletName, addr, "15000000", "--yes", "--shelley-genesis", writeGenesis(t))
	if err != nil || strings.Contains(out, "is not the one of") {
		t.Errorf("the network's own values are reported: %v\n%s", err, out)
	}
}

// A manifest that is named and cannot be read is a failure of toolchain check, not
// the absence of one.
//
// spec: SPO-Xrelease-OUT-643
func TestToolchainCheckTellsAnAbsentManifestFromABadOne(t *testing.T) {
	check := func(named string) (string, error) {
		t.Setenv(toolchain.EnvVar, named)
		var out bytes.Buffer
		deps, err := buildDeps(&out, &out, &fakeTerm{out: &out})
		if err != nil {
			return "", err
		}
		root := buildRoot(deps)
		root.SetArgs([]string{"toolchain", "check"})
		err = root.ExecuteContext(context.Background())
		return out.String(), err
	}
	if out, err := check(""); err != nil || !strings.Contains(out, "No tool manifest is named") {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err := check(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Errorf("a manifest that is not there passed:\n%s", out)
	}
}
