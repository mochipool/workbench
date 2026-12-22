//go:build linux || darwin

// Package nodekeys is `spo node-keys`, the block producer's start-up helper (ADR
// 0011 decision 2 and its amendment "One binary"): it decrypts the three files
// that `spo node export` delivered (age ciphertext) into a ramfs directory for
// cardano-node, mode 0400, and does nothing else. It holds the producer's age
// identity only in memory, read from the systemd credential
// spo-node-age-identity.
//
// It is the only package that imports the writer of a signing key in clear
// (adapters/nodefiles), and nothing it imports can open a workspace: no store,
// no slot code, no factor source, no command tree. It is not a command of the
// command tree. The first statement of main calls Main, before the process has
// done anything else, and main exits with its code. internal/archtest holds all
// of this.
//
//	spo node-keys deliver --from DIR --to DIR
package nodekeys

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/mochipool/workbench/spo/internal/adapters/native/hotkeys"
	"github.com/mochipool/workbench/spo/internal/adapters/nodefiles"
	"github.com/mochipool/workbench/spo/internal/platform/secret"
)

// Command is the word that selects the helper. It counts only as the first
// argument of the process: after any flag it is a word for the command tree,
// which has no writer.
const Command = "node-keys"

const usage = `usage: spo node-keys deliver --from DIR --to DIR

Decrypts kes.skey.age, vrf.skey.age and node.cert.age from DIR (the output of
"spo node export") into kes.skey, vrf.skey and node.cert in --to, mode 0400, owned
by the user this runs as (never root). --to must be an existing private
directory on a ramfs mount. The age identity is read from the systemd credential
spo-node-age-identity in $CREDENTIALS_DIRECTORY (LoadCredentialEncrypted=).`

// Main runs the helper when args, the arguments of the process, name it, and
// returns its exit code; mine is false, and nothing was done, when they do not.
//
// The helper takes one value from the environment, the directory of its
// credential. The rest is dropped before anything runs, so that no code of this
// process can be steered by it.
//
// spec: SPO-Xcustody-INV-621, SPO-Xcustody-SEC-622
func Main(args []string) (code int, mine bool) {
	if len(args) == 0 || args[0] != Command {
		return 0, false
	}
	creds := os.Getenv("CREDENTIALS_DIRECTORY")
	os.Clearenv()
	return run(args[1:], creds), true
}

func run(args []string, creds string) int {
	if len(args) == 0 || args[0] != "deliver" {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	var from, to string
	rest := args[1:]
	for len(rest) > 0 {
		if len(rest) < 2 || (rest[0] != "--from" && rest[0] != "--to") {
			fmt.Fprintln(os.Stderr, usage)
			return 2
		}
		if rest[0] == "--from" {
			from = rest[1]
		} else {
			to = rest[1]
		}
		rest = rest[2:]
	}
	if from == "" || to == "" {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if err := secret.HardenProcess(); err != nil {
		fmt.Fprintln(os.Stderr, "spo node-keys: cannot harden the process:", err)
		return 1
	}
	if err := secret.Init(); err != nil {
		fmt.Fprintln(os.Stderr, "spo node-keys:", err)
		return 1
	}
	defer secret.Purge()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	paths, err := nodefiles.Writer{}.Deliver(ctx, nodefiles.DeliverConfig{
		From: from, To: to, CredentialsDir: creds, Derive: hotkeys.Deriver{},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "spo node-keys:", err)
		return 1
	}
	for _, p := range paths {
		fmt.Println(p)
	}
	return 0
}
