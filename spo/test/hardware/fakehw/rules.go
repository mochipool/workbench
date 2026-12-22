package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/domain/txview"
)

// What the real tool refuses before it signs, as READ in the source of cardano-hw-cli
// 1.20.0: determineSigningMode (crypto-providers/util.ts), validateWitnessing
// (witnessingValidation.ts) and the certificate and vote handling of the Ledger, Trezor
// and Keystone providers, in that order. Two of the refusals were also seen with the real
// Ledger app 8.0.11 in the Speculos emulator: a certificate or a vote whose key's file is
// not in the call ("unrestricted signing mode"), and unrestricted mode with expert mode
// off. The others were not observed.
//
// The rules are written from the tool's source and not with the product's own reading of a
// body (custody.BodyKeys), so that the product is not checked against itself. Left out: the
// Plutus mode (collateral and reference inputs), which spo gives to no device.

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "Error:", msg)
	os.Exit(1)
}

// denied is how the tool passes on an answer of the Ledger app.
func denied(status string) {
	fail("The requested operation failed. Check that your Ledger device is connected, unlocked and with Cardano app running.\nDetails: DeviceStatusError: " + status)
}

const (
	errUnrestricted = "This transaction can only be signed in unrestricted signing mode (e.g. it contains required signers). Re-run with --allow-unrestricted-mode to permit it."
	errNoFile       = "Missing signing file for certificate"
	errCertificate  = "Transaction contains a certificate type that is not supported by HW wallets (see CIP-21)"
)

// kind is what a signing file is for: the tool decides by the derivation path
// (classifyPath, parseFileTypeMagic).
func kind(path string) string {
	part := strings.Split(path, "/")
	n := len(part)
	if n < 3 || part[1] != "1815H" {
		return ""
	}
	switch part[0] {
	case "44H":
		if n == 3 || n == 5 && (part[3] == "0" || part[3] == "1") {
			return "payment"
		}
	case "1852H":
		if n == 3 {
			return "payment"
		}
		if n == 5 {
			return map[string]string{"0": "payment", "1": "payment", "2": "stake", "3": "DRep", "4": "committee cold", "5": "committee hot"}[part[3]]
		}
	case "1853H":
		if n == 4 && part[2] == "0H" && strings.HasSuffix(part[3], "H") {
			return "pool cold"
		}
	case "1854H":
		if n == 3 || n == 5 && (part[3] == "0" || part[3] == "2") {
			return "multisig"
		}
	case "1855H":
		if n == 3 {
			return "mint"
		}
	case "1694H":
		if n == 3 || n == 5 && part[3] == "0" {
			return "vote"
		}
	}
	return ""
}

var tooMany = map[string]string{
	"payment": "Too many payment signing files", "stake": "Too many stake signing files", "DRep": "Too many DRep key signing files",
	"committee cold": "Too many committee cold key signing files", "committee hot": "Too many committee hot key signing files",
	"pool cold": "Too many pool cold key signing files", "mint": "Too many mint signing files", "multisig": "Too many multisig signing files",
}

// signingFiles counts the files of a call by kind and knows whose keys they are.
type signingFiles struct {
	count map[string]int
	mine  map[string]bool // key hash, hex
}

func readSigningFiles(files []string) signingFiles {
	s := signingFiles{count: map[string]int{}, mine: map[string]bool{}}
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		var j struct {
			Path string `json:"path"`
		}
		if json.Unmarshal(raw, &j) != nil {
			fail("Invalid file contents of hw-signing-file")
		}
		k := kind(j.Path)
		if k == "" {
			fail("Invalid file type of hw-signing-file")
		}
		s.count[k]++
		_, pub := keyOf(f)
		h := cose.Blake2b224(pub)
		s.mine[hex.EncodeToString(h[:])] = true
	}
	return s
}

func (s signingFiles) refuse(kinds ...string) {
	for _, k := range kinds {
		if s.count[k] > 0 {
			fail(tooMany[k])
		}
	}
}

// signable ends the program with the tool's message when the body cannot be signed with
// these files.
func signable(tx []byte, files []string, unrestricted bool) {
	v := native.TxViewer{}
	body, err := v.BodyOf(tx)
	if err != nil {
		return // a synthetic body of the adapter's own tests
	}
	view, err := v.View(body)
	if err != nil {
		return
	}
	s := readSigningFiles(files)
	for _, c := range view.Certificates {
		if c.PoolReg != nil {
			poolRegistration(s, c.PoolReg)
			return
		}
	}

	// The form each credential takes: a path when its key's file is in the call, a bare
	// key hash when it is not, or a script hash. A retirement names no credential here.
	paths, hashes, scripts := 0, 0, 0
	form := func(keyHash string, script bool) {
		switch {
		case script:
			scripts++
		case s.mine[keyHash]:
			paths++
		default:
			hashes++
		}
	}
	items := map[string]bool{} // the kinds of key the body has a use for
	retires := false
	for _, c := range view.Certificates {
		switch c.Kind {
		case txview.CertPoolRetirement:
			items["pool cold"], retires = true, true
			continue
		case txview.CertDRepRegistration, txview.CertDRepDeregistration, txview.CertDRepUpdate:
			items["DRep"] = true
		case txview.CertCommitteeAuthorize, txview.CertCommitteeResign:
			items["committee cold"] = true
		}
		h, isKey := strings.CutPrefix(c.Credential, "key:")
		form(h, !isKey)
	}
	for _, w := range view.Withdrawals {
		_, raw, err := chain.Bech32Decode(w.Account)
		if err != nil || len(raw) != 29 {
			fail("Invalid address")
		}
		form(hex.EncodeToString(raw[1:]), raw[0]&0x10 != 0)
	}
	for _, vote := range view.Votes {
		who, h, _ := strings.Cut(vote.Voter, ":")
		if k, isKey := map[string]string{"pool": "pool cold", "drep-key": "DRep", "committee-key": "committee hot"}[who]; isKey {
			items[k] = true
			form(h, false)
		} else {
			form("", true)
		}
	}

	multisig := s.count["multisig"] > 0
	free := hashes+scripts > 0
	if multisig {
		free = hashes+paths > 0 || retires
	}
	switch {
	case free:
		if !unrestricted {
			fail(errUnrestricted)
		}
		if cfg.Vendor != "Ledger" {
			fail("This transaction requires unrestricted signing mode, but the connected device or app version does not support it (requires Ledger app v8 or newer with expert mode enabled).")
		}
	case multisig:
		s.refuse("payment", "stake", "DRep", "committee cold", "committee hot", "pool cold")
		if len(view.Mint) == 0 {
			s.refuse("mint")
		}
	default:
		for _, k := range []string{"DRep", "committee cold", "committee hot", "pool cold"} {
			if !items[k] {
				s.refuse(k)
			}
		}
		if len(view.Mint) == 0 {
			s.refuse("mint")
		}
	}

	// What the vendor's part of the tool refuses while it prepares the request. Keystone
	// gets the transaction as it is; what its firmware then says is not known here.
	switch cfg.Vendor {
	case "Keystone":
		if multisig {
			fail("Multisig paths are currently not supported on Keystone 3 Pro. Support will be added in a future version.")
		}
	case "Trezor":
		if len(view.Votes) > 0 {
			fail("Trezor does not support voting procedures")
		}
	}
	for _, c := range view.Certificates {
		switch c.Kind {
		case txview.CertStakeVoteDelegation, txview.CertStakeRegDelegation, txview.CertVoteRegDelegation, txview.CertStakeVoteRegDeleg:
			if cfg.Vendor != "Keystone" {
				fail(errCertificate)
			}
		case txview.CertPoolRetirement:
			if cfg.Vendor == "Trezor" {
				fail(errCertificate)
			}
			if cfg.Vendor == "Ledger" && !s.mine[hex.EncodeToString(c.Pool[:])] {
				fail(errNoFile)
			}
		case txview.CertDRepRegistration, txview.CertDRepDeregistration, txview.CertDRepUpdate, txview.CertCommitteeAuthorize, txview.CertCommitteeResign:
			if cfg.Vendor == "Trezor" {
				fail(errCertificate)
			}
		}
	}
	if free && cfg.Expert == "off" {
		denied("Action denied by Ledger's security policy (0x6e10)")
	}
}

// poolRegistration: the operator signs with the cold key and may pay with a payment key; an
// owner signs with one stake key and nothing else. A payment file with no cold key file is
// taken for the operator's and refused.
func poolRegistration(s signingFiles, reg *txview.ViewPoolRegistration) {
	if s.mine[hex.EncodeToString(reg.Operator[:])] || s.count["payment"] > 0 {
		s.refuse("stake", "DRep", "committee cold", "committee hot")
		if s.count["pool cold"] == 0 {
			fail("Missing pool cold key signing file")
		}
		if s.count["pool cold"] > 1 {
			fail(tooMany["pool cold"])
		}
		s.refuse("mint", "multisig")
		if cfg.Vendor == "Trezor" {
			fail("Trezor does not support signing pool registration certificate as operator")
		}
		return
	}
	if s.count["stake"] == 0 {
		fail("Missing staking signing file")
	}
	if s.count["stake"] > 1 {
		fail(tooMany["stake"])
	}
	s.refuse("DRep", "committee cold", "committee hot", "pool cold", "mint", "multisig")
	owners := 0
	for _, o := range reg.Owners {
		if s.mine[hex.EncodeToString(o[:])] {
			owners++
		}
	}
	if owners == 0 && cfg.Vendor != "Keystone" {
		fail(errNoFile)
	}
}
