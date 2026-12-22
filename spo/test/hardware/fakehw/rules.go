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
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// The refusals of a real tool and a real app. They were read in cardano-hw-cli 1.20.0
// (determineSigningMode and validateWitnessing) and observed with the Ledger app 8.0.11
// in the Speculos emulator (test/hardware runs its Ledger tests against both). They are
// written here from the tool's rules and not with the product's own reading of a body
// (custody.BodyKeys), so that the product is not checked against itself.

func fail(msg string) {
	fmt.Fprintln(os.Stderr, "Error:", msg)
	os.Exit(1)
}

// denied is how the tool passes on an answer of the device's app.
func denied(status string) {
	fail("The requested operation failed. Check that your Ledger device is connected, unlocked and with Cardano app running.\nDetails: DeviceStatusError: " + status)
}

// kind is what a signing file is for: the tool decides by the derivation path.
func kind(path string) string {
	part := strings.Split(path, "/")
	switch part[0] {
	case "1853H":
		return "pool cold"
	case "1854H":
		return "multisig"
	case "1855H":
		return "mint"
	case "1852H":
		if len(part) == 5 {
			return map[string]string{"2": "stake", "3": "DRep", "4": "committee cold", "5": "committee hot"}[part[3]]
		}
	}
	return "payment"
}

var tooMany = map[string]string{
	"payment": "Too many payment signing files", "stake": "Too many stake signing files", "DRep": "Too many DRep key signing files",
	"committee cold": "Too many committee cold key signing files", "committee hot": "Too many committee hot key signing files",
	"pool cold": "Too many pool cold key signing files", "mint": "Too many mint signing files", "multisig": "Too many multisig signing files",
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
	count := map[string]int{}
	mine := map[string]bool{}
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
			k = "payment"
		}
		count[k]++
		_, pub := keyOf(f)
		h := cose.Blake2b224(pub)
		mine[hex.EncodeToString(h[:])] = true
	}
	refuse := func(kinds ...string) {
		for _, k := range kinds {
			if count[k] > 0 {
				fail(tooMany[k])
			}
		}
	}
	needs := map[string]bool{} // the kinds of key the body has a use for
	allMine, allScript := true, true
	credential := func(c string) {
		h, isKey := strings.CutPrefix(c, "key:")
		allMine = allMine && isKey && mine[h]
		allScript = allScript && !isKey
	}
	for _, c := range view.Certificates {
		if reg := c.PoolReg; reg != nil {
			// The operator signs with the cold key and may pay; an owner signs alone.
			if mine[hex.EncodeToString(reg.Operator[:])] || count["payment"] > 0 {
				if cfg.Vendor == "Trezor" {
					fail("Trezor does not support signing pool registration certificate as operator")
				}
				refuse("stake", "DRep", "committee cold", "committee hot", "mint", "multisig")
				if count["pool cold"] == 0 {
					fail("Missing pool cold key signing file")
				}
				return
			}
			if count["stake"] == 0 {
				fail("Missing staking signing file")
			}
			if count["stake"] > 1 {
				fail(tooMany["stake"])
			}
			refuse("DRep", "committee cold", "committee hot", "pool cold", "mint", "multisig")
			return
		}
		switch c.Kind {
		case party.CertPoolRetirement:
			needs["pool cold"] = true
			if !mine[hex.EncodeToString(c.Pool[:])] {
				fail("Missing signing file for certificate")
			}
			continue
		case party.CertDRepRegistration, party.CertDRepDeregistration, party.CertDRepUpdate:
			needs["DRep"] = true
		case party.CertCommitteeAuthorize, party.CertCommitteeResign:
			needs["committee cold"] = true
		case party.CertStakeVoteDelegation, party.CertStakeRegDelegation, party.CertVoteRegDelegation, party.CertStakeVoteRegDeleg:
			fail("Transaction contains a certificate type that is not supported by HW wallets (see CIP-21)")
		}
		credential(c.Credential)
	}
	for _, w := range view.Withdrawals {
		_, raw, err := chain.Bech32Decode(w.Account)
		if err != nil {
			fail("Invalid address")
		}
		if raw[0]&0x10 != 0 {
			credential("script")
		} else {
			credential("key:" + hex.EncodeToString(raw[1:]))
		}
	}
	for _, vote := range view.Votes {
		who, h, _ := strings.Cut(vote.Voter, ":")
		switch who {
		case "pool":
			needs["pool cold"] = true
		case "drep-key":
			needs["DRep"] = true
		case "committee-key":
			needs["committee hot"] = true
		default:
			credential("script")
			continue
		}
		credential("key:" + h)
	}
	if count["multisig"] > 0 && allScript {
		refuse("payment", "stake", "DRep", "committee cold", "committee hot", "pool cold")
		return
	}
	if count["multisig"] > 0 || !allMine {
		if !unrestricted {
			fail("This transaction can only be signed in unrestricted signing mode (e.g. it contains required signers). Re-run with --allow-unrestricted-mode to permit it.")
		}
		if cfg.Vendor != "Ledger" {
			fail("This transaction requires unrestricted signing mode, but the connected device or app version does not support it (requires Ledger app v8 or newer with expert mode enabled).")
		}
		if cfg.Expert == "off" {
			denied("Action denied by Ledger's security policy (0x6e10)")
		}
		return
	}
	for _, k := range []string{"DRep", "committee cold", "committee hot", "pool cold"} {
		if !needs[k] {
			refuse(k)
		}
	}
	if len(view.Mint) == 0 {
		refuse("mint")
	}
}
