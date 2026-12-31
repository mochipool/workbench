package workflow

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/mochipool/workbench/spo/internal/platform/uidesk"
	"github.com/mochipool/workbench/spo/internal/platform/uihint"
)

// ---- the questions -----------------------------------------------------------

func text(id, label, help string, check func(string) error) Input {
	return Input{ID: id, Label: label, Help: help, Check: check}
}

func optional(i Input) Input { i.Optional = true; return i }

func named(id, label, class, help string) Input {
	return Input{ID: id, Label: label, Class: class, Help: help, Check: checkName}
}

func with(i Input, def string) Input {
	i.Default = func(Values, Facts) string { return def }
	return i
}

func file(id, label, kind, help string) Input {
	return Input{ID: id, Label: label, Path: kind, Help: help}
}

// theOnly offers the one name that holds what, when there is just one.
func theOnly(i Input, what string) Input {
	i.Default = func(_ Values, f Facts) string {
		one := ""
		for name, held := range f.Held {
			if slices.Contains(held, what) {
				if one != "" {
					return ""
				}
				one = name
			}
		}
		return one
	}
	return i
}

var (
	askPool    = theOnly(named("pool", "Pool", uihint.ClassPool, "The name of the pool in this workspace."), Pool)
	askNewPool = named("pool", "Pool name", uihint.ClassPool, "A short name for the pool in this workspace, for example mypool. The name of a pool you began to set up goes on with it.")
	askWallet  = theOnly(named("wallet", "Wallet", uihint.ClassWallet, "The wallet that pays."), StakeKey)
	askOwner   = theOnly(named("wallet", "Wallet", uihint.ClassWallet, "The wallet that owns the pool, holds the pledge, gets the rewards and pays. A new name makes a new wallet."), StakeKey)

	askPledge = text("pledge", "Pledge (ada)", "What the owner promises to keep in the wallet.", checkAda)
	askCost   = with(text("cost", "Fixed cost (ada)", "What the pool takes from each epoch's rewards first.", checkAda), "170")
	askMargin = with(text("margin", "Margin (%)", "The share of the rest the pool takes, in percent.", checkPercent), "5")
	askRelay  = text("relay", "Relay", "HOST:PORT of your relay, for example relay.example.com:3001. Several: with commas.", checkRelays)
	askTicker = text("ticker", "Ticker", "3 to 5 letters or digits, as wallets show it.", checkTicker)
	askTitle  = text("title", "Full name", "The pool's name as wallets show it.", atMost(50))
	askAbout  = text("about", "Description", "One or two sentences.", atMost(255))
	askHome   = text("home", "Homepage", "https://...", checkURL(64))
	askMeta   = text("metaurl", "Metadata URL", "Where you will put the metadata file, a short https address (128 characters at most).", checkURL(128))
)

// ---- the constraints ---------------------------------------------------------

func say(format string, a ...any) error { return fmt.Errorf(format, a...) }

func hasPool(v Values, f Facts) error {
	if !f.Has(v["pool"], Pool) {
		return say("there is no pool %q in this workspace: set one up first (Set up a pool)", v["pool"])
	}
	return nil
}

func hasColdKey(v Values, f Facts) error {
	if !f.Has(v["pool"], ColdKey) {
		return say("the cold key of %s is not in this workspace, and this step signs with it: do it on the computer that holds the key", v["pool"])
	}
	return nil
}

func hasSettings(v Values, f Facts) error {
	if !f.Has(v["pool"], Settings) {
		return say("the settings of %s are not in this workspace yet", v["pool"])
	}
	return nil
}

func hasPoolCert(v Values, f Facts) error {
	if !f.Has(v["pool"], PoolCert) {
		return say("%s has no pool certificate yet", v["pool"])
	}
	return nil
}

func hasCertificate(v Values, f Facts) error {
	if !f.Has(v["pool"], Certificate) {
		return say("%s has no operational certificate yet: renew its keys first", v["pool"])
	}
	return nil
}

func hasVRF(v Values, f Facts) error {
	if !f.Has(v["pool"], VRFKey) {
		return say("the VRF key of %s is not in this workspace", v["pool"])
	}
	return nil
}

func hasKESWaiting(v Values, f Facts) error {
	if !f.Has(v["pool"], KESWaiting) {
		return say("%s has no new KES key that waits for a certificate", v["pool"])
	}
	return nil
}

func hasWallet(v Values, f Facts) error {
	if !f.Has(v["wallet"], Wallet) {
		return say("there is no wallet %q in this workspace", v["wallet"])
	}
	return nil
}

func hasStakeKey(v Values, f Facts) error {
	if !f.Has(v["wallet"], StakeKey) {
		return say("the wallet %q has no stake key, and this needs one: choose another wallet, or a new name for a new one", v["wallet"])
	}
	return nil
}

// noHalfWallet refuses a name that is taken by a wallet without a stake key.
func noHalfWallet(v Values, f Facts) error {
	if f.Has(v["wallet"], Wallet) {
		return hasStakeKey(v, f)
	}
	return nil
}

func notRegistered(v Values, f Facts) error {
	if f.Has(v["pool"], Registered) {
		return say("%s is registered already: use Look after a pool, Change the pool's settings", v["pool"])
	}
	return nil
}

func isRegistered(v Values, f Facts) error {
	if !f.Has(v["pool"], Registered) {
		return say("%s is not registered as far as this workspace knows: register it first (Set up a pool)", v["pool"])
	}
	return nil
}

func poolIsNew(v Values, f Facts) error {
	if f.Has(v["pool"], Pool) {
		return say("this workspace already holds a pool %q: choose another name", v["pool"])
	}
	return nil
}

func online(_ Values, f Facts) error {
	if f.Mode == "offline" {
		return errors.New("this needs the chain, and the workspace is in offline mode: do it on a computer in light or online mode (spo mode set)")
	}
	return nil
}

func somethingChanges(v Values, _ Facts) error {
	if len(changes(v)) == 0 {
		return errors.New("nothing is changed yet: fill in at least one setting")
	}
	return nil
}

// ---- the tasks ---------------------------------------------------------------

func cmd(path string, args ...string) uidesk.Command {
	return uidesk.Command{Path: strings.Fields(path), Args: args}
}

func (t *Task) with(needs ...Rule) *Task {
	c := *t
	c.Needs = append(slices.Clone(t.Needs), needs...)
	return &c
}

func holds(id, what string) func(Values, Facts) bool {
	return func(v Values, f Facts) bool { return f.Has(v[id], what) }
}

func flag(name, value string) string { return "--" + name + "=" + value }

// changes are the settings an operator filled in, as the descriptor takes them.
func changes(v Values) []string {
	var out []string
	add := func(id, key string, as func(string) string) {
		if a := v["new-"+id]; a != "" {
			if as != nil {
				a = as(a)
			}
			out = append(out, key+"="+a)
		}
	}
	add("pledge", "poolPledge", lovelace)
	add("cost", "poolCost", lovelace)
	add("margin", "poolMargin", share)
	add("relay", "poolRelays", func(s string) string { return strings.Join(relays(s), ",") })
	add("ticker", "poolMetaTicker", nil)
	add("title", "poolMetaName", nil)
	add("about", "poolMetaDescription", nil)
	add("home", "poolMetaHomepage", nil)
	add("metaurl", "poolMetaUrl", nil)
	return out
}

func changed(i Input) Input {
	i.ID, i.Optional, i.Default = "new-"+i.ID, true, nil
	i.Help = "Empty: stays as it is. " + i.Help
	return i
}

var (
	oneSource  = Accept{"--single-source", "only one chain provider confirms this, and I rely on it"}
	unverified = Accept{"--allow-unverified", "a check could not be made, and I go on without it"}

	makeWallet = &Task{ID: "wallet", Title: "Make the wallet", Does: "Makes a payment key and a stake key, sealed in the workspace.",
		Needs: []Rule{noHalfWallet}, Done: holds("wallet", StakeKey),
		Command: func(v Values) uidesk.Command {
			c := cmd("wallet new", v["wallet"])
			c.Flags = []string{"--stake"}
			return c
		}}

	seeWallet = &Task{ID: "balance", Title: "Look at the wallet", Does: "Shows the address of the wallet and what is on it.",
		Needs: []Rule{hasWallet}, Command: func(v Values) uidesk.Command { return cmd("address", v["wallet"]) }}

	fundWallet = &Task{ID: "fund", Title: "Put ada in the wallet",
		Does:    "Shows the wallet's address. Send ada to it: 500 for the pool deposit, 2 for the stake deposit, a few for fees, and the pledge.",
		Needs:   []Rule{hasWallet},
		Command: seeWallet.Command,
		Then:    "Has the ada arrived in the wallet?", MaySkip: "the wallet has the ada already"}

	registerStake = &Task{ID: "stake", Title: "Register the stake key", Does: "One transaction; takes the stake deposit of 2 ada.",
		Needs: []Rule{hasStakeKey}, MaySkip: "the stake key is registered already", Accepts: []Accept{unverified},
		Command: func(v Values) uidesk.Command { return cmd("stake register", v["wallet"], v["wallet"]) }}

	makeColdKey = &Task{ID: "cold", Title: "Make the pool's cold key", Does: "The key the pool belongs to, sealed in the workspace.",
		Done: holds("pool", Pool), Command: func(v Values) uidesk.Command { return cmd("pool keys generate", v["pool"]) }}

	// delegateOwner is part of the registration: the pledge counts only when the owner's
	// stake is delegated to the pool, and both go in one transaction.
	delegateOwner = &Task{ID: "ownercert", Title: "Delegate the owner's stake to the pool", Does: "Makes the certificate that goes out with the registration. The pledge counts only with it.",
		Needs: []Rule{hasPool, hasStakeKey}, Command: func(v Values) uidesk.Command { return cmd("stake delegation-cert", v["pool"], v["wallet"]) }}

	delegateIfOwner = func() *Task {
		t := delegateOwner.with()
		t.MaySkip = "this wallet pays only and does not own the pool"
		return t
	}()

	makeVRFKey = &Task{ID: "vrf", Title: "Make the VRF key", Does: "The key that draws which blocks the pool may make.",
		Needs: []Rule{hasPool}, Done: holds("pool", VRFKey), Command: func(v Values) uidesk.Command { return cmd("pool vrf generate", v["pool"]) }}

	makeKESKey = &Task{ID: "kes", Title: "Make a new KES key", Does: "The key that signs blocks. It wears out in about 90 days.",
		Needs: []Rule{hasPool}, Done: holds("pool", KESWaiting), Command: func(v Values) uidesk.Command { return cmd("pool kes generate", v["pool"]) }}

	issueCertificate = &Task{ID: "opcert", Title: "Certify the KES key", Does: "The cold key signs that the new key may make blocks for the pool.",
		Needs: []Rule{hasColdKey, hasKESWaiting}, Done: holds("pool", Certificate), Accepts: []Accept{oneSource},
		Command: func(v Values) uidesk.Command { return cmd("pool opcert issue", v["pool"]) }}

	writeSettings = &Task{ID: "settings", Title: "Write the pool's settings", Does: "Pledge, cost, margin, relay and what wallets show of the pool.",
		Asks:  []Input{askPledge, askCost, askMargin, askRelay, askTicker, askTitle, askAbout, askHome, askMeta},
		Needs: []Rule{hasPool, hasStakeKey}, Done: holds("pool", Settings),
		Command: func(v Values) uidesk.Command {
			c := cmd("pool descriptor new", v["pool"])
			c.Flags = []string{flag("owner", v["wallet"]), flag("reward", v["wallet"]), flag("pledge", lovelace(v["pledge"])),
				flag("cost", lovelace(v["cost"])), flag("margin", share(v["margin"])), flag("meta-ticker", v["ticker"]), flag("meta-name", v["title"]),
				flag("meta-description", v["about"]), flag("meta-homepage", v["home"]), flag("meta-url", v["metaurl"])}
			for _, r := range relays(v["relay"]) {
				c.Flags = append(c.Flags, flag("relay", r))
			}
			return c
		}}

	changeSettings = &Task{ID: "change", Title: "Change the settings", Does: "Fill in only what changes.",
		Asks: []Input{changed(askPledge), changed(askCost), changed(askMargin), changed(askRelay), changed(askTicker),
			changed(askTitle), changed(askAbout), changed(askHome), changed(askMeta)},
		Needs: []Rule{hasSettings, somethingChanges},
		Command: func(v Values) uidesk.Command {
			return cmd("pool descriptor set", append([]string{v["pool"]}, changes(v)...)...)
		}}

	makePoolCert = &Task{ID: "poolcert", Title: "Make the pool certificate", Does: "Turns the settings into the certificate and the metadata file.",
		Needs: []Rule{hasSettings, hasVRF}, Done: holds("pool", PoolCert),
		Accepts: []Accept{{"--raise-cost", "raise the fixed cost to the least the network allows"}, {"--accept-ticker", "replace the characters a ticker may not have"}},
		Command: func(v Values) uidesk.Command { return cmd("pool cert generate", v["pool"]) }}

	publishMetadata = &Task{ID: "publish", Title: "Publish the metadata", Does: "Shows the metadata file. Put it, unchanged, at the metadata URL.",
		Needs: []Rule{hasPoolCert}, MaySkip: "the file at the URL is this one already",
		Command: func(v Values) uidesk.Command { return cmd("pool metadata show", v["pool"]) },
		Then:    "Is the file at its URL now?"}

	sendRegistration = &Task{ID: "register", Title: "Send the registration", Does: "One transaction with the certificate. It shows everything and asks before it signs.",
		Needs: []Rule{hasPoolCert, hasColdKey, hasWallet}, Accepts: []Accept{unverified, oneSource},
		Command: func(v Values) uidesk.Command { return cmd("pool register", v["pool"], v["wallet"]) }}

	// registerNew is the registration of a pool that never was registered, which some
	// providers cannot tell. The command refuses it when one knows better.
	registerNew = func() *Task {
		t := sendRegistration.with(notRegistered)
		t.Command = func(v Values) uidesk.Command {
			c := sendRegistration.Command(v)
			c.Flags = []string{"--first-registration"}
			return c
		}
		return t
	}()

	deliverKeys = &Task{ID: "deliver", Title: "Seal the keys for the block producer",
		Does: "Writes the KES key, the VRF key and the certificate, readable by your block producer only. Copy the directory there and restart its node.",
		Asks: []Input{file("recipient", "Producer's key file", string(uihint.KindFile), "The file with the block producer's public age key (age1...)."),
			file("out", "Directory", string(uihint.KindDir), "A new or empty directory for the sealed files.")},
		Needs: []Rule{hasCertificate, hasVRF}, MaySkip: "you carry the keys to the block producer another way",
		Command: func(v Values) uidesk.Command {
			c := cmd("node export", v["pool"])
			c.Flags = []string{flag("recipient", v["recipient"]), flag("out", v["out"])}
			return c
		}}

	checkCertificate = &Task{ID: "check", Title: "Check the certificate", Does: "Compares the certificate with the chain.",
		Needs: []Rule{hasCertificate, online}, MaySkip: "you check it later", Accepts: []Accept{oneSource},
		Command: func(v Values) uidesk.Command { return cmd("pool opcert check", v["pool"]) }}

	poolStatus = &Task{ID: "status", Title: "Look the pool up on the chain", Does: "Shows its registration, with the source.",
		Needs: []Rule{online}, Command: func(v Values) uidesk.Command { return cmd("pool status", v["pool"]) }}

	overview = &Task{ID: "overview", Title: "Look at the keys", Does: "Shows when the KES keys end and what waits.",
		Command: func(Values) uidesk.Command { return cmd("status") }}

	makeRetirement = &Task{ID: "retirecert", Title: "Make the retirement certificate", Does: "Names the epoch in which the pool ends. Nothing is sent yet.",
		Asks:  []Input{optional(text("epoch", "Epoch", "The epoch in which the pool ends; empty: the next one.", checkWhole))},
		Needs: []Rule{hasColdKey},
		Command: func(v Values) uidesk.Command {
			c := cmd("pool retire-cert", v["pool"])
			if v["epoch"] != "" {
				c.Flags = []string{flag("epoch", v["epoch"])}
			}
			return c
		}}

	sendRetirement = &Task{ID: "retire", Title: "Send the retirement", Does: "One transaction. It shows everything and asks before it signs.",
		Needs: []Rule{hasColdKey, hasWallet, func(v Values, f Facts) error {
			if !f.Has(v["pool"], RetireCert) {
				return say("%s has no retirement certificate yet", v["pool"])
			}
			return nil
		}},
		Command: func(v Values) uidesk.Command { return cmd("pool retire", v["pool"], v["wallet"]) }}

	importFolders = &Task{ID: "folders", Title: "Choose the folders", Does: "Reads the folders of the pool scripts you use today, shows what is in them and imports what you choose. The folders are not changed.",
		Guided: true, Command: func(Values) uidesk.Command { return cmd("workspace import") }}

	importPool = &Task{ID: "import", Title: "Bring the pool in", Does: "Reads the pool's settings from the chain, shows them and asks. Its key files are sealed in the workspace.",
		Asks: []Input{
			text("poolid", "Pool id", "pool1... as explorers show it.", nil),
			optional(file("cold", "Cold key file", string(uihint.KindFile), "node.skey; empty when it stays elsewhere.")),
			optional(file("vrf", "VRF key file", string(uihint.KindFile), "vrf.skey; empty when it stays elsewhere."))},
		Needs: []Rule{online, poolIsNew}, Accepts: []Accept{oneSource},
		Command: func(v Values) uidesk.Command {
			c := cmd("pool import", v["pool"], v["poolid"])
			for _, k := range []string{"cold", "vrf"} {
				if v[k] != "" {
					c.Flags = append(c.Flags, flag(k, v[k]))
				}
			}
			return c
		}}

	sendAda = &Task{ID: "send", Title: "Send the ada", Does: "Shows the transaction and asks before it signs.",
		Asks: []Input{text("to", "To", "An address (addr1...) or the name of a wallet here.", nil),
			text("amount", "Amount (ada)", "For example 12.5, or all.", checkAmount)},
		Needs:   []Rule{hasWallet},
		Command: func(v Values) uidesk.Command { return cmd("wallet send", v["wallet"], v["to"], amount(v["amount"])) }}

	collectRewards = &Task{ID: "rewards", Title: "Collect the rewards", Does: "Moves all rewards into the wallet. Shows the transaction and asks before it signs.",
		Needs: []Rule{hasStakeKey}, Command: func(v Values) uidesk.Command { return cmd("wallet claim-rewards", v["wallet"], v["wallet"]) }}

	delegate = &Task{ID: "delegate", Title: "Delegate to the pool", Does: "The ada stays in the wallet; its stake counts for the pool.",
		Asks:  []Input{text("target", "Pool", "pool1..., or the name of a pool here.", nil)},
		Needs: []Rule{hasStakeKey}, Accepts: []Accept{unverified, oneSource},
		Command: func(v Values) uidesk.Command { return cmd("stake delegate", v["wallet"], v["target"]) }}

	castVote = &Task{ID: "vote", Title: "Decide", Does: "Checks the governance action on the chain and writes your vote. Nothing is sent yet.",
		Asks: []Input{text("action", "Governance action", "gov_action1..., or TXID#INDEX.", nil),
			text("decision", "Vote", "yes, no or abstain.", oneOf("yes", "no", "abstain"))},
		Needs: []Rule{online, hasColdKey}, Accepts: []Accept{{"--anchor-unverified", "nobody vouches for the action's document, and I vote all the same"}},
		Command: func(v Values) uidesk.Command { return cmd("vote create", v["pool"], v["action"], v["decision"]) }}

	sendVote = &Task{ID: "sendvote", Title: "Send the vote", Does: "One transaction. It shows the vote and asks before it signs.",
		Asks: []Input{{ID: "votefile", Label: "Vote", Help: "The vote the step before wrote.", Default: func(v Values, f Facts) string {
			newest := "" // the names end with the time
			for name, held := range f.Held {
				if slices.Contains(held, PoolVote) && strings.HasPrefix(name, v["pool"]+"_") && name > newest {
					newest = name
				}
			}
			if newest == "" {
				return ""
			}
			return newest + ".pool.vote"
		}}},
		Needs:   []Rule{hasWallet, hasColdKey},
		Command: func(v Values) uidesk.Command { return cmd("vote submit", v["wallet"], v["votefile"]) }}

	delegateVote = &Task{ID: "votedelegate", Title: "Hand on the voting power", Does: "Names who votes with the ada of the wallet. The ada stays where it is.",
		Asks:  []Input{text("drep", "Who votes", "drep1..., always-abstain or always-no-confidence.", nil)},
		Needs: []Rule{hasStakeKey}, Accepts: []Accept{unverified},
		Command: func(v Values) uidesk.Command { return cmd("stake vote-delegate", v["wallet"], v["drep"]) }}

	makeDRepKeys = &Task{ID: "drepkeys", Title: "Make the DRep key", Does: "The key you vote with, sealed in the workspace.",
		Done: holds("drepname", DRep), Command: func(v Values) uidesk.Command { return cmd("drep keys generate", v["drepname"]) }}

	registerDRep = &Task{ID: "drepregister", Title: "Register as a DRep", Does: "One transaction; takes the DRep deposit. It shows everything and asks before it signs.",
		Needs: []Rule{hasWallet, func(v Values, f Facts) error {
			if !f.Has(v["drepname"], DRep) {
				return say("there is no DRep key %q", v["drepname"])
			}
			return nil
		}},
		Accepts: []Accept{{"--first-registration", "this DRep was never registered"}},
		Command: func(v Values) uidesk.Command { return cmd("drep register", v["drepname"], v["wallet"]) }}

	backUp = &Task{ID: "backup", Title: "Write the backup", Does: "Writes a sealed copy and checks it. It opens with the same passphrase.",
		Asks:    []Input{file("backup", "File", string(uihint.KindNewFile), "A new file, best on another disk.")},
		Command: func(v Values) uidesk.Command { return cmd("store backup", v["backup"]) }}

	makeIdentity = &Task{ID: "identity", Title: "Make this device's identity", Does: "Others know this device by it.",
		Done: holds("", Identity), Command: func(Values) uidesk.Command { return cmd("party init") }}

	writeCard = &Task{ID: "card", Title: "Write your card", Does: "A file with your public identity. Send it to the person you work with, and read them the groups it shows over the phone.",
		Asks:    []Input{file("card", "File", string(uihint.KindNewFile), "A new file, for example mycard.svg.")},
		Command: func(v Values) uidesk.Command { return cmd("party card export", v["card"]) }}

	addPerson = &Task{ID: "enroll", Title: "Take in their card", Does: "You compare the groups they read to you over the phone.",
		Asks: []Input{file("theircard", "Their card", string(uihint.KindFile), "The file they sent you."),
			text("person", "Their name", "What you call them here.", checkName),
			with(text("role", "Role", "signer signs with you; coordinator asks you for signatures; machine is your own other computer. Several: with commas.", checkRoles), "signer")},
		Command: func(v Values) uidesk.Command {
			c := cmd("party enroll", v["theircard"])
			c.Flags = []string{flag("as", v["person"])}
			for _, r := range strings.Split(v["role"], ",") {
				c.Flags = append(c.Flags, flag("role", strings.TrimSpace(r)))
			}
			return c
		}}

	changePassphrase = &Task{ID: "passphrase", Title: "Change the passphrase", Does: "Asks the old one, then the new one twice.",
		Command: func(Values) uidesk.Command { return cmd("store passphrase change") }}
)

// ---- the workflows -----------------------------------------------------------

func steps(ts ...*Task) []Step {
	out := make([]Step, len(ts))
	for i, t := range ts {
		out[i] = Step{Task: t}
	}
	return out
}

func afresh(t *Task) Step { return Step{Task: t, Afresh: true} }

// RenewKeys is the id of the workflow a driver starts for a KES key that ends.
const RenewKeys = "renew-keys"

// People is the id of the context that a driver adds the session to.
const People = "people"

// hadKES: a first KES key was made, whether it still waits or was certified.
func hadKES(v Values, f Facts) bool {
	return f.Has(v["pool"], KESWaiting) || f.Has(v["pool"], Certificate)
}

// Contexts are what an operator is offered: at most five.
var Contexts = []*Context{
	{ID: "setup", Title: "Set up a pool", Short: "Register a new one, or bring in the one you run", Workflows: []*Workflow{
		{ID: "register", Title: "Register a new pool", Short: "From nothing to a registered pool: wallet, keys, settings, registration",
			Asks: []Input{askNewPool, askOwner}, Needs: []Rule{notRegistered},
			Steps: append(steps(makeWallet, fundWallet, registerStake, makeColdKey, makeVRFKey),
				Step{Task: makeKESKey, Done: hadKES}, Step{Task: issueCertificate, Done: func(v Values, f Facts) bool {
					return f.Has(v["pool"], Certificate) && !f.Has(v["pool"], KESWaiting)
				}},
				Step{Task: writeSettings}, Step{Task: makePoolCert}, Step{Task: delegateOwner}, Step{Task: publishMetadata}, Step{Task: registerNew})},
		{ID: "adopt-folders", Title: "Bring in a pool from its folders", Short: "The pools and wallets of the scripts you use today",
			Steps: steps(importFolders)},
		{ID: "adopt-chain", Title: "Bring in a pool by its id", Short: "Its settings from the chain, its keys from files",
			Asks: []Input{named("pool", "Pool name", "", "A short name for the pool in this workspace.")}, Needs: []Rule{online},
			Steps: steps(importPool)},
	}},
	{ID: "maintain", Title: "Look after a pool", Short: "Renew its keys, change its settings, check it, retire it", Workflows: []*Workflow{
		{ID: RenewKeys, Title: "Renew the KES keys", Short: "A new key, its certificate, and both to the block producer",
			Asks: []Input{askPool}, Needs: []Rule{hasPool, hasColdKey},
			Steps: []Step{{Task: makeKESKey}, afresh(issueCertificate), {Task: deliverKeys}}},
		{ID: "change-settings", Title: "Change the pool's settings", Short: "Pledge, cost, margin, relays, ticker, name, homepage",
			Asks: []Input{askPool, askWallet}, Needs: []Rule{hasPool, hasColdKey, hasSettings},
			Steps: []Step{{Task: changeSettings}, afresh(makePoolCert), {Task: delegateIfOwner}, {Task: publishMetadata}, {Task: sendRegistration}}},
		{ID: "deliver", Title: "Deliver the keys to the block producer", Short: "Seal the newest keys for it again",
			Asks: []Input{askPool}, Needs: []Rule{hasPool}, Steps: steps(must(deliverKeys))},
		{ID: "check", Title: "Check the pool", Short: "Its keys, its certificate and its registration",
			Asks: []Input{askPool}, Needs: []Rule{hasPool}, Steps: steps(overview, checkCertificate, poolStatus)},
		{ID: "retire", Title: "Retire the pool", Short: "End the pool; the deposit goes back to its reward account",
			Asks: []Input{askPool, askWallet}, Needs: []Rule{hasPool, hasColdKey, isRegistered}, Steps: steps(makeRetirement, sendRetirement)},
	}},
	{ID: "money", Title: "Money", Short: "Wallets, payments, rewards, delegation", Workflows: []*Workflow{
		{ID: "new-wallet", Title: "Make a wallet", Short: "With its address and a stake key",
			Asks:  []Input{named("wallet", "Wallet name", "", "A short name, for example main.")},
			Steps: steps(makeWallet, seeWallet)},
		{ID: "balance", Title: "See what a wallet holds", Short: "Its address, ada and rewards", Asks: []Input{askWallet}, Needs: []Rule{hasWallet}, Steps: steps(seeWallet)},
		{ID: "send", Title: "Send ada", Short: "To an address or another wallet", Asks: []Input{askWallet}, Needs: []Rule{hasWallet}, Steps: steps(sendAda)},
		{ID: "rewards", Title: "Collect rewards", Short: "All of them, into the wallet", Asks: []Input{askWallet}, Needs: []Rule{hasStakeKey}, Steps: steps(collectRewards)},
		{ID: "delegate", Title: "Delegate to a pool", Short: "Register the stake key and choose the pool", Asks: []Input{askWallet}, Needs: []Rule{hasStakeKey}, Steps: steps(registerStake, delegate)},
	}},
	{ID: "vote", Title: "Vote", Short: "As a pool, as a DRep, or through one", Workflows: []*Workflow{
		{ID: "vote-pool", Title: "Vote as a pool", Short: "Decide on a governance action and send the vote", Asks: []Input{askPool, askWallet},
			Needs: []Rule{online, hasPool, hasColdKey}, Steps: steps(castVote, sendVote)},
		{ID: "vote-delegate", Title: "Let someone vote for you", Short: "Hand your voting power to a DRep", Asks: []Input{askWallet},
			Needs: []Rule{hasStakeKey}, Steps: steps(registerStake, delegateVote)},
		{ID: "drep", Title: "Become a DRep", Short: "Make the key and register it",
			Asks: []Input{named("drepname", "DRep name", uihint.ClassDRep, "A short name for it in this workspace."), askWallet}, Needs: []Rule{hasWallet},
			Steps: steps(makeDRepKeys, registerDRep)},
	}},
	{ID: People, Title: "Workspace and people", Short: "Back up, change the passphrase, work with others", Workflows: []*Workflow{
		{ID: "backup", Title: "Back up the workspace", Short: "A sealed copy, checked", Steps: steps(backUp)},
		{ID: "passphrase", Title: "Change the passphrase", Short: "Of this workspace", Alone: true, Steps: steps(changePassphrase)},
		{ID: "meet", Title: "Introduce this device", Short: "Write the card that others take you in with", Steps: steps(makeIdentity, writeCard)},
		{ID: "add-person", Title: "Take in another person", Short: "From the card they sent you", Steps: steps(makeIdentity, addPerson)},
	}},
}

// must is the task without the leave to skip it.
func must(t *Task) *Task { c := *t; c.MaySkip = ""; return &c }

func checkRoles(s string) error {
	for _, r := range strings.Split(s, ",") {
		if err := oneOf("signer", "coordinator", "machine")(strings.TrimSpace(r)); err != nil {
			return err
		}
	}
	return nil
}

// Find is the workflow with the id, nil for none.
func Find(id string) *Workflow {
	for _, c := range Contexts {
		for _, w := range c.Workflows {
			if w.ID == id {
				return w
			}
		}
	}
	return nil
}
