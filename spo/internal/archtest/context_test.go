package archtest

import (
	"slices"
	"strings"
	"testing"
)

// ctx is a bounded context of ADR 0016, or one of the four words for a package
// that belongs to none. docs/development/architecture-audit.md explains each
// choice; a package belongs to exactly one.
type ctx string

const (
	custody    ctx = "custody"
	poolOps    ctx = "pool operations"
	chainAcc   ctx = "chain access"
	collab     ctx = "collaboration"
	mailCtx    ctx = "mail"
	peerLink   ctx = "peer link"
	wsState    ctx = "workspace state"  // ADR 0016 decision 6, which its table does not name
	wsImport   ctx = "workspace import" // spec/domain/context-map.md
	kernel     ctx = "shared kernel"
	portsBook  ctx = "shared ports" // what every context asks for: internal/ports itself, and what is read from the chain
	platformCx ctx = "platform"
	driving    ctx = "driving" // the CLI, the TUI and the commands: they serve every context
	sharedAdp  ctx = "shared adapter"
)

// contextOf maps every package of the module. A new package must be added here:
// that is the moment to decide which context it is of.
var contextOf = map[string]ctx{
	"cmd/spo": driving, "cmd/spo/nodekeys": poolOps,
	"internal/adapters/cli": driving, "internal/adapters/tui": driving, "internal/adapters/tui/theme": driving, "internal/adapters/tui/ui": driving,
	"internal/archtest": platformCx,

	// domain
	"internal/domain/chain": kernel, "internal/domain/txview": kernel, "internal/domain/effect": kernel, "internal/domain/identity": kernel, "internal/domain/cose": kernel,
	"internal/domain/nativescript": kernel, "internal/domain/keyfile": kernel, "internal/domain/sshsig": kernel,
	"internal/domain/custody": custody, "internal/domain/unlock": custody,
	"internal/domain/assets": poolOps, "internal/domain/catalyst": poolOps, "internal/domain/governance": poolOps,
	"internal/domain/poll": poolOps, "internal/domain/pool": poolOps, "internal/domain/stake": poolOps,
	"internal/domain/tokenmeta": poolOps, "internal/domain/transfer": poolOps, "internal/domain/txbuild": poolOps,
	"internal/domain/txparam": poolOps,
	// an address that several keys spend from: a script, and no party of a registry
	"internal/domain/sharedwallet": poolOps,
	// the witnesses of one transaction: Collaboration asks for them, and depends on this
	"internal/domain/signing": poolOps, "internal/app/signings": poolOps,
	"internal/domain/handle": chainAcc,
	"internal/domain/party":  collab, "internal/domain/peerproof": collab, "internal/domain/proofkey": collab,
	"internal/domain/walletproof": collab, "internal/domain/walletproof/walletprooftest": collab,
	"internal/domain/mail": mailCtx, "internal/domain/peerlink": peerLink,
	"internal/domain/wsstate": wsState, "internal/domain/layout": wsState, "internal/domain/checkpoint": wsState,

	// use cases
	"internal/app/hwkeys": custody, "internal/app/keyring": custody, "internal/app/custody": custody,
	"internal/app/airgap": poolOps, "internal/app/assets": poolOps, "internal/app/catalyst": poolOps,
	"internal/app/governance": poolOps, "internal/app/nodekeys": poolOps, "internal/app/opcounter": poolOps,
	"internal/app/poll": poolOps, "internal/app/poolkey": poolOps, "internal/app/poolops": poolOps,
	"internal/app/query": poolOps, "internal/app/registry": poolOps, "internal/app/stake": poolOps,
	"internal/app/txconfirm": poolOps, "internal/app/txflow": poolOps, "internal/app/txsettle": poolOps,
	"internal/app/wallet": poolOps,
	// the names of wallets, pools, DReps, committee members and policies
	"internal/app/owners": poolOps,
	// the operator's overview: KES expiry and pending transactions; what mail and the
	// workspace say of themselves is handed in by the driver
	"internal/app/overview": poolOps,
	"internal/app/handles":  chainAcc, "internal/app/providerkey": chainAcc,
	"internal/app/multisig": collab, "internal/app/freshproof": collab, "internal/app/idrotation": collab, "internal/app/holding": mailCtx,
	"internal/app/parties": collab, "internal/app/proofsign": collab, "internal/app/ownproof": collab,
	"internal/app/mail": mailCtx, "internal/app/session": mailCtx,
	"internal/app/peerlink": peerLink,
	// A group's own relay passes the packets of the link and nothing else reads its
	// words: the address is where a device is reached, the pass is made of the link's
	// keys. It knows of Collaboration only the node key.
	"internal/domain/relay": peerLink, "internal/app/relayadmin": peerLink, "internal/ports/relayport": peerLink,
	"internal/adapters/relayfile": peerLink, "internal/adapters/tailcat/relay": peerLink,
	"internal/app/workstate": wsState, "internal/app/layoutexport": wsState, "internal/app/layoutread": wsState,
	"internal/app/backupsink": wsState, "internal/app/checkpointkey": wsState,
	"internal/app/workspace": wsImport,

	// ports
	"internal/ports": portsBook, "internal/ports/labels": portsBook, "internal/ports/porttest": portsBook,
	"internal/ports/providerport": chainAcc,
	// questions to the chain in the words of domain/chain; the anti-corruption layer that answers them is chainAcc
	"internal/ports/chainport": portsBook,
	"internal/ports/keyport":   custody, "internal/ports/signatureport": custody, "internal/ports/factorport": custody, "internal/ports/wrapport": custody,
	"internal/ports/txport": poolOps, "internal/ports/poolport": poolOps, "internal/ports/governanceport": poolOps, "internal/ports/assetport": poolOps,
	"internal/ports/catalystport": poolOps, "internal/ports/transferport": poolOps, "internal/ports/nodeport": poolOps,
	"internal/ports/partyport": collab, "internal/ports/envelopeport": collab, "internal/ports/proofport": collab,
	"internal/ports/layoutport": wsState, "internal/ports/objectport": wsState, "internal/ports/scratchport": wsState,
	"internal/ports/importport": wsImport,
	// the one audit log of what happens between parties: Collaboration, Mail and Peer link write it
	"internal/ports/partylog": portsBook,
	"internal/ports/mailport": mailCtx, "internal/ports/custodyport": custody,
	"internal/ports/peerport": peerLink, "internal/ports/peerport/peerporttest": peerLink,
	"internal/ports/streamport": peerLink, "internal/ports/streamport/streamporttest": peerLink,
	"internal/ports/reviewport": poolOps, "internal/ports/signingport": poolOps,
	"internal/ports/stateport": wsState, "internal/ports/leaseport": wsState, "internal/ports/leaseport/leaseporttest": wsState,

	// driven adapters
	"internal/adapters/initfiles":   custody,
	"internal/adapters/sqlitestore": custody, "internal/adapters/vaultkms": custody, "internal/adapters/fido2cli": custody,
	"internal/adapters/gpg": custody, "internal/adapters/storeaudit": custody,
	"internal/adapters/koios": chainAcc, "internal/adapters/ogmios": chainAcc, "internal/adapters/native/n2c": chainAcc,
	"internal/adapters/native/n2c/n2ctest": chainAcc, "internal/adapters/offline": chainAcc, "internal/adapters/genesisfile": chainAcc,
	"internal/adapters/adahandle": chainAcc, "internal/adapters/httpfetch": chainAcc, "internal/adapters/tokenregistry": chainAcc,
	"internal/adapters/tickerlist": chainAcc, "internal/adapters/chainguard": chainAcc, // the sync gate and the freshness of ADR 0006
	"internal/adapters/cip100": poolOps, "internal/adapters/catalystapi": poolOps, "internal/adapters/transferfile": poolOps, "internal/adapters/qrcode": poolOps, "internal/adapters/nodeage": poolOps,
	"internal/adapters/nodefiles": poolOps, "internal/adapters/native/hotkeys": poolOps,
	"internal/adapters/partystore": collab, "internal/adapters/envelope": collab, "internal/adapters/filebag": mailCtx, "internal/adapters/mailstore": mailCtx,
	"internal/adapters/peerlink": peerLink, "internal/adapters/linkcard": peerLink, "internal/adapters/camera": peerLink, "internal/adapters/tailcat": peerLink, "internal/adapters/tailcat/admit": peerLink,
	"internal/adapters/tailcat/stream": peerLink, "internal/adapters/tailcat/peertunnel": peerLink,
	// gRPC between two spo processes (ADR 0018), and the code generated from spo/api
	"internal/adapters/grpcwire": peerLink, "internal/adapters/grpcwire/hellov1": peerLink, "internal/adapters/grpcwire/peerlinkv1": peerLink,
	"internal/adapters/grpcwire/coordinatorv1": peerLink, "internal/adapters/grpcwire/relayv1": peerLink,
	"internal/adapters/objstate": wsState, "internal/adapters/location": wsState, "internal/adapters/objlease": wsState, "internal/adapters/objstore/dir": wsState,
	"internal/adapters/objstore/s3": wsState, "internal/adapters/objstore/s3client": wsState,
	"internal/adapters/layoutdir": wsState, "internal/adapters/scratchdir": wsState,
	"internal/adapters/upstreamdir": wsImport, "internal/adapters/exportdir": wsImport,
	"internal/adapters/native": sharedAdp, "internal/adapters/hwcli": sharedAdp, "internal/adapters/config": sharedAdp,
	"internal/adapters/systemclock": sharedAdp, "internal/adapters/toolchain": sharedAdp,
}

func contextFor(path string) (ctx, bool) {
	rel := strings.TrimPrefix(path, module+"/")
	if strings.HasPrefix(rel, "internal/platform/") {
		return platformCx, true
	}
	c, ok := contextOf[rel]
	return c, ok
}

// contextMay is which context the inner layers (domain, use cases, narrow ports)
// of a context may import. The shared kernel, the shared ports and the context
// itself are open to all.
var contextMay = map[ctx][]ctx{
	kernel:   {},
	custody:  {},
	chainAcc: {},
	poolOps:  {custody, chainAcc},
	// a request is about a transaction, and an answer goes out by mail
	collab: {custody, poolOps, mailCtx},
	// the fingerprints and cards that mail and link name a peer by; see publishedOnly
	mailCtx:  {collab, peerLink},
	peerLink: {collab},
	wsState:  {custody},
	wsImport: {custody, poolOps},
}

// publishedOnly are the contexts that see of Collaboration its published language
// and none of its use cases: mail and the link carry what Collaboration decided.
var publishedOnly = []ctx{mailCtx, peerLink}

// published is that language: the parties, the registry and the sealed envelope. The
// ports of a wallet proof are not in it.
var published = []string{"internal/domain/party", "internal/ports/partyport", "internal/ports/envelopeport"}

// contextDebt are the imports that cross contexts the wrong way today. The list
// may only shrink; docs/development/architecture-audit.md names the step that
// removes each.
var contextDebt = map[string]string{}

// sharedPorts are the ports that every context is compiled against. Of the domain
// they take the shared kernel only.
var sharedPorts = []string{module + "/internal/ports", module + "/internal/ports/chainport"}

func isInner(rel string) bool {
	return strings.HasPrefix(rel, "internal/domain/") || strings.HasPrefix(rel, "internal/app/") || strings.HasPrefix(rel, "internal/ports/")
}

func mayImport(from, c ctx, to string) bool {
	if c == collab && slices.Contains(publishedOnly, from) {
		return slices.Contains(published, to)
	}
	return slices.Contains(contextMay[from], c)
}

func contextViolations(pkgs []pkg) (out []string, used map[string]bool) {
	used = map[string]bool{}
	for _, p := range pkgs {
		rel := strings.TrimPrefix(p.ImportPath, module+"/")
		if strings.HasPrefix(rel, "test/") {
			continue
		}
		from, ok := contextFor(p.ImportPath)
		if !ok {
			out = append(out, rel+" is in no bounded context: add it to contextOf")
			continue
		}
		if !isInner(rel) || from == portsBook {
			continue
		}
		for _, imp := range p.Imports {
			to, inModule := strings.CutPrefix(imp, module+"/")
			if !inModule {
				continue
			}
			c, _ := contextFor(imp)
			if c == from || c == kernel || c == platformCx || (c == portsBook && from != kernel) || mayImport(from, c, to) {
				continue
			}
			edge := rel + " -> " + to
			if _, debt := contextDebt[edge]; debt {
				used[edge] = true
				continue
			}
			out = append(out, edge+" ("+string(from)+" must not import "+string(c)+")")
		}
	}
	return out, used
}

// ADR 0016 decision 2: every package is of one bounded context, and the contexts
// depend on each other in the directions of contextMay only.
func TestBoundedContexts(t *testing.T) {
	pkgs := load(t)
	v, used := contextViolations(pkgs)
	for _, x := range v {
		t.Error(x)
	}
	for edge := range contextDebt {
		if !used[edge] {
			t.Logf("the debt %q is paid: remove it from contextDebt", edge)
		}
	}
	have := map[string]bool{}
	for _, p := range pkgs {
		have[strings.TrimPrefix(p.ImportPath, module+"/")] = true
	}
	for rel := range contextOf {
		if !have[rel] {
			t.Logf("%s is gone: remove it from contextOf", rel)
		}
	}
	for _, bad := range []pkg{
		{module + "/internal/domain/new", nil},
		{module + "/internal/domain/mail", []string{module + "/internal/domain/pool"}},
		{module + "/internal/domain/chain", []string{module + "/internal/domain/custody"}},
		{module + "/internal/app/peerlink", []string{module + "/internal/app/mail"}},
		{module + "/internal/app/mail", []string{module + "/internal/app/parties"}},
		{module + "/internal/app/session", []string{module + "/internal/app/multisig"}},
		{module + "/internal/app/holding", []string{module + "/internal/app/multisig"}},
		{module + "/internal/app/peerlink", []string{module + "/internal/app/parties"}},
		{module + "/internal/app/mail", []string{module + "/internal/ports/proofport"}},
		{module + "/internal/app/keyring", []string{module + "/internal/ports/txport"}},
		{module + "/internal/app/poolops", []string{module + "/internal/ports/partyport"}},
	} {
		if v, _ := contextViolations([]pkg{bad}); len(v) != 1 {
			t.Errorf("the rule does not bite on %v: %v", bad, v)
		}
	}
}

func TestTheSharedPortsTakeTheKernelOnly(t *testing.T) {
	bad := func(imp string) bool {
		c, _ := contextFor(imp)
		return strings.HasPrefix(imp, module+"/") && c != kernel && c != platformCx
	}
	if !bad(module+"/internal/domain/pool") || !bad(module+"/internal/ports/keyport") || bad(module+"/internal/domain/chain") || bad("time") {
		t.Error("the rule does not bite")
	}
	n := 0
	for _, p := range load(t) {
		if !slices.Contains(sharedPorts, p.ImportPath) {
			continue
		}
		n++
		for _, imp := range p.Imports {
			if bad(imp) {
				t.Errorf("%s imports %s: put the port in the package of its context", p.ImportPath, imp)
			}
		}
	}
	if n != len(sharedPorts) {
		t.Fatalf("found %d of the shared ports", n)
	}
}

// adapterMay are the driven adapters that may import another driven adapter:
// each builds on a part of the same technology. Adapters are put together in the
// composition root, not by each other.
var adapterMay = map[string][]string{
	"exportdir":          {"upstreamdir"},
	"tui":                {"tui/theme", "tui/ui"}, // the TUI draws with its own packages (ADR 0020)
	"tui/ui":             {"tui/theme"},
	"grpcwire":           {"grpcwire/hellov1"},
	"peerlink":           {"grpcwire", "grpcwire/peerlinkv1"},
	"layoutdir":          {"objstore/dir"},
	"location":           {"scratchdir", "sqlitestore"}, // a directory with a sealed file in it
	"native":             {"native/hotkeys"},
	"nodefiles":          {"nodeage"},
	"objlease":           {"objstore/s3client"},
	"objstate":           {"objlease", "objstore/s3client"},
	"objstore/s3":        {"objstore/s3client"},
	"tailcat":            {"tailcat/admit", "grpcwire", "grpcwire/coordinatorv1"},
	"tailcat/relay":      {"grpcwire", "grpcwire/relayv1"},
	"tailcat/stream":     {"tailcat/admit"},
	"tailcat/peertunnel": {"tailcat/stream", "peerlink"},
}

func compositionViolations(pkgs []pkg) (out []string) {
	adapters := module + "/internal/adapters/"
	for _, p := range pkgs {
		// only the commands and the test helpers wire adapters
		if strings.HasPrefix(p.ImportPath, module+"/cmd/") || strings.HasPrefix(p.ImportPath, module+"/test/") {
			continue
		}
		from, isAdapter := strings.CutPrefix(p.ImportPath, adapters)
		for _, imp := range p.Imports {
			if to, ok := strings.CutPrefix(imp, adapters); ok && (!isAdapter || !slices.Contains(adapterMay[from], to)) {
				out = append(out, strings.TrimPrefix(p.ImportPath, module+"/")+" imports adapters/"+to+": only the composition root (cmd/) puts adapters together")
			}
		}
	}
	return out
}

func TestOnlyTheCompositionRootWiresAdapters(t *testing.T) {
	for _, v := range compositionViolations(load(t)) {
		t.Error(v)
	}
	for _, bad := range []string{"/internal/adapters/cli", "/internal/adapters/koios", "/internal/app/wallet"} {
		if v := compositionViolations([]pkg{{module + bad, []string{module + "/internal/adapters/sqlitestore"}}}); len(v) != 1 {
			t.Errorf("the rule does not bite on %s", bad)
		}
	}
}
