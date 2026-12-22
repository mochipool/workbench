#!/usr/bin/env python3
"""Step 3 of dividing internal/ports: the architecture tests that name a package or a
file, and the documents. Run in spo/."""
import re


def sub(path, *pairs):
    s = open(path).read()
    for a, b in pairs:
        assert s.count(a) == 1, (path, s.count(a), a[:90])
        s = s.replace(a, b)
    open(path, "w").write(s)


T = "internal/archtest/"
sub(T + "context_test.go",
    ('	portsBook  ctx = "shared ports" // internal/ports itself: one package for every context\n',
     '	portsBook  ctx = "shared ports" // what every context asks for: internal/ports itself, and what is read from the chain\n'),
    ('	"internal/ports": portsBook, "internal/ports/labels": portsBook, "internal/ports/porttest": portsBook,\n',
     '''	"internal/ports": portsBook, "internal/ports/labels": portsBook, "internal/ports/porttest": portsBook,
	// questions to the chain in the words of domain/chain; the anti-corruption layer that answers them is chainAcc
	"internal/ports/chainport": portsBook,
	"internal/ports/keyport":   custody, "internal/ports/signatureport": custody, "internal/ports/factorport": custody, "internal/ports/wrapport": custody,
	"internal/ports/txport": poolOps, "internal/ports/poolport": poolOps, "internal/ports/governanceport": poolOps, "internal/ports/assetport": poolOps,
	"internal/ports/catalystport": poolOps, "internal/ports/transferport": poolOps, "internal/ports/nodeport": poolOps,
	"internal/ports/partyport": collab, "internal/ports/envelopeport": collab, "internal/ports/proofport": collab,
	"internal/ports/layoutport": wsState, "internal/ports/objectport": wsState, "internal/ports/scratchport": wsState,
	"internal/ports/importport": wsImport,
'''),
    ('''// publishedOnly are the contexts that see of Collaboration its published language
// (domain/party) and none of its use cases: mail and the link carry what
// Collaboration decided.
var publishedOnly = []ctx{mailCtx, peerLink}
''', '''// publishedOnly are the contexts that see of Collaboration its published language
// and none of its use cases: mail and the link carry what Collaboration decided.
var publishedOnly = []ctx{mailCtx, peerLink}

// published is that language: the parties, the registry and the sealed envelope. The
// ports of a wallet proof are not in it.
var published = []string{"internal/domain/party", "internal/ports/partyport", "internal/ports/envelopeport"}
'''),
    ('return to == "internal/domain/party"', 'return slices.Contains(published, to)'),
    ('''		{module + "/internal/app/peerlink", []string{module + "/internal/app/parties"}},
''', '''		{module + "/internal/app/peerlink", []string{module + "/internal/app/parties"}},
		{module + "/internal/app/mail", []string{module + "/internal/ports/proofport"}},
		{module + "/internal/app/keyring", []string{module + "/internal/ports/txport"}},
		{module + "/internal/app/poolops", []string{module + "/internal/ports/partyport"}},
'''))
p = T + "context_test.go"
s = open(p).read()
i = s.index("// sharedPortsImport is what")
j = s.index("func isInner(")
s = s[:i] + '''// sharedPorts are the ports that every context is compiled against. Of the domain
// they take the shared kernel only.
var sharedPorts = []string{module + "/internal/ports", module + "/internal/ports/chainport"}

''' + s[j:]
i = s.index("func TestTheSharedPortsDoNotGrow")
j = s.index("\n}\n", i) + 3
s = s[:i] + '''func TestTheSharedPortsTakeTheKernelOnly(t *testing.T) {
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
''' + s[j:]
# D1 was hidden behind internal/ports. Gone when TxView is in the shared kernel.
debt = ""
for pkg, what in (("txport", "TxViewer returns TxView"), ("poolport", "a co-signer is shown TxView")):
    d = "internal/ports/" + pkg
    import os
    if any('internal/domain/party"' in open(os.path.join(d, f)).read() for f in os.listdir(d)):
        debt += '	"%s -> internal/domain/party": "D1: %s",\n' % (d, what)
if debt:
    m = re.search(r"var contextDebt = map\[string\]string\{\n", s)
    s = s[:m.end()] + debt + s[m.end():]
open(p, "w").write(s)

sub(T + "custody_test.go",
    ('	module + "/internal/ports":           true,\n', '	module + "/internal/ports":           true,\n	module + "/internal/ports/importport": true,\n	module + "/internal/ports/txport": true, // MetadataFileReader\n'),
    ('"internal", "ports", "qrcode.go"', '"internal", "ports", "catalystport", "qrcode.go"'))
s = open(T + "mail_test.go").read()
s = s.replace('"internal/ports/party.go"', '"internal/ports/partykinds.go"')
s = s.replace('"/internal/ports", "/internal/ports/mailport", "/internal/ports/partylog"}', '"/internal/ports", "/internal/ports/envelopeport", "/internal/ports/mailport", "/internal/ports/partylog", "/internal/ports/partyport"}')
s = s.replace('"/internal/ports", "/internal/ports/partylog"}', '"/internal/ports", "/internal/ports/envelopeport", "/internal/ports/partylog", "/internal/ports/partyport"}')
s = s.replace('"/internal/ports", "/internal/ports/peerport"}', '"/internal/ports", "/internal/ports/envelopeport", "/internal/ports/peerport"}')
open(T + "mail_test.go", "w").write(s)
s = open(T + "nodehelper_test.go").read()
s = re.sub(r'\t\tmodule \+ "/internal/(platform/strictjson|platform/textsafe)": +true,\n', "", s)
s = re.sub(r'module \+ "/internal/ports": +true,', 'module + "/internal/ports/nodeport": true,', s)
s = s.replace('module + "/internal/ports/labels", "modernc.org', 'module + "/internal/ports", module + "/internal/ports/labels", module + "/internal/ports/keyport", "modernc.org')
s = s.replace("holds the domain (but for the parts that know a workspace), the shared ports and\n// the few packages named here.", "holds the domain (but for the parts that know a workspace) and the few packages\n// named here, not even the ports of the workspace's records.")
open(T + "nodehelper_test.go", "w").write(s)
s = open(T + "peerlink_test.go").read()
s = s.replace('"/internal/ports", "/internal/ports/peerport"', '"/internal/ports", "/internal/ports/envelopeport", "/internal/ports/peerport"')
s = s.replace('"/internal/domain/peerlink", "/internal/ports"}', '"/internal/domain/peerlink", "/internal/ports", "/internal/ports/envelopeport"}')
open(T + "peerlink_test.go", "w").write(s)
s = open(T + "signer_ports_test.go").read()
s = s.replace('"internal/ports/signatures.go"', '"internal/ports/proofport/proof.go"').replace("(ports/signatures.go)", "(ports/proofport)")
open(T + "signer_ports_test.go", "w").write(s)
sub(T + "state_test.go", ('in("ports/leaseport"), in("ports/stateport")},\n	}', 'in("ports/leaseport"), in("ports/scratchport"), in("ports/stateport")},\n	}'))
sub(T + "vaultkms_test.go", ('	module + "/internal/ports":           true,\n', '	module + "/internal/ports/wrapport":           true,\n'))
sub(T + "transport_closure_test.go",
    ('	"/internal/ports", // the workspace ports (they hold secret buffers) and no port below them but leaseport\n',
     '	"/internal/ports", // every port (most reach the secret buffers) but those of storeClientPorts\n'),
    ('''// storeClientBan returns the ban dep falls under, or "". internal/ports is the
// one package: streamport and leaseport hold no secret buffer.
''', '''// storeClientPorts are leaves that hold no secret buffer.
var storeClientPorts = []string{"/internal/ports/streamport", "/internal/ports/leaseport"}

// storeClientBan returns the ban dep falls under, or "".
'''),
    ('			if dep == module+b {\n', '''			own := strings.TrimPrefix(dep, module)
			if (own == b || strings.HasPrefix(own, b+"/")) && !slices.Contains(storeClientPorts, own) {
'''),
    ('module + "/internal/ports", module + "/internal/app/multisig"}', 'module + "/internal/ports", module + "/internal/ports/objectport", module + "/internal/ports/keyport", module + "/internal/app/multisig"}'))
C = "internal/ports/envelopeport/transport_callers_test.go"
sub(C, ('	"internal/ports/",\n', '	"internal/ports/envelopeport/",\n'), ('filepath.Join("..", "..")', 'filepath.Join("..", "..", "..")'))

D = "../docs/"
files = {"layoutexport.go": "layoutport", "layoutread.go": "layoutport", "objects.go": "objectport", "sigfactor.go": "factorport",
         "transport_callers_test.go": "envelopeport", "factor.go": "factorport", "keywrap.go": "wrapport"}
for p in (C.replace("transport_callers_test", "envelope"), D + "development/handoff.md", D + "explanation/adr/0013-tailnet-relay-and-mailbox.md", "../spec/extensions/Xwalletproof.md"):
    s = open(p).read()
    for f, d in files.items():
        s = s.replace("ports/" + f, "ports/" + d + "/" + f)
    s = s.replace("`ports/signatures.go`", "`ports/proofport`")
    open(p, "w").write(s)
sub(D + "explanation/adr/0012-server-backup-and-deployment.md", ("senders and receivers (`ports/party.go`)", "senders and receivers (`ports/envelopeport`)"))
sub(D + "development/handoff.md", ("| `spo/internal/ports`, `spo/internal/domain` |",
    "| `spo/internal/ports` (the records and their kinds, secrets, the clock) and one package below it for each need of a context (`keyport`, `txport`, `partyport`, ...; the list is `contextOf` in `internal/archtest`), `spo/internal/domain` |"))
sub(D + "explanation/spo-architecture.md",
    ("`ports` imports `domain` and `platform`;", "`ports` imports `domain` and `platform`, and each package of it belongs to one context, so a use case is compiled against the ports it names and no others;"),
    ("`Store`, `Vault`, `Signer`, `FactorSource`, `KeyWrapBackend`, `ObjectWriter`/`ObjectReader`, `stateport` |",
     "`Store` and `Vault` (in `ports`, for every context), `custodyport`, `keyport` (`Signer`), `signatureport`, `factorport`, `wrapport`; for the state `stateport`, `leaseport`, `objectport`, `layoutport`, `scratchport`; `importport` |"),
    ("`signingport`, `TxBodyBuilder`, `TxAssembler`, `FeeEstimator`, `PoolCertificateBuilder`, `TxQueue`, the key generators |",
     "`signingport`, `txport` (`TxBodyBuilder`, `TxAssembler`, `FeeEstimator`, `TxQueue`), `poolport`, `governanceport`, `assetport`, `catalystport`, `transferport`, `nodeport`; the key generators are in `keyport` |"),
    ("| `ProtocolParametersReader`, `UtxoReader`, `TipReader`, `PoolStateReader`, `TxSubmitter`, `TxStatusReader` |",
     "| `chainport`, which every context may use: `ProtocolParametersReader`, `UtxoReader`, `TipReader`, `PoolStateReader`, `TxSubmitter`, `TxStatusReader` |"),
    ("| `PartyRegistry`, `EnvelopeSealer`/`EnvelopeOpener`, `ApprovalGate`, `ReplayLog`, `ProofSigner`, `HandleDirectory` |",
     "| `partyport` (`PartyRegistry`, `EnvelopeSealer`/`EnvelopeOpener`, `ApprovalGate`, `ReplayLog`), `envelopeport`, `proofport` (`ProofSigner`), `HandleDirectory` |"),
    ("| `mailport`, `EnvelopeSender`, `EnvelopeReceiver`, `EnvelopeAcker`, `peerport` |", "| `mailport`, `envelopeport` (`EnvelopeSender`, `EnvelopeReceiver`, `EnvelopeAcker`), `peerport` |"),
    ("| A library has one home:", "| Every package is of one context, and the ports that all contexts share take from the domain the shared kernel only | `TestBoundedContexts`, `TestTheSharedPortsTakeTheKernelOnly` |\n| A library has one home:"))
sub(D + "development/architecture-audit.md",
    ("| `hwkeys`, `keyring` | `sqlitestore`,", "| `hwkeys`, `keyring` | `ports/custodyport`, `keyport`, `signatureport`, `factorport`, `wrapport`; `sqlitestore`,"),
    ("`txsettle`, `owners` | `transferfile`,", "`txsettle`, `owners` | `ports/signingport`, `txport`, `poolport`, `governanceport`, `assetport`, `catalystport`, `transferport`, `nodeport`; `transferfile`,"),
    ("`ownproof` | `partystore`, `envelope` |", "`ownproof` | `ports/partyport`, `envelopeport`, `proofport`; `partystore`, `envelope` |"),
    ("| `ports/stateport`, `ports/leaseport`, `objstate`,", "| `ports/stateport`, `leaseport`, `layoutport`, `objectport`, `scratchport`; `objstate`,"),
    ("| `workspace` | `upstreamdir`, `exportdir` |", "| `workspace` | `ports/importport`; `upstreamdir`, `exportdir` |"),
    ("| `ports`, `ports/labels`, `ports/partylog` (shared by all, see D5) |", "| `ports`, `ports/chainport`, `ports/labels`, `ports/partylog` (shared by all) |"),
    ("it is an application service and not a port.", "it is an application service and not a port. *Divided (step 9): `internal/ports` is about 900 lines (records and kinds, secrets, the clock, the tools) and takes `domain/identity` alone; 19 packages beside it are of one context each.*"),
    ("Mail and Peer link may import of Collaboration only `domain/party` |", "Mail and Peer link may import of Collaboration only what it publishes: `domain/party`, `ports/partyport` and `ports/envelopeport` |"),
    ("| `TestTheSharedPortsDoNotGrow` | `internal/ports` imports no further domain package |", "| `TestTheSharedPortsTakeTheKernelOnly` | `internal/ports` and `ports/chainport` take from the domain the shared kernel only |"),
    ("| D5 | Domain packages in the shared `ports` | 14 | step 9 |", "| D5 | Domain packages in the shared `ports` | 14, now 1, of the shared kernel | done |"),
    ("The cause is the size of `ports` (D5).", "The cause is that `ports` holds the secret buffers with the clock; that is so after step 9 too."),
    ("**9. Divide `internal/ports` by context.** Packages:", """**9. Divide `internal/ports` by context.** *Done in one step, by a program that moved each declaration and named it anew in every user, so nothing was left behind as an alias.*
   * *What the one package had hidden came to light and was settled: a pool registration asks for the fingerprint of a name, not for the registry; whether a signer is a device is asked in `txport` (`IsHardware`), beside the capability; the text envelope (`keyfile.Envelope`), the key hash (`chain.KeyHash`) and the rule of what nobody signs raw (`cose.LooksLikeSignedStatementInput`) are of the shared kernel.*
   * *The start-up helper no longer links `internal/ports`: of the ports it has `nodeport` alone. A store client may link no port but `leaseport` and `streamport`.*
   * *`ports/labels` stays where it is: the sealed store and the signers, which are driven adapters, resolve names with it, and an adapter may not import a use case.*
   * Packages:"""))
