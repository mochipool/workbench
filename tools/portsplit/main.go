// Command portsplit divides spo/internal/ports by bounded context (audit step 9) and
// rewrites every user of it. Run in spo/: go run ../tools/portsplit/main.go. It uses the
// standard library only, and it stops at a declaration it has no place for.
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/format"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	mod  = "github.com/mochipool/workbench/spo/"
	root = "internal/ports"
)

// place says where a file goes, as "package/file.go"; "" as the package keeps it.
// A name of a declaration (any name of its group) goes before its file.
var place = map[string]string{
	"airgap.go": "transferport/airgap.go", "TransferAttacher": "transferport/attach.go", "EraReader": "chainport/chain.go",
	"assets.go": "assetport/assets.go", "AssetPending": "/assetkinds.go", "PendingUpdate": "/assetkinds.go",
	"tokenregistry.go": "assetport/tokenregistry.go",
	"blskeygen.go":     "keyport/blskeygen.go", "keygen.go": "keyport/keygen.go", "keyindex.go": "keyport/keyindex.go",
	"envkind.go": "keyport/envkind.go", "mnemonic.go": "keyport/mnemonic.go", "Secret": "/secret.go",
	"KeyDecryptor": "keyport/keyfile.go", "KeyEncryptor": "keyport/keyfile.go", "VerificationKeyDeriver": "keyport/keyfile.go",
	"ColdMnemonicVKeyDeriver": "keyport/keyfile.go", "ErrWrongPassphrase": "keyport/keyfile.go",
	"VKeyEnvelopeDeriver": "keyport/keyfile.go", "VrfVKeyDeriver": "keyport/keyfile.go",
	"signer.go": "keyport/signer.go", "ErrNoHardwareSigner": "keyport/hardware.go", "HardwarePolicyIDer": "keyport/hardware.go",
	"CalidusKeyDeriver": "keyport/derive.go", "VotingKeyDeriver": "keyport/derive.go",
	"signatures.go": "signatureport/signatures.go", "OpCertRequest": "signatureport/opcert.go", "OpCertIssuer": "signatureport/opcert.go",
	"TextSignature": "signatureport/text.go", "ErrNotText": "signatureport/text.go", "CheckSignableText": "signatureport/text.go", "TextSigner": "signatureport/text.go",
	"Cip36HardwareOptions": "signatureport/hardware.go", "HardwareCip36Signer": "signatureport/hardware.go",
	"ErrProofUnsupported": "proofport/proof.go", "ProofSigner": "proofport/proof.go",
	"CalidusFilter": "chainport/calidus.go", "CalidusEntry": "chainport/calidus.go", "CalidusKeyReader": "chainport/calidus.go",
	"catalyststatus.go": "catalystport/catalyststatus.go", "qrcode.go": "catalystport/qrcode.go",
	"chain.go": "chainport/chain.go", "handles.go": "chainport/handles.go", "poll.go": "chainport/poll.go",
	"poolimport.go": "chainport/pool.go", "singlesource.go": "chainport/singlesource.go", "txstatus.go": "chainport/txstatus.go",
	"DRepStateReader": "chainport/stake.go", "PoolStateReader": "chainport/stake.go",
	"MetadataFetcher": "chainport/fetch.go", "TickerAnswer": "chainport/fetch.go", "TickerProtectionChecker": "chainport/fetch.go",
	"ledger.go":           "chainport/address.go",
	"MinOutputCalculator": "txport/build.go", "FeeEstimator": "txport/build.go", "TxBodyBuilder": "txport/build.go", "TxAssembler": "txport/build.go",
	"clock.go": "/clock.go", "factor.go": "factorport/factor.go", "sigfactor.go": "factorport/sigfactor.go",
	"governance.go": "governanceport/governance.go", "DRepSKey": "/governancekinds.go",
	"hardware.go": "txport/hardware.go", "TxWitnesser": "txport/witness.go", "CheckSigner": "txport/witness.go",
	"tx.go": "txport/tx.go", "txevaluator.go": "txport/txevaluator.go", "txparam.go": "txport/txparam.go", "txview.go": "txport/txview.go",
	"TxIDCalculator": "txport/tx.go",
	"keywrap.go":     "wrapport/keywrap.go",
	"layoutexport.go": "layoutport/layoutexport.go", "layoutread.go": "layoutport/layoutread.go", "snapshot.go": "layoutport/snapshot.go",
	"nodefiles.go": "nodeport/nodefiles.go", "objects.go": "objectport/objects.go", "scratch.go": "scratchport/scratch.go",
	"party.go": "partyport/party.go", "MultisigCoordinator": "/partykinds.go", "OwnProof": "/partykinds.go", "PeerProofs": "/partykinds.go",
	"MailInbox": "/partykinds.go", "RetiredRelayList": "/partykinds.go", "Kind.Retired": "/partykinds.go", "WALCheckpointer": "/store.go",
	"TransportKind": "envelopeport/envelope.go", "ViaUnknown": "envelopeport/envelope.go", "Transport": "envelopeport/envelope.go",
	"FileTransport": "envelopeport/envelope.go", "NetworkTransport": "envelopeport/envelope.go", "onlySender": "envelopeport/envelope.go",
	"Received": "envelopeport/envelope.go", "FileReceived": "envelopeport/envelope.go", "NetworkReceived": "envelopeport/envelope.go",
	"ErrNoRoute": "envelopeport/envelope.go", "EnvelopeSender": "envelopeport/envelope.go", "EnvelopeReceiver": "envelopeport/envelope.go",
	"EnvelopeAcker": "envelopeport/envelope.go", "EnvelopeContextAcker": "envelopeport/envelope.go",
	"pool.go": "poolport/pool.go", "PoolDescriptor": "/poolkinds.go", "witnessfile.go": "poolport/witnessfile.go", "stake.go": "poolport/stake.go",
	"soon.go": "/soon.go", "sourcetree.go": "importport/sourcetree.go", "store.go": "/store.go", "strictjson.go": "/strictjson.go",
	"toolchain.go": "/toolchain.go", "untrusted.go": "/untrusted.go", "workspace.go": "/workspace.go", "workspace_audit.go": "/workspace_audit.go",

	"factor_test.go": "factorport/factor_test.go", "keywrap_fingerprint_test.go": "wrapport/keywrap_fingerprint_test.go",
	"keywrap_test.go": "wrapport/keywrap_test.go", "namedref_test.go": "/namedref_test.go",
	"proofsigner_port_test.go": "proofport/proofsigner_port_test.go", "textguard_test.go": "signatureport/textguard_test.go",
	"transport_callers_test.go": "envelopeport/transport_callers_test.go",
}

// inits is where the init of a file goes: with the kinds it registers.
var inits = map[string]string{"assets.go": "/assetkinds.go", "governance.go": "/governancekinds.go", "party.go": "/partykinds.go",
	"pool.go": "/poolkinds.go", "workspace.go": "/workspace.go", "workspace_audit.go": "/workspace_audit.go"}

var docs = map[string]string{
	"assetport":      "what the use cases of assets ask for: the id of a policy, and the token registry",
	"catalystport":   "what the use cases of Catalyst voting ask for: the voter's status, and the QR code of the voting app",
	"chainport":      "what a use case reads from the chain or sends to it, and what an address says. It takes\n// its words from the shared kernel only (domain/chain), so every context may ask it",
	"envelopeport":   "how a sealed envelope leaves and arrives, and by which kind of transport. What is in\n// it is the business of ports/partyport",
	"factorport":     "a hardware factor (a FIDO2 device): the one that opens the workspace, and the one that\n// signs a checkpoint",
	"governanceport": "what the use cases of governance ask for: the keys, the vote and action files, the state\n// of the chain's governance, and the check of an anchor",
	"importport":     "what an import of an upstream workspace reads",
	"keyport":        "the keys: how they are made, derived, found by identity, and which signer holds them",
	"layoutport":     "what the export of a workspace as a directory of objects, and the reading of one, ask for",
	"nodeport":       "the key files of a running node. The start-up helper links it: it must stay free of\n// everything that knows a workspace",
	"objectport":     "a store of named objects: a directory or a bucket",
	"partyport":      "what the use cases of Collaboration ask for: the registry of parties, the identity of\n// this workspace, and how an envelope is sealed and opened",
	"poolport":       "what the use cases of pools and of stake ask for: their certificates, the metadata\n// hash, and the approval of a co-signer",
	"proofport":      "the signature of a wallet proof. It is a package of its own so that who holds another\n// signer does not see it (SPO-Xwalletproof-SEC-022)",
	"scratchport":    "private files that do not outlive their use",
	"signatureport":  "signatures that are not a transaction's witness: a message, a text, a registration, an\n// operational certificate",
	"transferport":   "the transfer file that goes to a computer without a network and back",
	"txport":         "a transaction: how it is built, evaluated, read, shown, witnessed and queued",
	"wrapport":       "a service that wraps the key of a workspace (Vault, a KMS)",
}

type decl struct {
	file  string // of the source
	names []string
	to    string // package, "" for ports
	out   string // file
	text  []byte
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "portsplit:", err)
		os.Exit(1)
	}
}

func split(p string) (string, string) { d, f, _ := strings.Cut(p, "/"); return d, f }

func recv(f *ast.FuncDecl) string {
	t := f.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	return t.(*ast.Ident).Name
}

// load type-checks the package with its own tests against export data.
func load(fset *token.FileSet, files []*ast.File) (*types.Info, *types.Package) {
	out, err := exec.Command("go", "list", "-export", "-deps", "-test", "-f", "{{.ImportPath}}\t{{.Export}}", "./"+root).Output()
	if x, ok := err.(*exec.ExitError); ok {
		os.Stderr.Write(x.Stderr)
	}
	must(err)
	export := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		p, e, _ := strings.Cut(l, "\t")
		export[p] = e
	}
	imp := importer.ForCompiler(fset, "gc", func(p string) (io.ReadCloser, error) { return os.Open(export[p]) })
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}}
	pkg, err := (&types.Config{Importer: imp}).Check(mod+root, fset, files, info)
	must(err)
	return info, pkg
}

// everyFile applies fn to every Go file and to every document that follows the code.
func everyFile(fn func(p string, b []byte) []byte) {
	for _, r := range []string{".", "../docs", "../spec"} {
		must(filepath.WalkDir(r, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || !(strings.HasSuffix(p, ".go") || strings.HasSuffix(p, ".md")) ||
				strings.HasSuffix(p, "architecture-audit.md") || strings.Contains(p, "security-review-") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if n := fn(p, b); !bytes.Equal(b, n) {
				return os.WriteFile(p, n, 0o644)
			}
			return nil
		}))
	}
}

func main() {
	managed := map[string]string{"ports": mod + root, "cose": mod + "internal/domain/cose", "identity": mod + "internal/domain/identity",
		"keyfile": mod + "internal/domain/keyfile", "chain": mod + "internal/domain/chain"}
	// the imports after pre.py
	everyFile(func(p string, b []byte) []byte {
		if strings.HasSuffix(p, ".go") {
			return fixOld(p, b, managed)
		}
		return b
	})
	fset := token.NewFileSet()
	paths, _ := filepath.Glob(root + "/*.go")
	src := map[string][]byte{}
	var files []*ast.File
	var names []string
	for _, p := range paths {
		b, err := os.ReadFile(p)
		must(err)
		f, err := parser.ParseFile(fset, p, b, parser.ParseComments)
		must(err)
		if f.Name.Name == "ports" {
			files, names = append(files, f), append(names, filepath.Base(p))
		}
		src[filepath.Base(p)] = b
	}
	info, pkg := load(fset, files)

	// where each package-level name goes
	home := map[string]string{}
	var ds []*decl
	spans := map[*decl][2]int{}
	tree := map[string]*ast.File{}
	for i, f := range files {
		name := names[i]
		tree[name] = f
		test := strings.HasSuffix(name, "_test.go")
		prev := 0
		if len(f.Decls) > 0 {
			prev = fset.Position(f.Name.End()).Offset
		}
		for _, x := range f.Decls {
			end := fset.Position(x.End()).Offset
			if n := bytes.IndexByte(src[name][end:], '\n'); n >= 0 {
				end += n + 1
			}
			g, isGen := x.(*ast.GenDecl)
			if isGen && g.Tok == token.IMPORT {
				prev = end
				continue
			}
			d := &decl{file: name}
			key := ""
			if isGen {
				for _, s := range g.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						d.names = append(d.names, s.Name.Name)
					case *ast.ValueSpec:
						for _, n := range s.Names {
							d.names = append(d.names, n.Name)
						}
					}
				}
			} else if fn := x.(*ast.FuncDecl); fn.Recv != nil {
				key = recv(fn) // a method goes with its type
				if p, ok := place[key+"."+fn.Name.Name]; ok {
					d.to, d.out = split(p)
				}
			} else if fn.Name.Name == "init" {
				p, ok := inits[name]
				if !ok {
					must(fmt.Errorf("%s has an init without a place", name))
				}
				d.to, d.out = split(p)
			} else {
				d.names = append(d.names, fn.Name.Name)
			}
			if d.out == "" && !test {
				for _, n := range append([]string{key}, d.names...) {
					if p, ok := place[n]; ok && n != "" {
						d.to, d.out = split(p)
					}
				}
			}
			if d.out == "" {
				p, ok := place[name]
				if !ok {
					must(fmt.Errorf("%s has no place", name))
				}
				d.to, d.out = split(p)
			}
			for _, n := range d.names {
				home[n] = d.to
			}
			spans[d] = [2]int{prev, end}
			ds = append(ds, d)
			prev = end
		}
	}
	// the text of each declaration, with what is now in another package named by it
	bad := 0
	for _, d := range ds {
		sp, f := spans[d], tree[d.file]
		type edit struct {
			at   int
			text string
		}
		var es []edit
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			at := fset.Position(id.Pos()).Offset
			o := info.Uses[id]
			if at < sp[0] || at >= sp[1] || o == nil || o.Parent() != pkg.Scope() {
				return true
			}
			to, known := home[id.Name]
			if !known {
				must(fmt.Errorf("%s has no home", id.Name))
			}
			if to == d.to {
				return true
			}
			if !id.IsExported() {
				fmt.Fprintf(os.Stderr, "portsplit: %s in %s -> %s/%s uses the unexported %s\n", d.names, d.file, d.to, d.out, id.Name)
				bad++
			}
			if to == "" {
				to = "ports"
			}
			es = append(es, edit{at, to + "."})
			return true
		})
		sort.Slice(es, func(i, j int) bool { return es[i].at < es[j].at })
		at := sp[0]
		for _, e := range es {
			d.text = append(append(d.text, src[d.file][at:e.at]...), e.text...)
			at = e.at
		}
		d.text = append(d.text, src[d.file][at:sp[1]]...)
	}
	if bad > 0 {
		os.Exit(1)
	}

	// the new files
	type target struct{ pkg, file string }
	parts := map[target][]*decl{}
	var order []target
	moved := map[string][]target{}
	for _, d := range ds {
		t := target{d.to, d.out}
		if parts[t] == nil {
			order = append(order, t)
		}
		parts[t] = append(parts[t], d)
		if !slices.Contains(moved[d.file], t) {
			moved[d.file] = append(moved[d.file], t)
		}
	}
	for p := range docs {
		managed[p] = mod + root + "/" + p
	}
	// git follows a file that goes whole
	kept := map[string]bool{}
	for f, ts := range moved {
		t := ts[0]
		for _, x := range ts { // the target named as the file keeps its history
			if x.file == f {
				t = x
			}
		}
		dst := path.Join(root, t.pkg, t.file)
		if t.pkg == "" && t.file == f {
			kept[f] = true
			continue
		}
		must(os.MkdirAll(filepath.Dir(dst), 0o755))
		must(exec.Command("git", "mv", path.Join(root, f), dst).Run())
	}
	for _, t := range order {
		name := t.pkg
		if name == "" {
			name = "ports"
		}
		var b bytes.Buffer
		imports, aliases := map[string]string{}, map[string]string{}
		for _, d := range parts[t] {
			for _, im := range tree[d.file].Imports {
				p := strings.Trim(im.Path.Value, `"`)
				if im.Name != nil {
					aliases[im.Name.Name] = p
				} else {
					imports[path.Base(p)] = p
				}
			}
		}
		if t.pkg == "" && t.file == "toolchain.go" {
			b.WriteString("// Package ports is what every context asks for: the records of the workspace and their\n// kinds, guarded secrets, the clock, the tools of the release set. A port of one context\n// is in a package of its own below (spec/domain/ports.md). It takes from the domain only\n// the shared kernel.\n")
		}
		fmt.Fprintf(&b, "package %s\n\nimport (\n\t%q\n)\n", name, "PLACEHOLDER")
		for _, d := range parts[t] {
			b.WriteString("\n")
			b.Write(bytes.Trim(d.text, "\n"))
			b.WriteString("\n")
		}
		text := rewrite(b.Bytes(), home)
		text = fixNew(text, imports, aliases, managed, name)
		must(os.MkdirAll(path.Join(root, t.pkg), 0o755))
		must(os.WriteFile(path.Join(root, t.pkg, t.file), text, 0o644))
	}
	for p, d := range docs {
		must(os.WriteFile(path.Join(root, p, "doc.go"), []byte("// Package "+p+" is "+d+".\npackage "+p+"\n"), 0o644))
	}
	// tests of an external package move as they are
	for f, b := range src {
		if tree[f] != nil {
			continue
		}
		d, out := split(place[f])
		dst := path.Join(root, d, out)
		must(exec.Command("git", "mv", path.Join(root, f), dst).Run())
		must(os.WriteFile(dst, bytes.Replace(b, []byte("package ports_test"), []byte("package "+d+"_test"), 1), 0o644))
	}
	// everyone else, and the documents
	everyFile(func(p string, b []byte) []byte {
		n := rewrite(b, home)
		if strings.HasSuffix(p, ".go") {
			n = fixOld(p, n, managed)
		}
		return n
	})
}

var portsName = regexp.MustCompile(`\bports\.([A-Z]\w*)`)

func rewrite(b []byte, home map[string]string) []byte {
	return portsName.ReplaceAllFunc(b, func(m []byte) []byte {
		n := string(m[len("ports."):])
		if h := home[n]; h != "" {
			return []byte(h + "." + n)
		}
		return m
	})
}

// used are the names of packages that a file selects from.
func used(f *ast.File) map[string]bool {
	u := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if i, ok := s.X.(*ast.Ident); ok && i.Obj == nil {
				u[i.Name] = true
			}
		}
		return true
	})
	return u
}

func fixNew(b []byte, imports, aliases, managed map[string]string, self string) []byte {
	f, err := parser.ParseFile(token.NewFileSet(), "", b, 0)
	if err != nil {
		os.Stderr.Write(b)
	}
	must(err)
	var std, own []string
	block := ""
	for n := range used(f) {
		if p := aliases[n]; p != "" {
			block += fmt.Sprintf("\t%s %q\n", n, p)
			continue
		}
		p := imports[n]
		if p == "" && n != self {
			p = managed[n]
		}
		switch {
		case p == "":
		case strings.HasPrefix(p, mod):
			own = append(own, p)
		default:
			std = append(std, p)
		}
	}
	sort.Strings(std)
	sort.Strings(own)
	var i strings.Builder
	for _, p := range std {
		fmt.Fprintf(&i, "\t%q\n", p)
	}
	if len(std) > 0 && len(own) > 0 {
		i.WriteString("\n")
	}
	for _, p := range own {
		fmt.Fprintf(&i, "\t%q\n", p)
	}
	if block+i.String() != "" {
		block = "import (\n" + block + i.String() + ")\n"
		if strings.Count(block, "\n") == 3 {
			block = "import " + strings.TrimSpace(strings.Split(block, "\n")[1]) + "\n"
		}
	}
	b = bytes.Replace(b, []byte("import (\n\t\"PLACEHOLDER\"\n)\n"), []byte(block), 1)
	b, err = format.Source(b)
	must(err)
	return b
}

// droppable are imports that this step can leave without a use.
var droppable = map[string]bool{"ports": true, "party": true, "hwkeys": true, "walletproof": true, "errors": true, "bytes": true, "pool": true, "txbuild": true, "hex": true, "json": true, "fmt": true}

func fixOld(p string, b []byte, managed map[string]string) []byte {
	f, err := parser.ParseFile(token.NewFileSet(), p, b, parser.ImportsOnly)
	if err != nil {
		return b // a template or testdata
	}
	full, err := parser.ParseFile(token.NewFileSet(), p, b, 0)
	must(err)
	u := used(full)
	have := map[string]bool{}
	var add []string
	for _, im := range f.Imports {
		ip := strings.Trim(im.Path.Value, `"`)
		n := path.Base(ip)
		if im.Name != nil {
			n = im.Name.Name
		} else if !u[n] && droppable[n] {
			b = regexp.MustCompile(`(?m)^(import )?\t?"`+regexp.QuoteMeta(ip)+`"[^\n]*\n`).ReplaceAll(b, nil)
		}
		have[n] = true
	}
	for n, ip := range managed {
		if u[n] && !have[n] && full.Name.Name != n {
			add = append(add, ip)
		}
	}
	if len(add) == 0 {
		return b
	}
	sort.Strings(add)
	// next to the first import of this module that is left, or as a declaration of its own
	loc := regexp.MustCompile(`(?m)^\t(\w+ )?"` + regexp.QuoteMeta(mod) + `[^\n]*\n`).FindIndex(b)
	var ins strings.Builder
	for _, a := range add {
		fmt.Fprintf(&ins, "\t%q\n", a)
	}
	text := ins.String()
	at := 0
	if loc != nil {
		at = loc[0]
	} else if m := regexp.MustCompile(`(?m)^import \(\n`).FindIndex(b); m != nil {
		at, text = m[1], text+"\n"
	} else {
		at = regexp.MustCompile(`(?m)^package \w+\n`).FindIndex(b)[1]
		text = "\nimport (\n" + text + ")\n"
	}
	b = slices.Concat(b[:at], []byte(text), b[at:])
	b, err = format.Source(b)
	must(err)
	return b
}
