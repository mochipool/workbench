// Package cip100 checks the author signatures of a governance metadata document
// (CIP-100, and CIP-108, CIP-119, CIP-136 and CIP-169 that extend it). An author
// signs the blake2b-256 hash of the canonicalised body: the body read as JSON-LD
// with the document's own @context, turned into RDF statements and written in the
// canonical order of URDNA2015. The package does that with the part of JSON-LD
// that these documents use and refuses everything else, so what it cannot read is
// "not verified" and never "verified". It has no network: a context that is a link
// is taken from the built-in copies of the CIP contexts, or the document is
// refused.
//
// The document is hostile input. Its size, its nesting, its authors, its
// statements and the work of the canonicalisation are bounded.
package cip100

import (
	"crypto/ed25519"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"

	"github.com/mochipool/workbench/spo/internal/domain/cose"
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"
)

// MaxAuthors is the most author entries a document may have.
const MaxAuthors = 64

//go:embed contexts/*.jsonld
var contextFiles embed.FS

// builtin are the published contexts of the CIPs, each pinned by the SHA-256 of
// its file (contexts/README.md says where they are from). A wrong copy could not
// make a false signature pass: it changes the hash the signature is checked
// against.
var builtin = map[string]struct{ file, sha256 string }{
	"CIP-0100/cip-0100.common.jsonld": {"cip-0100.common.jsonld", "1ee00a3a195db49922da31f277213a796b4065a9b6c1147db177cc07cbc3e8a8"},
	"CIP-0108/cip-0108.common.jsonld": {"cip-0108.common.jsonld", "84773eeac783657032d67cd867460039902da57495ea4ce549de619ffdf6270f"},
	"CIP-0119/cip-0119.common.jsonld": {"cip-0119.common.jsonld", "e697b25bd1ec1cf3fa4bfd1383ff19cd6dab6ab780e08aed723371b02c2b6b91"},
	"CIP-0136/cip-136.common.jsonld":  {"cip-136.common.jsonld", "b519b201ee2b598765e07f927e7f33cc1a9a6f6a695d4d2a20e62c565124e820"},
	"CIP-0169/cip-0169.common.jsonld": {"cip-0169.common.jsonld", "5b1fba4637611fc1789b1683098f8b5cd1cbe5b513c3b6a22c72859eee15ddec"},
}

// The places a link to a CIP context points at.
var contextBases = []string{
	"https://raw.githubusercontent.com/cardano-foundation/CIPs/master/",
	"https://raw.githubusercontent.com/cardano-foundation/CIPs/refs/heads/master/",
	"https://github.com/cardano-foundation/CIPs/raw/master/",
	"https://github.com/cardano-foundation/CIPs/blob/master/",
}

func builtinContext(link string) (value, error) {
	for _, base := range contextBases {
		name, ok := strings.CutPrefix(link, base)
		if !ok {
			continue
		}
		c, ok := builtin[name]
		if !ok {
			break
		}
		b, err := contextFiles.ReadFile("contexts/" + c.file)
		if err != nil {
			return value{}, err
		}
		if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != c.sha256 {
			return value{}, fmt.Errorf("the built-in copy of %s is not the pinned one", c.file)
		}
		return parse(b)
	}
	return value{}, fmt.Errorf("%w: %s", errRemote, clip(link))
}

// rootScope opens the @context of a document. A document without one is read
// with the CIP-100 context, as CIP-100 says. Links are allowed here only.
func rootScope(doc *object) (*scope, error) {
	ctx, ok := doc.get("@context")
	if !ok {
		ctx = value{kind: kString, str: contextBases[0] + "CIP-0100/cip-0100.common.jsonld"}
	}
	all := []value{ctx}
	if ctx.kind == kArray {
		all = ctx.arr
	}
	if len(all) > maxScopes/3 {
		return nil, errors.New("the document has too many contexts")
	}
	var s *scope
	for _, c := range all {
		if c.kind == kString {
			var err error
			if c, err = builtinContext(c.str); err != nil {
				return nil, err
			}
		}
		var err error
		if s, err = s.open(c); err != nil {
			return nil, err
		}
	}
	if s == nil {
		return nil, errors.New("the document has an empty context")
	}
	return s, nil
}

// bodyHash is the hash the authors sign, with the canonical text it is made of
// and the parts of the body it does not cover.
func bodyHash(doc *object) (hash [32]byte, text string, gaps []string, err error) {
	body, ok := doc.get("body")
	if !ok {
		return hash, "", nil, errors.New("the document has no body")
	}
	s, err := rootScope(doc)
	if err != nil {
		return hash, "", nil, err
	}
	x, err := expandBody(s, body)
	if err != nil {
		return hash, "", nil, err
	}
	text, _, err = canonicalise(x.quads)
	if err != nil {
		return hash, "", nil, err
	}
	return blake2b.Sum256([]byte(text)), text, x.gaps, nil
}

// Verifier implements governanceport.AnchorVerifier.
type Verifier struct{}

var _ governanceport.AnchorVerifier = Verifier{}

// VerifyAnchor checks a document. It says "verified" only when there is at least
// one author, every author's signature verifies, and the signatures cover the
// whole body.
//
// spec: SPO-Xanchor-SEC-520, SPO-Xanchor-SEC-521, SPO-Xanchor-SEC-522, SPO-Xanchor-SEC-523, SPO-Xanchor-SEC-524, SPO-Xanchor-EXT-525
func (Verifier) VerifyAnchor(raw []byte) governanceport.AnchorVerdict {
	no := func(err error) governanceport.AnchorVerdict {
		return governanceport.AnchorVerdict{Status: governanceport.AnchorNotVerified, Reason: err.Error()}
	}
	v, err := parse(raw)
	if err != nil {
		return no(err)
	}
	if v.kind != kObject {
		return no(errors.New("the document is not a JSON object"))
	}
	doc := v.obj
	authors, given := doc.get("authors")
	if given && authors.kind != kArray {
		return no(errors.New("the authors are not a list"))
	}
	if len(authors.arr) > MaxAuthors {
		return no(fmt.Errorf("the document names more than %d authors", MaxAuthors))
	}
	if body, ok := doc.get("body"); !ok || body.kind != kObject {
		return no(errors.New("the document has no body object"))
	}
	if len(authors.arr) == 0 {
		return governanceport.AnchorVerdict{Status: governanceport.AnchorUnsigned, Reason: "the document names no author, so nobody signed it"}
	}
	if alg, _ := doc.get("hashAlgorithm"); alg.kind != kString || alg.str != "blake2b-256" {
		return no(errors.New("the document's hashAlgorithm is not blake2b-256"))
	}
	hash, _, gaps, err := bodyHash(doc)
	if err != nil {
		out := no(fmt.Errorf("the signed text could not be worked out: %w", err))
		for _, a := range authors.arr {
			au, _ := readAuthor(a)
			au.Reason = "not checked"
			out.Authors = append(out.Authors, au)
		}
		return out
	}
	out := governanceport.AnchorVerdict{Status: governanceport.AnchorVerified, NotCovered: gaps}
	keys := map[string]bool{}
	bad := 0
	for _, a := range authors.arr {
		au, sig := readAuthor(a)
		if au.Reason == "" && keys[au.Key] {
			au.Reason = "the same key signs twice"
		}
		if au.Reason == "" {
			keys[au.Key] = true
			au.Reason = checkWitness(au, sig, hash)
		}
		if au.Valid = au.Reason == ""; !au.Valid {
			bad++
		}
		out.Authors = append(out.Authors, au)
	}
	switch {
	case bad > 0:
		out.Status, out.Reason = governanceport.AnchorNotVerified, fmt.Sprintf("%d of %d author signatures do not verify", bad, len(out.Authors))
	case len(gaps) > 0:
		out.Status, out.Reason = governanceport.AnchorNotVerified, "the signatures do not cover the whole body"
	}
	if out.Status == governanceport.AnchorVerified {
		body, _ := doc.get("body")
		if t, _ := body.obj.get("title"); t.kind == kString {
			out.Title = t.str
		}
	}
	return out
}

// readAuthor reads one entry of the authors; Reason says why it cannot be checked.
func readAuthor(a value) (governanceport.AnchorAuthor, []byte) {
	var out governanceport.AnchorAuthor
	fail := func(why string) (governanceport.AnchorAuthor, []byte) { out.Reason = why; return out, nil }
	if a.kind != kObject {
		return fail("the author entry is not an object")
	}
	if n, ok := a.obj.get("name"); ok {
		if n.kind != kString {
			return fail("the author's name is not text")
		}
		out.Name = clip(n.str)
	}
	w, ok := a.obj.get("witness")
	if !ok || w.kind != kObject {
		return fail("there is no signature")
	}
	alg, _ := w.obj.get("witnessAlgorithm")
	key, _ := w.obj.get("publicKey")
	sig, _ := w.obj.get("signature")
	if alg.kind != kString || key.kind != kString || sig.kind != kString {
		return fail("the witness has no algorithm, public key or signature")
	}
	out.Algorithm = clip(alg.str)
	kb, err := hex.DecodeString(key.str)
	if err != nil || len(kb) != ed25519.PublicKeySize {
		return fail("the public key is not 64 hexadecimal digits")
	}
	out.Key = hex.EncodeToString(kb)
	sb, err := hex.DecodeString(sig.str)
	if err != nil {
		return fail("the signature is not hexadecimal")
	}
	return out, sb
}

// checkWitness returns why a signature does not verify, empty when it does.
func checkWitness(a governanceport.AnchorAuthor, sig []byte, hash [32]byte) string {
	pub, _ := hex.DecodeString(a.Key) // readAuthor wrote it
	switch a.Algorithm {
	case "ed25519":
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, hash[:], sig) {
			return "the signature does not verify"
		}
	case "CIP-0008", "CIP-0030":
		// The key must also be of the address in the message, as cardano-signer
		// demands.
		if _, err := cose.VerifyCip8(sig, cose.EncodeKey(pub), hash[:], true); err != nil {
			return "the wallet signature does not verify (" + strings.TrimPrefix(err.Error(), "cose: ") + ")"
		}
	default:
		return "its algorithm is not one spo can check (ed25519, CIP-0008)"
	}
	return ""
}
