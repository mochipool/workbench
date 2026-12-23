package governance

import (
	"context"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"
)

// anchorDecision is what a run that goes on without a verified document records.
const anchorDecision = "the anchor document was not verified (acknowledged): "

// ownAnchor is the anchor the operator puts into a transaction or a file.
type ownAnchor struct {
	governance.Anchor
	// Lines say who signed the document, for the operator.
	Lines []string
	// Unchecked says that the document is not verified, when that was acknowledged;
	// Decisions holds it too, with the other decisions on the anchor.
	Unchecked, Decisions []string
}

// anchorRule is the policy for the operator's own anchor: its document must be
// verified, or the operator acknowledged that it is not.
type anchorRule struct {
	Anchors  AnchorSource
	Verifier governanceport.AnchorVerifier
	Ack      bool
	// UnsignedOK accepts a document that names no author: CIP-119 has none for a
	// DRep's metadata, which the DRep key vouches for by registering the hash.
	UnsignedOK bool
}

// gate refuses, before anything is read or fetched, an anchor that this
// composition can never verify.
func (r anchorRule) gate(url, hash string) error {
	switch {
	case url == "" || r.Ack:
		return nil
	case r.Verifier == nil:
		return ErrAnchorVerifierMissing
	case r.Anchors.Fetcher == nil && hash != "":
		return fmt.Errorf("%w: this mode downloads no documents, so nobody looked at %s", ErrAnchorNotVerified, url)
	}
	return nil
}

// resolve fetches, hashes and verifies the document of the anchor words. The zero
// anchor has nothing to verify.
//
// spec: SPO-Xanchor-PRE-527, SPO-Xanchor-OUT-528, SPO-21b-EXT-003, SPO-23e-PRE-003, SPO-24a-EXT-002, SPO-25a-EXT-003
func (r anchorRule) resolve(ctx context.Context, url, hash string) (ownAnchor, error) {
	a, err := r.Anchors.Resolve(ctx, url, hash)
	if err != nil || a.Anchor.IsZero() {
		return ownAnchor{}, err
	}
	out := ownAnchor{Anchor: a.Anchor}
	if a.GivenHashDiffered {
		out.Decisions = append(out.Decisions, "the given anchor hash differed from the document's and was replaced")
	}
	why := ""
	switch {
	case r.Verifier == nil:
		if !r.Ack {
			return ownAnchor{}, ErrAnchorVerifierMissing
		}
		why = "no verifier is wired"
	case !a.Fetched:
		why = "it was not downloaded"
	default:
		v := r.Verifier.VerifyAnchor(a.Doc)
		out.Lines = VerdictLines(v)
		if v.Status != governanceport.AnchorVerified && (v.Status != governanceport.AnchorUnsigned || !r.UnsignedOK) {
			why = v.Reason
			if why == "" {
				why = "no reason was given"
			}
		}
	}
	if why == "" {
		return out, nil
	}
	if !r.Ack {
		return ownAnchor{}, notVerified(why, out.Lines)
	}
	out.Unchecked = []string{anchorDecision + why}
	out.Decisions = append(out.Decisions, out.Unchecked...)
	return out, nil
}

// notVerified is the refusal, with every author and part that did not verify.
func notVerified(why string, lines []string) error {
	err := fmt.Errorf("%w: %s", ErrAnchorNotVerified, why)
	for _, l := range lines {
		err = fmt.Errorf("%w\n  %s", err, l)
	}
	return err
}

// VerdictLines says in words what a verdict holds: the result, each author with
// the key that signed, and each part no signature covers. The words of the
// document in it (names, field names) are not cleaned for a terminal.
//
// spec: SPO-Xanchor-OUT-528
func VerdictLines(v governanceport.AnchorVerdict) []string {
	var out []string
	switch v.Status {
	case governanceport.AnchorVerified:
		out = append(out, fmt.Sprintf("VERIFIED: %s, over the whole text", count(len(v.Authors), "author signature")))
	case governanceport.AnchorUnsigned:
		out = append(out, "UNSIGNED: "+v.Reason)
	default:
		out = append(out, "NOT VERIFIED: "+v.Reason)
	}
	for _, a := range v.Authors {
		word, tail := "signature INVALID", ": "+a.Reason
		if a.Valid {
			word, tail = "signature valid", ""
		}
		key := "no key"
		if a.Key != "" {
			key = "key " + a.Key
		}
		alg := ""
		if a.Algorithm != "" {
			alg = " (" + a.Algorithm + ")"
		}
		out = append(out, fmt.Sprintf("%s, %s%s, claims the name %q%s", word, key, alg, a.Name, tail))
	}
	for _, g := range v.NotCovered {
		out = append(out, "not signed: "+g)
	}
	if len(v.Authors) > 0 {
		out = append(out, "a signature proves the key only: anybody can write any name, so compare the key with one you have from the author")
	}
	return out
}

func count(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// AnchorCheck is the outcome of the check of an anchor that is on chain.
type AnchorCheck struct {
	Checked   bool
	Reason    string // why it was not checked, or what failed
	HashMatch bool
	// Verdict is set when the document hashes to the anchor's hash and a verifier
	// is wired.
	Verdict *governanceport.AnchorVerdict
	// Unverified records the decision to go on without a verifier.
	Unverified string
}

// Verified: the document is the one on chain and every signature is valid.
func (c AnchorCheck) Verified() bool {
	return c.HashMatch && c.Verdict != nil && c.Verdict.Status == governanceport.AnchorVerified
}

// Why says why it is not verified.
func (c AnchorCheck) Why() string {
	switch {
	case c.Verified():
		return ""
	case c.Reason != "":
		return c.Reason
	case c.Verdict != nil && c.Verdict.Reason != "":
		return c.Verdict.Reason
	case c.Unverified != "":
		return c.Unverified
	}
	return "it was not checked"
}

// Lines says it in words, as VerdictLines.
func (c AnchorCheck) Lines() []string {
	if c.Verdict != nil {
		return VerdictLines(*c.Verdict)
	}
	return []string{"NOT VERIFIED: " + c.Why()}
}

// check looks at an anchor that is on chain. It refuses only when no verifier is
// wired and that is not acknowledged; every other failure is in the result.
func (s AnchorSource) check(ctx context.Context, v governanceport.AnchorVerifier, ack bool, url string, matches func(hash [32]byte) bool) (AnchorCheck, error) {
	if s.Fetcher == nil {
		return AnchorCheck{Reason: "not checked: no fetcher in this mode"}, nil
	}
	if v == nil && !ack {
		return AnchorCheck{}, ErrAnchorVerifierMissing
	}
	doc, err := s.Fetcher.Fetch(ctx, url)
	if err != nil {
		if ctx.Err() != nil {
			return AnchorCheck{}, ctx.Err()
		}
		return AnchorCheck{Checked: true, Reason: "the document could not be fetched: " + err.Error()}, nil
	}
	out := AnchorCheck{Checked: true, HashMatch: matches(governance.HashDocument(doc))}
	switch {
	case !out.HashMatch:
		// The signatures of another document say nothing about this anchor.
		out.Reason = "the document does not hash to the registered anchor hash"
	case v == nil:
		out.Unverified = "the anchor document was not verified (no verifier wired, acknowledged)"
	default:
		vd := v.VerifyAnchor(doc)
		out.Verdict = &vd
	}
	return out, nil
}
