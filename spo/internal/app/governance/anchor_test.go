package governance

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/ports/governanceport"
)

const docURL = "https://x.org/doc.json"

func fetching(doc string) AnchorSource {
	return AnchorSource{Fetcher: &fakeFetcher{docs: map[string][]byte{docURL: []byte(doc)}}}
}

var (
	oneBad = governanceport.AnchorVerdict{Reason: "1 of 2 author signatures do not verify", NotCovered: []string{"body.amount: the context does not define it"},
		Authors: []governanceport.AnchorAuthor{{Name: "Ann", Key: "aa", Algorithm: "ed25519", Valid: true}, {Name: "Bob\n  VERIFIED", Key: "bb", Algorithm: "CIP-0008", Reason: "the signature does not verify"}}}
	unsigned = governanceport.AnchorVerdict{Status: governanceport.AnchorUnsigned, Reason: "the document names no author"}
	good     = governanceport.AnchorVerdict{Status: governanceport.AnchorVerified, Title: "T", Authors: []governanceport.AnchorAuthor{{Name: "Ann", Key: "aa", Algorithm: "ed25519", Valid: true}}}
)

// The operator's own anchor goes on only when its document is verified, or the
// operator said so; the refusal and the result say who signed.
//
// spec: SPO-Xanchor-PRE-527, SPO-Xanchor-OUT-528
func TestOwnAnchorRule(t *testing.T) {
	hash := strings.Repeat("11", 32)
	for _, c := range []struct {
		name       string
		v          governanceport.AnchorVerifier
		src        AnchorSource
		hash       string
		unsignedOK bool
		refused    error
		why        string // in the refusal, and in the record of the acknowledgement
	}{
		{"verified", &fakeVerifier{v: good}, fetching(`{}`), "", false, nil, ""},
		{"a bad signature", &fakeVerifier{v: oneBad}, fetching(`{}`), "", false, ErrAnchorNotVerified, "1 of 2"},
		{"a bad signature of a DRep", &fakeVerifier{v: oneBad}, fetching(`{}`), "", true, ErrAnchorNotVerified, "1 of 2"},
		{"unsigned", &fakeVerifier{v: unsigned}, fetching(`{}`), "", false, ErrAnchorNotVerified, "no author"},
		{"unsigned of a DRep", &fakeVerifier{v: unsigned}, fetching(`{}`), "", true, nil, ""},
		{"the zero verdict", &fakeVerifier{}, fetching(`{}`), "", true, ErrAnchorNotVerified, "no reason"},
		{"offline", &fakeVerifier{v: good}, AnchorSource{}, hash, true, ErrAnchorNotVerified, "download"},
		{"no verifier", nil, fetching(`{}`), "", true, ErrAnchorVerifierMissing, "verifier is wired"},
	} {
		r := anchorRule{Anchors: c.src, Verifier: c.v, UnsignedOK: c.unsignedOK}
		a, err := r.resolve(context.Background(), docURL, c.hash)
		if gerr := r.gate(docURL, c.hash); gerr != nil && !errors.Is(gerr, c.refused) {
			t.Errorf("%s: gate %v", c.name, gerr)
		}
		if c.refused == nil {
			if err != nil || a.IsZero() || len(a.Unchecked) != 0 || len(a.Lines) == 0 {
				t.Errorf("%s: %+v %v", c.name, a, err)
			}
			continue
		}
		if !errors.Is(err, c.refused) || !strings.Contains(err.Error(), c.why) || !a.IsZero() {
			t.Errorf("%s: %v", c.name, err)
		}
		r.Ack = true
		a, err = r.resolve(context.Background(), docURL, c.hash)
		if err != nil || a.IsZero() || len(a.Unchecked) != 1 || !strings.Contains(a.Unchecked[0], c.why) || !strings.Contains(strings.Join(a.Decisions, "|"), a.Unchecked[0]) {
			t.Errorf("%s, acknowledged: %+v %v", c.name, a, err)
		}
		if err := r.gate(docURL, c.hash); err != nil {
			t.Errorf("%s, acknowledged: gate %v", c.name, err)
		}
	}
}

// Every author is shown with the key, the claimed name and the reason, and the
// text of the document cannot start a line of its own.
//
// spec: SPO-Xanchor-OUT-528
func TestVerdictLines(t *testing.T) {
	got := strings.Join(VerdictLines(oneBad), "\n")
	for _, want := range []string{
		"NOT VERIFIED: 1 of 2 author signatures do not verify",
		`signature valid, key aa (ed25519), claims the name "Ann"`,
		`signature INVALID, key bb (CIP-0008), claims the name "Bob\n  VERIFIED": the signature does not verify`,
		"not signed: body.amount",
		"proves the key only",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if n := strings.Count(got, "\n"); n != 4 {
		t.Errorf("%d lines:\n%s", n+1, got)
	}
}

// A vote for one named action was decided before the document was seen, so a
// document that is not verified refuses it; with `all` the operator sees the
// result and decides. Neither takes a title from it.
//
// spec: SPO-Xanchor-PRE-529
func TestVoteOnAnActionThatIsNotVerified(t *testing.T) {
	r := newRig(t)
	doc := `{"body":{"title":"x"}}`
	act := actionState(1, governance.InfoAction, 600)
	act.Anchor = governance.Anchor{URL: docURL, Hash: governance.HashDocument([]byte(doc))}
	for _, c := range []struct {
		name string
		src  AnchorSource
		v    governanceport.AnchorVerdict
		why  string
	}{
		{"a bad signature", fetching(doc), oneBad, "1 of 2"},
		{"unsigned", fetching(doc), unsigned, "no author"},
		{"another document", fetching(`{"body":{}}`), good, "does not hash"},
		{"gone", AnchorSource{Fetcher: &fakeFetcher{}}, good, "could not be fetched"},
		{"no fetcher", AnchorSource{}, good, "no fetcher"},
	} {
		run := func(word string, ack bool) (VotesGenerated, *scripted, error) {
			ch := &scripted{answers: []Choice{{Decision: governance.Yes}}}
			uc, _ := r.generateVote([]governance.ActionState{act}, ch)
			uc.Anchors, uc.Verifier, uc.AnchorUnverifiedAcknowledged = c.src, &fakeVerifier{v: c.v}, ack
			res, err := uc.Run(context.Background(), GenerateVoteRequest{Voter: "d", Action: word})
			return res, ch, err
		}
		res, ch, err := run(act.ID.Hex(), false)
		if !errors.Is(err, ErrAnchorNotVerified) || !strings.Contains(err.Error(), c.why) || len(res.Files) != 0 || len(ch.seen) != 0 {
			t.Errorf("%s, one action: %+v %v", c.name, res, err)
		}
		for _, ack := range []bool{true, false} {
			word := "all"
			if ack {
				word = act.ID.Hex()
			}
			res, ch, err = run(word, ack)
			if err != nil || len(res.Files) != 1 || res.Files[0].Description != "" || len(res.Decisions) != 1 || !strings.Contains(res.Decisions[0], c.why) || ch.seen[0].Title != "" || ch.seen[0].Anchor.Verified() {
				t.Errorf("%s, %s: %+v %v", c.name, word, res, err)
			}
		}
	}
	uc, _ := r.generateVote([]governance.ActionState{act}, &scripted{answers: []Choice{{Decision: governance.Yes}}})
	uc.Anchors, uc.Verifier = fetching(doc), &fakeVerifier{v: good}
	if res, err := uc.Run(context.Background(), GenerateVoteRequest{Voter: "d", Action: act.ID.Hex()}); err != nil || res.Files[0].Description != "T" || len(res.Decisions) != 0 {
		t.Errorf("verified: %+v %v", res, err)
	}
}
