package session

import (
	"os"
	"regexp"
	"testing"
)

// A session must decide nothing for the operator. Everything that approves,
// declines, signs, answers, confirms or submits is a method of the use cases it
// holds, so the check is that its source names none of them.
//
// spec: SPO-Xmail-SEC-003
func TestSessionCallsNoUseCaseThatDecides(t *testing.T) {
	b, err := os.ReadFile("session.go")
	if err != nil {
		t.Fatal(err)
	}
	bad := regexp.MustCompile(`\.(Approve|Refuse|AnswerProof|AcceptRotation|RejectRotation|RotateIdentity|RotateDelivering|RequestSignatures|CompleteNow|Complete|Submit|Witness|SignerFor|SetProof|DropOffer|QueueMail|AskProof|Reauthenticate|Local|Seal)\(`)
	if m := bad.FindAll(b, -1); len(m) > 0 {
		t.Errorf("the session calls %q", m)
	}
	if !bad.MatchString("s.Signer.Approve(ctx, a)") {
		t.Error("the check finds nothing")
	}
}
