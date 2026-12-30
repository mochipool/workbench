package effect

import "fmt"

// Signature is one line of the footer of a board: who has to sign, and whether they did.
type Signature struct {
	Who    string // a name: of a peer, or of the key
	As     string // what the key is: "stake key of an owner"
	Signed bool
	// Declined: who was asked answered no.
	Declined bool
	// Note says how a signature that is missing comes: "asked over the session".
	Note string
}

// Signatures is the footer: the signatures that a transaction needs and has.
type Signatures struct {
	Lines []Signature
	// Needed is how many are enough. Zero: all of them.
	Needed int
	// Partial: the lines are not all that the transaction needs, because whoever shows
	// them was asked for one signature and does not know of the others.
	Partial bool
}

// Count is how many are in, of how many that are needed.
func (s Signatures) Count() (have, need int) {
	need = len(s.Lines)
	if s.Needed > 0 && s.Needed < need {
		need = s.Needed
	}
	for _, l := range s.Lines {
		if l.Signed {
			have++
		}
	}
	return min(have, need), need
}

// Complete reports that no other signature is needed.
func (s Signatures) Complete() bool { have, need := s.Count(); return have == need }

// Waiting names who has not signed, while somebody has to.
func (s Signatures) Waiting() []string {
	if s.Complete() {
		return nil
	}
	var out []string
	for _, l := range s.Lines {
		if !l.Signed {
			out = append(out, l.Who)
		}
	}
	return out
}

// Head is the line over them.
func (s Signatures) Head() string {
	if s.Partial {
		return "Signatures: yours is asked for now"
	}
	have, need := s.Count()
	t := fmt.Sprintf("Signatures: %d of %d", have, need)
	if need < len(s.Lines) {
		t += fmt.Sprintf(" (any %d of these %d people)", need, len(s.Lines))
	}
	if have == need {
		return t + ", complete"
	}
	return t
}

// Rows are the lines, each with a mark that needs no colour to be read.
func (s Signatures) Rows() []string {
	var out []string
	done := s.Complete()
	for _, l := range s.Lines {
		mark, state := "[ ]", "waiting"
		switch {
		case l.Signed:
			mark, state = "[x]", "signed"
		case done:
			state = "not needed any more"
		case l.Declined:
			mark, state = "[-]", "DECLINED, ask again or ask somebody else"
		case l.Note != "":
			state += ", " + l.Note
		}
		out = append(out, fmt.Sprintf("%s %s (%s): %s", mark, l.Who, l.As, state))
	}
	return out
}
