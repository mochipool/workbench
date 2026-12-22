package party

import (
	"unicode"
	"unicode/utf8"
)

// The messages of the mail between two parties that are not about one
// transaction (SPO-Xmail-IF-001, IF-010, IF-011).

// MaxNoteBytes bounds the text of a note.
const MaxNoteBytes = 4096

// Note is a plain-text message from one operator to another. [text]. It is
// shown and nothing else: no code decides from it.
type Note struct{ Text string }

func (Note) Type() Type { return TypeNote }

// Validate takes 1 to MaxNoteBytes bytes of UTF-8 with no control character but
// a newline and a tab. A reader still renders it as untrusted text: characters
// that hide or reorder text are not control characters.
//
// spec: SPO-Xmail-IF-001
func (m Note) Validate() error {
	if len(m.Text) == 0 || len(m.Text) > MaxNoteBytes {
		return bad("a note of %d bytes, want 1 to %d", len(m.Text), MaxNoteBytes)
	}
	if !utf8.ValidString(m.Text) {
		return bad("a note that is not UTF-8")
	}
	blank := true
	for _, r := range m.Text {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return bad("a note with a control character")
		}
		blank = blank && unicode.IsSpace(r)
	}
	if blank {
		return bad("a note with no text")
	}
	return nil
}

// WalletBinding offers a newer wallet binding of the sender's own device: the
// COSE_Sign1 and the COSE_Key of `party bind`. [statement, key].
type WalletBinding struct{ Statement, Key []byte }

func (WalletBinding) Type() Type        { return TypeWalletBinding }
func (m WalletBinding) Validate() error { return checkStatement(m.Statement, m.Key) }

// WalletRevoke carries a revoke that a wallet key signed: of one device, or of
// every device of that key. [statement, key]. It is the wallet's word, whoever
// delivers it, so an operator who lost a device can send it from another.
type WalletRevoke struct{ Statement, Key []byte }

func (WalletRevoke) Type() Type        { return TypeWalletRevoke }
func (m WalletRevoke) Validate() error { return checkStatement(m.Statement, m.Key) }

// checkStatement bounds a signed statement as a proof answer's are.
func checkStatement(st, key []byte) error {
	if len(st) == 0 || len(st) > MaxProofStatementBytes || len(key) == 0 || len(key) > MaxProofKeyBytes {
		return bad("wallet statement of %d bytes with a key of %d", len(st), len(key))
	}
	return nil
}
