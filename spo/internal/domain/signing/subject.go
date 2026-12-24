package signing

import (
	"strconv"
	"strings"
)

// Subject is what an envelope of the outbox is about, in one word that the mail stores
// and compares and never reads: the slot of a session, by the session's wire id in
// hex. It is stored, so its form stays. An envelope about no session has "".
func Subject(session string, slot int) string {
	if session == "" && slot == 0 {
		return ""
	}
	return session + "/" + strconv.Itoa(slot)
}

// ReadSubject is the session and the slot that Subject was given. It refuses nothing:
// a word that Subject did not make is a session's id as a whole.
func ReadSubject(s string) (session string, slot int) {
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		if n, err := strconv.Atoi(s[i+1:]); err == nil {
			return s[:i], n
		}
	}
	return s, 0
}
