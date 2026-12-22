package tui

// The help screen: what every key does, by screen.
var helpText = []string{
	"Everywhere outside a form or a conversation",
	"  1 commands   2 inbox   3 outbox   4 peers   5 activity   6 the running command",
	"  s start or stop the session    o lists without a connection",
	"  / search commands    q quit    ctrl+l lock the screen    ? this help",
	"",
	"Lists: up/down, pgup/pgdn, home/end; enter opens",
	"  Inbox    enter open (a request: its review)   r reply   d delete",
	"  Outbox   t send again",
	"  Peers    enter conversation   i details   c ask for wallet proof   h handle",
	"           e write your link card   a add a peer   x revoke",
	"  In the inbox ! waits for your decision, * is unread.",
	"",
	"Conversation: type, enter sends, up/down read, esc back",
	"",
	"Output of a command: up/down, pgup/pgdn scroll; n next steps it names;",
	"  e run again; esc back. A signing approval takes y only after",
	"  you had all of it on the screen.",
	"",
	"Form: tab/down next, up previous, space switches, ctrl+r run, ctrl+o file",
	"  ctrl+n list names, esc leaves the form",
}
