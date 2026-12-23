package tui

import (
	"regexp"
	"strings"

	"github.com/mochipool/workbench/spo/internal/adapters/tui/theme"
	"github.com/mochipool/workbench/spo/internal/adapters/tui/ui"
)

// The questions: a command's own (a confirmation, a passphrase, a line), drawn
// as a sheet under the output it is about (runView), and the passphrase that
// lists the names, drawn as a dialog alone on the body.
//
// spec: SPO-Xmail-IF-721, SPO-Xmail-SEC-721

// hiddenMask is what stands for a secret being typed: the same few bullets
// whatever was typed, and nothing when nothing was, so that the screen tells
// that typing arrived and never how much of it. The secret itself stays in the
// masked input (input.go), which is never drawn.
const hiddenMask = "••••••"

func (m *maskedInput) hidden() string {
	if m.empty() {
		return ""
	}
	return hiddenMask
}

// hiddenWords is what a secret's field or question says of its typing.
const hiddenWords = "hidden: not shown, not even its length"

// signsWords are the words of a question that approves or signs, by which it
// carries the network it would act on.
var signsWords = regexp.MustCompile(`(?i)\b(sign|approv|submit)`)

// signs reports that the question approves or signs: one of the approval of a
// signing request, or one whose own words say so. It decides nothing; it only
// puts the network on the question.
func (r *runState) signs(p *promptState) bool {
	if r.node != nil && r.node.pathString() == "party approve" {
		return true
	}
	return signsWords.MatchString(CleanLine(p.text))
}

// networkBadge is the network a question that approves or signs carries in its
// title: on mainnet in the danger tone with its words, elsewhere its name in a
// neutral badge. It is the network of the header (Status.Network); with none
// known it is nothing.
func (m *model) networkBadge() string {
	n := strings.TrimSpace(CleanLine(m.status.Network))
	switch {
	case n == "":
		return ""
	case strings.EqualFold(n, "mainnet"):
		return ui.Pill(m.th, "MAINNET: real funds", theme.Danger)
	}
	return ui.Pill(m.th, n, theme.Neutral)
}

// questionRows breaks a command's question to w columns, whole and anywhere, as
// it was broken before the sheet: the question has no scroll bar beside it, so
// it takes the whole width, and broken at w it never takes more rows than at
// the narrower width the command was told (guiTerminal.Size), which laid its
// block out for that many.
func questionRows(q string, w int) []string {
	return wrap(CleanLine(q), w)
}

// promptSheet is a command's question as a sheet under the output, w columns
// wide: the rule with its title (and the network, when it signs), the question
// whole, and the answer with the keys. It takes the rows of the question and two
// more, as guiTerminal.Size says.
func (m *model) promptSheet(r *runState, p *promptState, w int) []string {
	t := m.th
	title := "Question from the command"
	ans := p.line.view()
	if p.secret {
		title, ans = "Secret · "+hiddenWords, p.mask.hidden()
	}
	badge := ""
	if r.signs(p) {
		badge = m.networkBadge()
	}
	var body []string
	for _, l := range questionRows(p.text, w) {
		body = append(body, t.Prompt.Render(l))
	}
	hints := []ui.Hint{bindingHint(km.Prompt.Answer), hintAs(km.Prompt.Cancel, "cancel")}
	return ui.Sheet(t, title, badge, body, "> "+ans+ui.Cursor(t), hints, w)
}

// unlockView is the passphrase modal that lets the names be listed: a dialog
// alone on the body, so that nothing behind it is drawn while it is open.
func (m *model) unlockView() ([]string, keys) {
	t := m.th
	u := m.unlock
	w := ui.ContentWidth(m.w)
	bw := min(w, 68)
	inner := bw - 4
	var body []string
	for _, l := range wrapWords(CleanLine(u.text), inner) {
		body = append(body, t.Prompt.Render(l))
	}
	body = append(body, "", "> "+u.mask.hidden()+ui.Cursor(t))
	for _, l := range ui.Wrap(hiddenWords, inner) {
		body = append(body, t.Faint.Render(l))
	}
	body = append(body, "", ui.KeyHelp(t, "", m.shortHelp(ctxUnlock), inner))
	title := "Names for spo " + CleanLine(m.form.node.pathString())
	return ui.Overlay(t, nil, ui.Dialog(t, title, body, bw), w, m.bodyHeight()), keys{}
}
