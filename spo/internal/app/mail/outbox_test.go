package mail_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/mailstore"
	appmail "github.com/mochipool/workbench/spo/internal/app/mail"
	"github.com/mochipool/workbench/spo/internal/domain/mail"
	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

// The mail hands an item's subject, unread, to the one who can put it into the audit
// log. Without that one the change is refused as a whole, and no entry loses what it
// is about in silence.
//
// spec: SPO-Xmail-INV-871
func TestTheAuditLogIsToldWhatAnItemIsAbout(t *testing.T) {
	st := open(t)
	update(t, st, func(w ports.NamedWriter) error {
		return mailstore.Outboxes{}.Save(w, mail.RestoreOutbox([]mail.OutItem{
			{ID: "aa", Type: string(party.TypeNote), Subject: "any words", Expires: t0.Add(time.Hour).Unix()}}))
	})
	refuse := func(b *mail.Outbox) (bool, error) {
		b.Refuse("aa", mail.ByNetwork, "too large", t0)
		return true, nil
	}
	refused := func() (is bool) {
		if err := st.View(context.Background(), func(r ports.NamedReader) error {
			b, err := mailstore.Outboxes{}.Load(r)
			is = err == nil && b.Items()[0].Refused != nil
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return is
	}
	o := appmail.Outbox{Store: st, Boxes: mailstore.Outboxes{}}
	err := st.Update(context.Background(), func(w ports.NamedWriter) error { return o.Change(w, refuse) })
	if !errors.Is(err, appmail.ErrSubjectNotWired) || refused() {
		t.Errorf("%v, changed: %v", err, refused())
	}
	var about []mail.Subject
	o.Audited = func(e party.Event, s mail.Subject) party.Event {
		about = append(about, s)
		return e
	}
	update(t, st, func(w ports.NamedWriter) error { return o.Change(w, refuse) })
	if len(about) != 1 || about[0] != "any words" || !refused() {
		t.Errorf("%q, changed: %v", about, refused())
	}
}
