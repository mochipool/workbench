package s3

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// Review R6: a long-term key stays refused when a token and an expiry are
// written beside it. AWS marks such a key AKIA.
//
// spec: SPO-Xbackup-SEC-004
func TestReviewALongTermKeyWithAnInventedExpiryIsRefused(t *testing.T) {
	srv, _ := newSrv(t)
	s := newStore(t, srv, map[string]string{"AWS_ACCESS_KEY_ID": "AKIATESTONLY000000"}, "")
	if err := put(s, "a", "x"); !errors.Is(err, ErrStaticCredentials) {
		t.Errorf("%v", err)
	}
	if n := len(srv.Records()); n != 0 {
		t.Errorf("%d requests reached the store", n)
	}
}

// Review R5: a body that ends in good order after its transfer was cut is not a
// complete object. (TestS3DeadlineDoesNotTrustTheSinksContentLength meets it by
// chance on a loaded machine: 37 of 2000 bytes and no error.)
//
// spec: SPO-Xbackup-SEC-010
func TestReviewAnEndAfterTheDeadlineIsNotTheEndOfTheObject(t *testing.T) {
	for _, cause := range []error{ErrTooSlow, ErrStalled, context.Canceled} {
		ctx, w := newWatch(context.Background(), time.Hour)
		r := &touchReadCloser{rc: io.NopCloser(strings.NewReader("part")), w: w, ctx: ctx, cancel: func() {}}
		w.cancel(cause)
		if b, err := io.ReadAll(r); !errors.Is(err, cause) {
			t.Errorf("%v: %q read as a whole object: %v", cause, b, err)
		}
		r.Close()
	}
}
