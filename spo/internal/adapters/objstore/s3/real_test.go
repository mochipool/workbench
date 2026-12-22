package s3_test

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3"
	"github.com/mochipool/workbench/spo/test/s3real"
)

// The backup sink's adapter on a real service (docs/development/real-service-tests.md),
// configured by the environment alone, as the program is.
func TestRealS3Sink(t *testing.T) {
	srv := s3real.Open(t)
	bucket := srv.LockBucket(t)
	open := func(over map[string]string) (*s3.Store, error) {
		return s3.New(context.Background(), bucket, srv.Prefix, s3.WithGetenv(func(k string) string {
			if v, ok := over[k]; ok {
				return v
			}
			return srv.Env()[k]
		}))
	}
	s, err := open(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, err := s.Check(ctx)
	if err != nil || !p.ShortLivedCredentials || !p.Versioning || p.ObjectLockMode != "COMPLIANCE" || !p.ObjectLockDefaultRetention {
		t.Fatalf("%+v %v", p, err)
	}
	put := func(name, data string) error { return s.Put(ctx, name, strings.NewReader(data), int64(len(data))) }
	big := strings.Repeat("0123456789abcdef", 1<<16) // 1 MiB
	for n, d := range map[string]string{"b/1": "one", "b/2": big, "c/3": "three"} {
		if err := put(n, d); err != nil {
			t.Fatal(err)
		}
	}
	if err := put("b/1", "one"); err != nil {
		t.Errorf("the same once more: %v", err)
	}
	if err := put("b/1", "two"); err == nil {
		t.Error("another object under a name that is taken")
	}
	l, err := s.List(ctx, "b/")
	if err != nil || len(l) != 2 {
		t.Fatalf("%+v %v", l, err)
	}
	var names []string
	for _, o := range l {
		names = append(names, o.Name)
	}
	if slices.Sort(names); !slices.Equal(names, []string{"b/1", "b/2"}) {
		t.Errorf("%v", names)
	}
	for n, want := range map[string]bool{"b/2": true, "b/9": false} {
		if got, err := s.Has(ctx, n); err != nil || got != want {
			t.Errorf("Has(%s): %v %v", n, got, err)
		}
	}
	for off, want := range map[int64]string{0: big, 1000: big[1000:]} {
		r, err := s.GetRange(ctx, "b/2", off)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		r.Close()
		if err != nil || string(b) != want {
			t.Errorf("from %d: %d bytes, %v", off, len(b), err)
		}
	}
	if srv.Front != nil { // the answer of a create is lost: it is found to be there
		srv.Front.LoseAnswers(1)
		if err := put("d/lost", "x"); err != nil {
			t.Errorf("a lost answer: %v", err)
		}
	}
	if long, err := open(map[string]string{"AWS_SESSION_TOKEN": ""}); err == nil {
		if p, err := long.Check(ctx); err == nil && p.ShortLivedCredentials {
			t.Error("a static key passes for a short-lived one")
		}
	}
}
