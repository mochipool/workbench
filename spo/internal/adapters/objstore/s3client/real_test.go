package s3client_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/objstore/s3client"
	"github.com/mochipool/workbench/spo/test/s3real"
)

// The client against a real service (docs/development/real-service-tests.md). What
// the program rests on is an error; what only differs from AWS is logged as
// "differs:" and belongs in that document's table.

func within(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func random(n int) []byte { b := make([]byte, n); rand.Read(b); return b }

func answer(err error) string {
	var se *s3client.StatusError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("%d %s", se.Status, se.Code)
	case errors.Is(err, s3client.ErrOutcomeUnknown):
		return "no answer"
	}
	return fmt.Sprint(err)
}

func TestRealS3Client(t *testing.T) {
	s := s3real.Open(t)
	c := s.Client(t, s.Bucket)
	key := func(n string) string { return s.Prefix + "/" + n }
	st, h, _, err := s.Raw(http.MethodGet, "/"+s.Bucket, "list-type=2&max-keys=1", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the server calls itself %q (%d); a session token of its own: %v", h.Get("Server"), st, s.TokenIsReal)

	t.Run("conditional puts", func(t *testing.T) {
		ctx := within(t, time.Minute)
		a, b := []byte("a"), []byte("b")
		r, err := c.Put(ctx, s3client.PutInput{Key: key("cond"), Body: a, IfNoneMatch: true, Checksum: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("ETag %s, version id %q", r.ETag, r.VersionID)
		_, err = c.Put(ctx, s3client.PutInput{Key: key("cond"), Body: b, IfNoneMatch: true})
		if !errors.Is(err, s3client.ErrPreconditionFailed) || errors.Is(err, s3client.ErrOutcomeUnknown) {
			t.Errorf("a create over an object: %v", err)
		}
		_, err = c.Put(ctx, s3client.PutInput{Key: key("cond"), Body: b, IfMatch: `"00000000000000000000000000000000"`})
		if !errors.Is(err, s3client.ErrPreconditionFailed) {
			t.Errorf("an overwrite of another ETag: %v", err)
		}
		r2, err := c.Put(ctx, s3client.PutInput{Key: key("cond"), Body: b, IfMatch: r.ETag})
		if err != nil || r2.ETag == r.ETag {
			t.Fatalf("an overwrite of the right ETag: %+v %v", r2, err)
		}
		if _, err = c.Put(ctx, s3client.PutInput{Key: key("cond"), Body: a, IfMatch: r.ETag}); !errors.Is(err, s3client.ErrPreconditionFailed) {
			t.Errorf("an overwrite of the ETag before: %v", err)
		}
		_, err = c.Put(ctx, s3client.PutInput{Key: key("none"), Body: a, IfMatch: r.ETag})
		if !errors.Is(err, s3client.ErrNotFound) {
			if !errors.Is(err, s3client.ErrPreconditionFailed) {
				t.Errorf("an overwrite of a missing object: %v", err)
			}
			t.Logf("differs: If-Match on a missing object is %s, not 404 NoSuchKey", answer(err))
		}
		if _, err := c.Get(ctx, s3client.GetInput{Key: key("none"), MaxBytes: 10}); !errors.Is(err, s3client.ErrNotFound) {
			t.Errorf("the refused overwrite: %v", err)
		}
		if _, err := c.Delete(ctx, key("cond")); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Put(ctx, s3client.PutInput{Key: key("cond"), Body: a, IfNoneMatch: true}); err != nil {
			t.Errorf("a create after a delete: %v", err)
		}
	})

	t.Run("get and head", func(t *testing.T) {
		ctx := within(t, time.Minute)
		body := random(70_000)
		p, err := c.Put(ctx, s3client.PutInput{Key: key("dir/obj"), Body: body, IfNoneMatch: true, Checksum: true})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		o, err := c.Get(ctx, s3client.GetInput{Key: key("dir/obj"), MaxBytes: 1 << 20, Checksum: true, ExpectSHA256: sum[:]})
		if err != nil || o.Info.ETag != p.ETag || !bytes.Equal(o.Body, body) {
			t.Fatalf("%+v %v", o.Info, err)
		}
		if o.Info.ChecksumSHA256 == "" {
			t.Log("differs: the checksum sent with a put is not given back")
		}
		if d := time.Since(o.Info.LastModified); d < -time.Minute || d > 10*time.Minute {
			t.Errorf("Last-Modified %v", o.Info.LastModified)
		}
		i, err := c.Head(ctx, key("dir/obj"), "")
		if err != nil || i.Size != int64(len(body)) || i.ETag != p.ETag {
			t.Errorf("head: %+v %v", i, err)
		}
		if _, err := c.Get(ctx, s3client.GetInput{Key: key("dir/obj"), MaxBytes: 69_999}); !errors.Is(err, s3client.ErrTooLarge) {
			t.Errorf("over the bound: %v", err)
		}
		if _, err := c.Head(ctx, key("none"), ""); !errors.Is(err, s3client.ErrNotFound) {
			t.Errorf("head of a missing object: %v", err)
		}
		if _, err := c.Get(ctx, s3client.GetInput{Key: key("dir"), MaxBytes: 10}); !errors.Is(err, s3client.ErrNotFound) {
			t.Errorf("get of a name that others are under: %v", err)
		}
		empty, err := c.Put(ctx, s3client.PutInput{Key: key("empty"), IfNoneMatch: true, Checksum: true})
		if err != nil {
			t.Fatal(err)
		}
		if o, err := c.Get(ctx, s3client.GetInput{Key: key("empty"), MaxBytes: 1}); err != nil || len(o.Body) != 0 || o.Info.ETag != empty.ETag {
			t.Errorf("an empty object: %+v %v", o, err)
		}
	})

	t.Run("a name that another is under", func(t *testing.T) {
		// a location whose prefix is the name of an object of another workspace
		ctx := within(t, time.Minute)
		for _, k := range []string{"tree/name", "tree/name/leaf"} {
			if _, err := c.Put(ctx, s3client.PutInput{Key: key(k), Body: []byte(k), IfNoneMatch: true}); err != nil {
				t.Logf("differs: an object under the name of another is refused: %s", answer(err))
			}
		}
		if l, err := c.ListAll(ctx, key("tree/"), 10); err != nil || len(l) != 2 {
			t.Logf("differs: a listing leaves out an object under the name of another: %d of 2 listed (%v)", len(l), err)
		}
	})

	t.Run("overwrites are seen at once", func(t *testing.T) {
		ctx := within(t, 2*time.Minute)
		r, err := c.Put(ctx, s3client.PutInput{Key: key("seq"), Body: []byte("0"), IfNoneMatch: true})
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 100; i++ {
			body := fmt.Appendf(nil, "%d", i)
			if r, err = c.Put(ctx, s3client.PutInput{Key: key("seq"), Body: body, IfMatch: r.ETag}); err != nil {
				t.Fatal(err)
			}
			if o, err := c.Get(ctx, s3client.GetInput{Key: key("seq"), MaxBytes: 10}); err != nil || !bytes.Equal(o.Body, body) || o.Info.ETag != r.ETag {
				t.Fatalf("round %d reads %q %s, wrote %s: %v", i, o.Body, o.Info.ETag, r.ETag, err)
			}
		}
	})

	t.Run("listing", func(t *testing.T) {
		ctx := within(t, 3*time.Minute)
		var want []string
		for _, k := range []string{"a-b", "a.b", "a/b", "a/b-c", "a0", "A", "_", "a/b0", "b/1/2", "b/1.2"} {
			want = append(want, key("l/"+k))
		}
		for i := range 1100 {
			want = append(want, key(fmt.Sprintf("l/n/%05d", i)))
		}
		var wg sync.WaitGroup
		work := make(chan string)
		for range 16 {
			wg.Go(func() {
				for k := range work {
					if _, err := c.Put(ctx, s3client.PutInput{Key: k, Body: []byte("x"), IfNoneMatch: true}); err != nil {
						t.Errorf("%s: %v", k, err)
					}
				}
			})
		}
		for _, k := range want {
			work <- k
		}
		close(work)
		wg.Wait()
		slices.Sort(want)
		for _, size := range []int{0, 7, 1000} {
			cp := s.Client(t, s.Bucket, func(c *s3client.Config) { c.PageSize = size })
			l, err := cp.ListAll(ctx, key("l/"), 5000)
			if err != nil {
				t.Errorf("pages of %d: %v", size, err)
				continue
			}
			var got []string
			for _, o := range l {
				got = append(got, o.Key)
				if o.Size != 1 || o.LastModified.IsZero() {
					t.Fatalf("%+v", o)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("pages of %d: %d names, want %d", size, len(got), len(want))
			}
		}
		if l, err := c.ListAll(ctx, key("l/a"), 100); err != nil || len(l) != 6 {
			t.Errorf("a prefix that is no directory: %d %v", len(l), err)
		}
		if l, err := c.ListAll(ctx, key("nothing/"), 100); err != nil || len(l) != 0 {
			t.Errorf("nothing: %d %v", len(l), err)
		}
		if _, err := c.ListAll(ctx, key("l/n/"), 1099); !errors.Is(err, s3client.ErrListLimit) {
			t.Errorf("the limit: %v", err)
		}
		if _, err := c.Delete(ctx, key("l/n/00000")); err != nil {
			t.Fatal(err)
		}
		if l, err := c.ListAll(ctx, key("l/n/0000"), 100); err != nil || len(l) != 9 {
			t.Errorf("after a delete: %d %v", len(l), err)
		}
	})

	t.Run("streams and ranges", func(t *testing.T) {
		ctx := within(t, 2*time.Minute)
		body := random(9 << 20)
		sum := sha256.Sum256(body)
		in := s3client.PutStreamInput{Key: key("stream"), Body: bytes.NewReader(body), Size: int64(len(body)), SHA256: sum[:]}
		if _, err := c.PutStream(ctx, in); err != nil {
			t.Fatal(err)
		}
		if _, err := c.PutStream(ctx, in); !errors.Is(err, s3client.ErrPreconditionFailed) {
			t.Errorf("a second one: %v", err)
		}
		const off = 5<<20 + 3
		for _, ranged := range []bool{false, true} {
			o, want := int64(0), body
			if ranged {
				o, want = off, body[off:]
			}
			rc, n, err := c.Open(ctx, s3client.OpenInput{Key: key("stream"), Ranged: ranged, Offset: o, MaxBytes: 10 << 20})
			if err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(rc)
			rc.Close()
			if err != nil || n != int64(len(want)) || !bytes.Equal(got, want) {
				t.Errorf("ranged %v: %d stated, %d read, %v", ranged, n, len(got), err)
			}
		}
		_, _, err := c.Open(ctx, s3client.OpenInput{Key: key("stream"), Ranged: true, Offset: int64(len(body)), MaxBytes: 10})
		var se *s3client.StatusError
		if !errors.As(err, &se) || se.Status != http.StatusRequestedRangeNotSatisfiable {
			t.Errorf("a range beyond the end: %v", err)
		}
		if _, _, err := c.Open(ctx, s3client.OpenInput{Key: key("none"), MaxBytes: 10}); !errors.Is(err, s3client.ErrNotFound) {
			t.Errorf("a missing one: %v", err)
		}
		if _, err := c.PutStream(ctx, s3client.PutStreamInput{Key: key("stream0"), Body: bytes.NewReader(nil), SHA256: func() []byte { h := sha256.Sum256(nil); return h[:] }()}); err != nil {
			t.Errorf("an empty one: %v", err)
		}
	})

	t.Run("deletes", func(t *testing.T) {
		ctx := within(t, time.Minute)
		if _, err := c.Put(ctx, s3client.PutInput{Key: key("del"), Body: []byte("x"), IfNoneMatch: true}); err != nil {
			t.Fatal(err)
		}
		for i := range 2 {
			if _, err := c.Delete(ctx, key("del")); err != nil && !(i > 0 && errors.Is(err, s3client.ErrNotFound)) {
				t.Errorf("delete %d: %v", i, err)
			} else if err != nil {
				t.Logf("differs: a delete of a missing object is %s, not 204", answer(err))
			}
		}
		if _, err := c.Get(ctx, s3client.GetInput{Key: key("del"), MaxBytes: 1}); !errors.Is(err, s3client.ErrNotFound) {
			t.Errorf("after it: %v", err)
		}
	})

	t.Run("refusals", func(t *testing.T) {
		ctx := within(t, time.Minute)
		get := func(change func(*s3client.Config)) error {
			_, err := s.Client(t, s.Bucket, change).Get(ctx, s3client.GetInput{Key: key("none"), MaxBytes: 1})
			return err
		}
		if err := get(func(c *s3client.Config) { c.Now = func() time.Time { return time.Now().Add(-20 * time.Minute) } }); !errors.Is(err, s3client.ErrClockSkew) {
			t.Logf("differs: a clock 20 minutes behind is %s, not 403 RequestTimeTooSkewed", answer(err))
			if errors.Is(err, s3client.ErrNotFound) {
				t.Log("differs: the clock of a request is not checked")
			}
		}
		if err := get(func(c *s3client.Config) { c.Credentials = wrongSecret{s} }); errors.Is(err, s3client.ErrNotFound) {
			t.Log("differs: signatures are not checked")
		} else if !errors.Is(err, s3client.ErrAccessDenied) {
			t.Errorf("a wrong secret: %v", err)
		}
		if err := get(func(c *s3client.Config) { c.Region = "xx-other-1" }); errors.Is(err, s3client.ErrNotFound) {
			t.Log("differs: the region of a signature is not checked")
		} else {
			t.Logf("another region: %s", answer(err))
		}
		if err := get(func(c *s3client.Config) { c.Bucket += "-not-there" }); !errors.Is(err, s3client.ErrBucketNotFound) {
			if errors.Is(err, s3client.ErrNotFound) {
				t.Error("a missing bucket reads as a missing object")
			}
			t.Logf("a missing bucket is %s", answer(err))
		}
		// bytes that are not those of the checksum or of the signed hash
		wrong := sha256.Sum256([]byte("other"))
		st, _, b, err := s.Raw(http.MethodPut, "/"+s.Bucket+"/"+key("bad"), "", map[string]string{"x-amz-content-sha256": fmt.Sprintf("%x", wrong)}, []byte("body"))
		if err != nil {
			t.Error(err)
		}
		if st/100 == 2 {
			t.Log("differs: a body that is not the one signed is taken")
		}
		t.Logf("a body that is not the one signed: %d %s", st, codeOf(b))
	})

	t.Run("a lost answer", func(t *testing.T) {
		if s.Front == nil {
			t.Skip("only before a server on this computer")
		}
		ctx := within(t, time.Minute)
		// an own client: its first connection is the one that is cut
		c := s.Client(t, s.Bucket)
		s.Front.LoseAnswers(1)
		_, err := c.Put(ctx, s3client.PutInput{Key: key("lost"), Body: []byte("mine"), IfNoneMatch: true})
		s.Front.Heal()
		if !errors.Is(err, s3client.ErrPreconditionFailed) || !errors.Is(err, s3client.ErrOutcomeUnknown) {
			t.Fatalf("a create whose answer was lost: %v", err)
		}
		if rb, err := c.ReadBack(ctx, key("lost"), []byte("mine")); err != nil || rb.State != s3client.ReadBackApplied {
			t.Errorf("read back: %+v %v", rb, err)
		}
	})

	t.Run("an object made in parts", func(t *testing.T) { // by another tool: its ETag has another form
		ctx := within(t, time.Minute)
		path := "/" + s.Bucket + "/" + key("parts")
		st, _, b, err := s.Raw(http.MethodPost, path, "uploads=", nil, nil)
		var up struct{ UploadId string }
		if err != nil || st != http.StatusOK || xml.Unmarshal(b, &up) != nil {
			t.Skipf("no multipart upload: %d %s %v", st, codeOf(b), err)
		}
		q := "uploadId=" + url.QueryEscape(up.UploadId)
		st, h, b, err := s.Raw(http.MethodPut, path, "partNumber=1&"+q, nil, []byte("part"))
		if err != nil || st != http.StatusOK {
			t.Fatalf("%d %s %v", st, b, err)
		}
		done := "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>" + h.Get("ETag") + "</ETag></Part></CompleteMultipartUpload>"
		if st, _, b, err := s.Raw(http.MethodPost, path, q, nil, []byte(done)); err != nil || st != http.StatusOK {
			t.Fatalf("%d %s %v", st, b, err)
		}
		o, err := c.Get(ctx, s3client.GetInput{Key: key("parts"), MaxBytes: 10})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("ETag %s", o.Info.ETag)
		if _, err := c.Put(ctx, s3client.PutInput{Key: key("parts"), Body: []byte("whole"), IfMatch: o.Info.ETag}); err != nil {
			t.Errorf("an overwrite by that ETag: %v", err)
		}
	})

	t.Run("the self-test", func(t *testing.T) {
		if err := s3client.CheckConditionalWrites(within(t, time.Minute), c, s.Prefix+"/"); err != nil {
			t.Error(err)
		}
		if l, err := c.ListAll(within(t, time.Minute), key("selftest/"), 10); err != nil || len(l) != 0 {
			t.Errorf("it leaves %d objects (%v)", len(l), err)
		}
	})

	t.Run("bucket settings", func(t *testing.T) {
		ctx := within(t, time.Minute)
		v, err := c.Versioning(ctx)
		if err != nil {
			t.Logf("differs: the versioning status cannot be read: %s", answer(err))
		}
		l, err := c.ObjectLockConfiguration(ctx)
		if err != nil {
			t.Logf("differs: the Object Lock configuration cannot be read: %s", answer(err))
		}
		t.Logf("versioning %q, Object Lock %+v", v, l)
	})

	t.Run("virtual-host addressing", func(t *testing.T) {
		if s.Domain == "" {
			t.Skip("set " + s3real.EnvDomain)
		}
		ctx := within(t, time.Minute)
		u, _ := url.Parse(s.Endpoint)
		vc := s.Client(t, s.Bucket, func(c *s3client.Config) {
			c.PathStyle, c.Endpoint = false, "https://"+s.Domain
			if s.Front != nil {
				c.DialContext = func(ctx context.Context, n, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, n, u.Host)
				}
			}
		})
		if _, err := vc.Put(ctx, s3client.PutInput{Key: key("vhost"), Body: []byte("v"), IfNoneMatch: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := vc.ListAll(ctx, key("vhost"), 5); err != nil {
			t.Error(err)
		}
	})
}

type wrongSecret struct{ s *s3real.Server }

func (w wrongSecret) Retrieve(ctx context.Context) (s3client.Credentials, error) {
	c, err := w.s.Retrieve(ctx)
	c.Secret = []byte("not-the-secret-of-this-key")
	return c, err
}

func codeOf(b []byte) string {
	var e struct{ Code string }
	_ = xml.Unmarshal(b, &e)
	return e.Code
}

// Of many writers that race on one name, or on one ETag, one wins at most: the
// property the lease rests on and that no single request can show
// (SPO-Xobjstore-PRE-005).
func TestRealS3ConditionalWritesUnderContention(t *testing.T) {
	s := s3real.Open(t)
	const writers, rounds = 16, 150
	cs := make([]*s3client.Client, writers)
	for i := range cs {
		cs[i] = s.Client(t, s.Bucket, func(c *s3client.Config) { s.Direct(c); c.MaxAttempts = 1 })
	}
	ctx := within(t, 5*time.Minute)
	for _, kind := range []string{"create", "overwrite"} {
		t.Run(kind, func(t *testing.T) {
			answers, two, none := map[string]int{}, 0, 0
			for r := range rounds {
				k := fmt.Sprintf("%s/race-%s-%d", s.Prefix, kind, r)
				in := s3client.PutInput{Key: k, IfNoneMatch: true}
				if kind == "overwrite" {
					p, err := cs[0].Put(ctx, s3client.PutInput{Key: k, Body: []byte("before"), IfNoneMatch: true})
					if err != nil {
						t.Fatal(err)
					}
					in = s3client.PutInput{Key: k, IfMatch: p.ETag}
				}
				res := make([]s3client.PutResult, writers)
				errs := make([]error, writers)
				var wg sync.WaitGroup
				start := make(chan struct{})
				for i, c := range cs {
					in := in
					in.Body = fmt.Appendf(nil, "writer %d", i)
					wg.Go(func() { <-start; res[i], errs[i] = c.Put(ctx, in) })
				}
				close(start)
				wg.Wait()
				won := []int{}
				for i, err := range errs {
					if err == nil {
						won = append(won, i)
						continue
					}
					answers[answer(err)]++
				}
				o, err := cs[0].Get(ctx, s3client.GetInput{Key: k, MaxBytes: 64})
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case len(won) > 1:
					two++
				case len(won) == 0:
					none++
				case string(o.Body) != fmt.Sprintf("writer %d", won[0]) || o.Info.ETag != res[won[0]].ETag:
					t.Errorf("round %d: writer %d won, the object is %q %s", r, won[0], o.Body, o.Info.ETag)
				}
			}
			t.Logf("%d rounds of %d writers: %d with two winners, %d with none; the others were told %v", rounds, writers, two, none, answers)
			if two > 0 {
				t.Errorf("in %d of %d rounds two writers were told that they won", two, rounds)
			}
		})
	}
}

// What a store with Object Lock adds: versions, and a retention that a delete by
// version id does not get past.
func TestRealS3VersionsAndRetention(t *testing.T) {
	s := s3real.Open(t)
	bucket := s.LockBucket(t)
	c := s.Client(t, bucket)
	ctx := within(t, time.Minute)
	if v, err := c.Versioning(ctx); err != nil || v != "Enabled" {
		t.Errorf("versioning %q: %v", v, err)
	}
	if l, err := c.ObjectLockConfiguration(ctx); err != nil || !l.Enabled || l.DefaultMode != "COMPLIANCE" {
		t.Errorf("Object Lock %+v: %v", l, err)
	}
	k := s.Prefix + "/kept"
	until := time.Now().Add(25 * time.Hour).UTC().Truncate(time.Second)
	a, err := c.Put(ctx, s3client.PutInput{Key: k, Body: []byte("a"), IfNoneMatch: true, Retention: &s3client.Retention{Mode: s3client.Compliance, Until: until}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Put(ctx, s3client.PutInput{Key: k, Body: []byte("b"), IfMatch: a.ETag})
	if err != nil {
		t.Fatal(err)
	}
	if a.VersionID == "" || a.VersionID == b.VersionID {
		t.Fatalf("version ids %q and %q", a.VersionID, b.VersionID)
	}
	o, err := c.Get(ctx, s3client.GetInput{Key: k, VersionID: a.VersionID, MaxBytes: 5})
	if err != nil || string(o.Body) != "a" || o.Info.Retention == nil || o.Info.Retention.Mode != s3client.Compliance || !o.Info.Retention.Until.Equal(until) {
		t.Errorf("the first version: %+v %v", o, err)
	}
	if _, err := c.DeleteVersion(ctx, k, a.VersionID); err == nil {
		t.Error("a version under retention was deleted")
	} else if !errors.Is(err, s3client.ErrAccessDenied) {
		t.Logf("differs: a delete of a locked version is %s, not 403 AccessDenied", answer(err))
	}
	d, err := c.Delete(ctx, k)
	if err != nil || !d.DeleteMarker {
		t.Errorf("a simple delete: %+v %v", d, err)
	}
	_, err = c.Get(ctx, s3client.GetInput{Key: k, MaxBytes: 5})
	var se *s3client.StatusError
	if !errors.Is(err, s3client.ErrNotFound) || !errors.As(err, &se) || !se.DeleteMarker {
		t.Errorf("behind a delete marker: %v", err)
	}
	if _, err = c.Put(ctx, s3client.PutInput{Key: k, Body: []byte("x"), IfMatch: b.ETag}); err == nil {
		t.Error("an overwrite by the ETag behind a delete marker")
	} else {
		t.Logf("an overwrite by the ETag behind a delete marker: %s", answer(err))
	}
	vs, err := c.ListAllVersions(ctx, k, 10)
	if err != nil || len(vs) != 3 {
		t.Errorf("versions: %+v %v", vs, err)
	}
	small := s.Client(t, bucket, func(c *s3client.Config) { c.PageSize = 1 })
	if vs, err := small.ListAllVersions(ctx, k, 10); err != nil || len(vs) != 3 {
		t.Errorf("versions in pages of one: %d %v", len(vs), err)
	}
	if _, err := c.Put(ctx, s3client.PutInput{Key: k, Body: []byte("c"), IfNoneMatch: true}); err != nil {
		t.Errorf("a create over a delete marker: %v", err)
	}
}
