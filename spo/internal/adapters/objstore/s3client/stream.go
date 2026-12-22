package s3client

// The streamed operations: an object too large to hold in memory (a backup
// file). They keep the rules of the bounded ones: a put is create-only and
// carries the SHA-256 of its bytes, a get has a stated bound that is checked
// before a byte of the body is read, and every request needs a deadline.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// MaxStreamBytes is the largest object of a streamed put or get: S3's limit for
// a single PutObject.
const MaxStreamBytes = 5 << 30

// PutStreamInput is a create-only put (If-None-Match: *) of a streamed body.
type PutStreamInput struct {
	Key string
	// Body is read from its start, once for each attempt.
	Body   io.ReadSeeker
	Size   int64
	SHA256 []byte // of the Size bytes of Body
}

// errAttemptOver is what a read of a finished attempt's body gets.
var errAttemptOver = errors.New("the attempt that was reading this body is over")

// rewinder gives each attempt its own view of one seekable body. The transport
// may still be reading the body of an attempt after its response has arrived,
// so a view that is closed reads nothing more and cannot move the body under
// the next one.
type rewinder struct {
	mu   sync.Mutex
	body io.ReadSeeker
	size int64
}

type attemptBody struct {
	r    *rewinder
	off  int64
	over bool // guarded by r.mu
}

func (a *attemptBody) Read(p []byte) (int, error) {
	a.r.mu.Lock()
	defer a.r.mu.Unlock()
	if a.over {
		return 0, errAttemptOver
	}
	left := a.r.size - a.off
	if left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > left {
		p = p[:left]
	}
	if _, err := a.r.body.Seek(a.off, io.SeekStart); err != nil {
		return 0, err
	}
	n, err := a.r.body.Read(p)
	a.off += int64(n)
	if err == io.EOF && a.off < a.r.size {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

func (a *attemptBody) Close() error {
	a.r.mu.Lock()
	defer a.r.mu.Unlock()
	a.over = true
	return nil
}

// PutStream sends a create-only put of a streamed body. Its outcomes are
// Put's: a 412 or 409 is a *StatusError, and an error matching
// ErrOutcomeUnknown means an attempt may have been applied, which is never
// success.
func (c *Client) PutStream(ctx context.Context, in PutStreamInput) (PutResult, error) {
	if !ValidKey(in.Key) {
		return PutResult{}, ErrInvalidKey
	}
	if in.Body == nil || in.Size < 0 || in.Size > MaxStreamBytes || len(in.SHA256) != sha256.Size {
		return PutResult{}, fmt.Errorf("%w: a streamed put needs a body of 0 to %d bytes and its SHA-256", ErrInvalidInput, int64(MaxStreamBytes))
	}
	sum := base64.StdEncoding.EncodeToString(in.SHA256)
	rw := &rewinder{body: in.Body, size: in.Size}
	k := call{op: "put", method: http.MethodPut, key: in.Key, retry: true, write: true, maxBody: MaxErrorBytes,
		header: []string{"if-none-match", "*", "x-amz-checksum-sha256", sum, "x-amz-sdk-checksum-algorithm", "SHA256"},
		stream: func() (io.ReadCloser, error) { return &attemptBody{r: rw}, nil },
		size:   in.Size, payload: hex.EncodeToString(in.SHA256)}
	rep, err := c.do(ctx, k)
	if err != nil {
		return PutResult{}, err
	}
	return putResult(k, rep, sum)
}

// OpenInput names an object to read as a stream.
type OpenInput struct {
	Key string
	// Ranged asks for the bytes from Offset to the end (an HTTP Range request).
	// An offset at or beyond the end is a 416 *StatusError.
	Ranged bool
	Offset int64
	// MaxBytes is the most the caller accepts (1..MaxStreamBytes).
	MaxBytes int64
}

// Open returns the body of an object, unread, and its stated length (-1 when
// the store states none). A stated length over MaxBytes is ErrTooLarge before
// anything is read; a body that runs past MaxBytes fails with ErrTooLarge, and
// one that ends before its stated length with io.ErrUnexpectedEOF. Retries
// happen only before a body is handed over. The context must stay alive while
// the body is read; the caller closes it.
func (c *Client) Open(ctx context.Context, in OpenInput) (io.ReadCloser, int64, error) {
	if !ValidKey(in.Key) {
		return nil, 0, ErrInvalidKey
	}
	if in.MaxBytes <= 0 || in.MaxBytes > MaxStreamBytes || in.Offset < 0 {
		return nil, 0, fmt.Errorf("%w: a streamed get needs a bound of 1 to %d bytes", ErrInvalidInput, int64(MaxStreamBytes))
	}
	k := call{op: "get", method: http.MethodGet, key: in.Key, retry: true, open: true}
	want := http.StatusOK
	if in.Ranged {
		k.header = []string{"range", "bytes=" + strconv.FormatInt(in.Offset, 10) + "-"}
		want = http.StatusPartialContent
	}
	rep, err := c.do(ctx, k)
	if err != nil {
		return nil, 0, err
	}
	if rep.stream == nil {
		return nil, 0, fail(k, rep)
	}
	var bad error
	switch {
	case rep.status != want:
		bad = fmt.Errorf("%w: get %s: answered %d, not %d", ErrBadResponse, in.Key, rep.status, want)
	case in.Ranged && !strings.HasPrefix(rep.header.Get("Content-Range"), "bytes "+strconv.FormatInt(in.Offset, 10)+"-"):
		bad = fmt.Errorf("%w: get %s: the answer is not of the range asked for", ErrBadResponse, in.Key)
	case rep.length > in.MaxBytes:
		bad = ErrTooLarge
	}
	if bad != nil {
		rep.stream.Close()
		return nil, 0, bad
	}
	return &boundedBody{rc: rep.stream, left: in.MaxBytes}, rep.length, nil
}

// boundedBody fails, rather than ends, a body longer than its bound.
type boundedBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.rc.Read(p)
	if int64(n) > b.left {
		n, err = int(b.left), ErrTooLarge
	}
	b.left -= int64(n)
	return n, err
}

func (b *boundedBody) Close() error { return b.rc.Close() }
