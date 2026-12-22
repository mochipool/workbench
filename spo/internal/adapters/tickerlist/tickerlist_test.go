package tickerlist

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/ports/chainport"
	"github.com/mochipool/workbench/spo/test/tickerstand"
)

var holder = chain.PoolID{1, 2, 3}.Bech32()

func client(t *testing.T, url string, timeout time.Duration) *Client {
	t.Helper()
	c, err := New(Config{URL: url, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func stand(t *testing.T) (*tickerstand.Stand, *Client) {
	t.Helper()
	s := tickerstand.Start()
	t.Cleanup(s.Close)
	return s, client(t, s.URL(), 0)
}

// Free and taken, in both forms, and only the ticker is sent.
//
// spec: SPO-Xhosts-IF-542, SPO-05c-SEC-002
func TestAnswers(t *testing.T) {
	s, c := stand(t)
	for _, x := range []struct {
		body string
		want chainport.TickerAnswer
	}{
		{"OK", chainport.TickerAnswer{}},
		{"OK\n", chainport.TickerAnswer{}},
		{`{"ticker":"ABC","pool":null}`, chainport.TickerAnswer{}},
		{`{"ticker":"ABC","pool":"` + holder + `"}`, chainport.TickerAnswer{Reserved: true, Pool: holder}},
		{"this ticker is protected\n", chainport.TickerAnswer{Reserved: true, Said: "this ticker is protected"}},
	} {
		s.Answer(200, x.body)
		got, err := c.CheckTicker(context.Background(), "ABC")
		if err != nil || got != x.want {
			t.Errorf("%q: %+v %v", x.body, got, err)
		}
	}
	for _, q := range s.Asked() {
		if q != "ticker=ABC" {
			t.Errorf("sent %q", q)
		}
	}
	if _, err := client(t, s.URL()+"?list=1", 0).CheckTicker(context.Background(), "A&key=x"); err != nil {
		t.Fatal(err)
	}
	if a := s.Asked(); a[len(a)-1] != "list=1&ticker=A%26key%3Dx" {
		t.Errorf("a ticker changed the query: %q", a[len(a)-1])
	}
}

// Malformed, huge, failing and slow answers are no answer.
//
// spec: SPO-Xhosts-SEC-543
func TestHostileAnswers(t *testing.T) {
	s, c := stand(t)
	for name, body := range map[string]string{
		"empty":         "",
		"page":          "<html>sign in</html>",
		"two lines":     "no\nOK",
		"array":         `["OK"]`,
		"cut":           `{"ticker":"ABC"`,
		"other ticker":  `{"ticker":"XYZ","pool":null}`,
		"no pool":       `{"ticker":"ABC"}`,
		"unknown key":   `{"ticker":"ABC","pool":null,"x":1}`,
		"duplicate key": `{"ticker":"ABC","pool":"` + holder + `","pool":null}`,
		"trailing":      `{"ticker":"ABC","pool":null} x`,
		"bad pool":      `{"ticker":"ABC","pool":"pool1nonsense"}`,
		"number pool":   `{"ticker":"ABC","pool":7}`,
		"long line":     strings.Repeat("a", MaxLine+1),
		"huge":          "OK" + strings.Repeat(" ", 1<<20),
		"not utf-8":     "no \xff",
	} {
		s.Answer(200, body)
		if a, err := c.CheckTicker(context.Background(), "ABC"); err == nil {
			t.Errorf("%s: %+v", name, a)
		}
	}
	s.Answer(503, "OK")
	if _, err := c.CheckTicker(context.Background(), "ABC"); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Errorf("status: %v", err)
	}
	s.Delay(5 * time.Second)
	start := time.Now()
	if _, err := client(t, s.URL(), 100*time.Millisecond).CheckTicker(context.Background(), "ABC"); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("slow: %v after %s", err, time.Since(start))
	}
}

// A redirect to another host is not followed; one on the same host is.
//
// spec: SPO-Xhosts-SEC-543
func TestRedirects(t *testing.T) {
	s, c := stand(t)
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached = true; _, _ = w.Write([]byte("OK")) }))
	defer other.Close()
	s.Redirect(other.URL + "/check")
	if _, err := c.CheckTicker(context.Background(), "ABC"); err == nil || reached {
		t.Errorf("followed to another host: %v", err)
	}
	same := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/b" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("OK"))
	}))
	defer same.Close()
	if _, err := client(t, same.URL+"/a", 0).CheckTicker(context.Background(), "ABC"); err != nil {
		t.Errorf("same host: %v", err)
	}
}

// spec: SPO-Xhosts-IF-540
func TestNewRefuses(t *testing.T) {
	for _, u := range []string{"", "tickers.example", "http://tickers.example/", "https://u:p@tickers.example/", "https://tickers.example/#x", "ftp://tickers.example/"} {
		if _, err := New(Config{URL: u}); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if _, err := New(Config{URL: "http://127.0.0.1:1/x"}); err != nil {
		t.Errorf("loopback: %v", err)
	}
}
