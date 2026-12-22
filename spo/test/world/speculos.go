package world

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mochipool/workbench/spo/internal/adapters/hwcli"
	"github.com/mochipool/workbench/spo/internal/adapters/native"
	"github.com/mochipool/workbench/spo/internal/platform/execx"
)

// The real Cardano app of a Ledger, in the Speculos emulator (tools/hw-emulators.sh).
// With both variables set, UseHardware("Ledger", ...) opens that app through the real
// cardano-hw-cli in place of the stand-in, so one suite tests both. What stays untested
// is the USB transport, the secure element and a person reading the screen.
const (
	// EnvSpeculos is host:port of Speculos' REST interface (the buttons and the screen).
	EnvSpeculos = "SPO_TEST_LEDGER_SPECULOS"
	// EnvSpeculosHWCLI is the cardano-hw-cli whose Ledger transport is Speculos' APDU socket.
	EnvSpeculosHWCLI = "SPO_TEST_LEDGER_HWCLI"
)

// Speculos drives the emulator as a person would: it reads the screen and presses the
// two buttons of a Nano S Plus.
type Speculos struct {
	url  string
	http http.Client

	once   sync.Once // of close
	mu     sync.Mutex
	reject bool
	pages  []string // the pages shown since the last Screens call
	stop   chan struct{}
	done   chan struct{}
}

// Emulated reports whether the tests run against the emulator.
func Emulated() bool { return os.Getenv(EnvSpeculos) != "" && os.Getenv(EnvSpeculosHWCLI) != "" }

// NeedSpeculos skips a test that only the real firmware can answer.
func NeedSpeculos(t *testing.T) {
	t.Helper()
	if !Emulated() {
		t.Skipf("needs the Cardano app in the Speculos emulator: run tools/hw-emulators.sh up and set %s and %s", EnvSpeculos, EnvSpeculosHWCLI)
	}
}

// pressing is the driver whose hands are on the one emulator.
var pressing *Speculos

// startSpeculos begins answering the device's questions with yes, until the test ends
// or another world of the same test takes the device over.
func startSpeculos(t *testing.T) *Speculos {
	t.Helper()
	s := &Speculos{url: "http://" + os.Getenv(EnvSpeculos), http: http.Client{Timeout: 5 * time.Second}, stop: make(chan struct{}), done: make(chan struct{})}
	if _, err := s.screen(); err != nil {
		t.Fatalf("%s: the emulator does not answer: %v", EnvSpeculos, err)
	}
	if pressing != nil {
		pressing.close()
	}
	pressing = s
	s.home()
	go s.answer()
	t.Cleanup(s.close)
	return s
}

func (s *Speculos) close() { s.once.Do(func() { close(s.stop); <-s.done }) }

func (s *Speculos) screen() (string, error) {
	resp, err := s.http.Get(s.url + "/events?currentscreenonly=true")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var j struct {
		Events []struct {
			Text string `json:"text"`
		} `json:"events"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&j); err != nil {
		return "", err
	}
	var words []string
	for _, e := range j.Events {
		words = append(words, strings.TrimSpace(e.Text))
	}
	return strings.Join(words, " "), nil
}

func (s *Speculos) press(button string) {
	resp, err := s.http.Post(s.url+"/button/"+button, "application/json", bytes.NewReader([]byte(`{"action":"press-and-release"}`)))
	if err == nil {
		resp.Body.Close()
	}
	time.Sleep(30 * time.Millisecond)
}

func idle(page string) bool { return page == "" || strings.Contains(page, "app is ready") }

// refusal reports whether a page is the button that declines ("Reject", "Reject transaction").
func refusal(page string) bool { return strings.HasPrefix(page, "Reject") }

// home declines whatever an earlier, interrupted test left on the screen.
func (s *Speculos) home() {
	for range 200 {
		page, err := s.screen()
		if err != nil || idle(page) {
			return
		}
		if refusal(page) {
			s.press("both")
		} else {
			s.press("right")
		}
	}
}

// answer pages to the end of every question. The last page is always the refusal and the
// one before it the approval, whatever words the app uses for it.
func (s *Speculos) answer() {
	defer close(s.done)
	last := ""
	for {
		select {
		case <-s.stop:
			return
		case <-time.After(20 * time.Millisecond):
		}
		page, err := s.screen()
		if err != nil || idle(page) {
			last = ""
			continue
		}
		s.mu.Lock()
		if page != last {
			s.pages = append(s.pages, page)
		}
		reject := s.reject
		s.mu.Unlock()
		last = page
		switch {
		case refusal(page) && reject:
			s.press("both")
		case refusal(page):
			s.press("left")
			s.press("both")
		default:
			s.press("right")
		}
	}
}

// Reject makes the person at the device decline (or, with false, approve again).
func (s *Speculos) Reject(no bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reject = no
}

// Screens returns the pages shown since the last call.
func (s *Speculos) Screens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.pages
	s.pages = nil
	return out
}

// useSpeculos connects the emulated Ledger. The tool gets the wrapper's environment only,
// so the call log and the socket are named in a script.
func (w *World) useSpeculos() *HW {
	t := w.T
	t.Helper()
	dir := t.TempDir()
	h := &HW{t: t, logPath: filepath.Join(dir, "calls.log"), Device: startSpeculos(t)}
	bin := filepath.Join(dir, "cardano-hw-cli")
	script := fmt.Sprintf("#!/bin/sh\nSPO_HW_LOG='%s' exec '%s' \"$@\"\n", h.logPath, os.Getenv(EnvSpeculosHWCLI))
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatal(err)
	}
	h.hwcfg = hwcli.Config{
		Toolchain: stubToolchain{bin}, Runner: execx.OS{}, Files: hwcli.StoreFiles{Store: w.Store.Anchor()},
		TxID: w.Ledger.TransactionID, PolicyID: w.Ledger.PolicyID, BodyKeys: native.TxViewer{}.BodyKeys, Network: hwcli.Network{Magic: 2},
		Timeout: 60 * time.Second, Poll: time.Second, Attempt: 30 * time.Second, TempRoot: tmp,
		Env:       []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir},
		OnWarning: func(s string) { t.Logf("tool warning: %s", s) },
	}
	h.Lazy = hwcli.NewLazy(context.Background(), h.hwcfg)
	w.HW = h
	return h
}
