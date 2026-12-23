package pool

import (
	"github.com/mochipool/workbench/spo/internal/domain/keyfile"

	"bytes"
	"testing"
)

// The files an operator is handed by others: witness and body envelopes, the
// witness transfer file, operational certificates, issue counters and pool
// descriptors. No panic; an accepted witness is one that writes back the same.
func FuzzParsePoolFiles(f *testing.F) {
	f.Add([]byte(`{"type":"TxWitness ConwayEra","description":"Key Witness ShelleyEra","cborHex":"825820` + hex64("01") + `5840` + hex64("02") + hex64("02") + `"}`))
	f.Add([]byte(`{"type":"NodeOperationalCertificateIssueCounter","description":"","cborHex":"82015820` + hex64("03") + `"}`))
	f.Add([]byte(`{"type":"NodeOperationalCertificate","description":"","cborHex":"828458200000"}`))
	f.Add([]byte(`{"id":1,"date-created":"","transaction":{},"witnesses":[]}`))
	f.Add([]byte(`{"poolName":"p","poolPledge":"1","poolRelays":[{"relayType":"dns","relayEntry":"a","relayPort":"3001"}]}`))
	f.Add([]byte(`{"a":{"a":{"a":[[[[[[[[1e400]]]]]]]]}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		if w, err := ParseWitnessEnvelope(b); err == nil {
			again, err := ParseWitnessEnvelope(WitnessEnvelope(w))
			if err != nil || again != w {
				t.Fatalf("a witness changes when it is written again: %v", err)
			}
		}
		if raw, err := ParseTxEnvelope(b); err == nil && len(raw) == 0 {
			t.Fatal("an empty body was accepted")
		}
		if e, err := keyfile.ParseEnvelope(b); err == nil {
			if k, err := e.Key32(); err == nil && len(k) != 32 {
				t.Fatal("a key that is not 32 bytes")
			}
			if again, err := keyfile.ParseEnvelope(keyfile.MarshalEnvelope(e)); err != nil || again != e {
				t.Fatalf("an envelope changes when it is written again: %q", b)
			}
		}
		_, _ = ParseTransferFile(b)
		_, _ = ParseOpCert(b)
		_, _ = ParseIssueCounter(b)
		_, _ = ParseDescriptor(b)
		if n, err := ParseCounter(b); err == nil && n < 0 {
			t.Fatalf("counter %d from %q", n, bytes.TrimSpace(b))
		}
	})
}

func hex64(b string) string {
	s := ""
	for range 32 {
		s += b
	}
	return s
}
