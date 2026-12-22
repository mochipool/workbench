package multisig

import (
	"bytes"
	"os"
	"testing"

	"github.com/mochipool/workbench/spo/internal/ports"
	"github.com/mochipool/workbench/spo/test/plainstore"
)

// The records of the coordinator and of the signer, written by the code before the
// requests were part of the signing session's domain, are read and written back byte
// for byte. The files are never made anew.
//
// spec: SPO-Xparty-INV-840
func TestStoredRequestRecordsStayByteForByte(t *testing.T) {
	st, err := plainstore.OpenTestnet(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"coordinator", "coordinator-empty", "signer", "signer-empty"} {
		want, err := os.ReadFile("testdata/record-" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		err = st.Update(t.Context(), func(w ports.NamedWriter) error {
			ref := signerRef
			if name[0] == 'c' {
				ref = coordRef
			}
			if err := w.Put(ref, want); err != nil {
				return err
			}
			if name[0] == 'c' {
				s, err := readCoord(w)
				if err != nil {
					return err
				}
				if err := writeJSON(w, coordRef, s); err != nil {
					return err
				}
			} else {
				s, err := readSigner(w)
				if err != nil {
					return err
				}
				if err := writeJSON(w, signerRef, s); err != nil {
					return err
				}
			}
			got, err := w.Get(ref)
			if err == nil && !bytes.Equal(got, want) {
				t.Errorf("%s:\n got %s\nwant %s", name, got, want)
			}
			return err
		})
		if err != nil {
			t.Fatal(name, err)
		}
	}
}
