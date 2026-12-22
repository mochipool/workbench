package cose

import "testing"

// Text that is not UTF-8 is malformed CBOR, and other readers refuse it. (A
// repeated map key is read on purpose: walletproof has the strict parser.)
//
// spec: SPO-Xledger-PRE-943
func TestDecodeRefusesTextThatIsNotUTF8(t *testing.T) {
	if _, err := decodeAll([]byte{0x61, 0xff}); err == nil {
		t.Error("text that is not UTF-8 was accepted")
	}
	if _, err := decodeAll([]byte{0x62, 0xc3, 0xa9}); err != nil {
		t.Error(err)
	}
}
