package peertunnel

import (
	"encoding/hex"
	"testing"
)

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// fixedDial is deriveDial of the node key of 32 bytes 01 for the peer whose node
// private key is 32 bytes 02, worked out apart from the code (python: X25519 of
// RFC 7748, then HKDF with a zero salt by hmac).
const (
	fixedPeerHex = "ce8d3ad1ccb633ec7b70c17814a5c76ecd029685050d344745ba05870e587d59"
	fixedDial    = "fca58734a8525ad0ae8f9280dadaa7263d0aac3f359231a9cf6257cd6347eb17"
)

func fixedPeer(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(fixedPeerHex)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
