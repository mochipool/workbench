package peertunnel

import "encoding/hex"

func hexOf(b []byte) string { return hex.EncodeToString(b) }

// fixedDial is deriveDial of the zero key for the peer 01 00 .. 00, worked out
// apart from the code (python hmac: extract with a zero salt, expand).
const fixedDial = "31063bd447cb6789fc3cf090b036725317acc17866ec121ba3f19a28271b408a"
