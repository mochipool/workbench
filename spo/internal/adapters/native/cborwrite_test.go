package native

// Hand-written CBOR for the tests that need bytes the library does not write.

func cborUint(b []byte, n uint64) []byte  { return cborHead(b, 0, n) }
func cborBytes(b []byte, p []byte) []byte { return append(cborHead(b, 2, uint64(len(p))), p...) }
func cborText(b []byte, s string) []byte  { return append(cborHead(b, 3, uint64(len(s))), s...) }
func cborArray(b []byte, n int) []byte    { return cborHead(b, 4, uint64(n)) }
func cborMap(b []byte, n int) []byte      { return cborHead(b, 5, uint64(n)) }
