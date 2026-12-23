package streamporttest

// body is n deterministic bytes that differ between tags.
func body(n int, tag byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7) ^ tag
	}
	if n > 0 {
		b[0] = tag
	}
	return b
}
