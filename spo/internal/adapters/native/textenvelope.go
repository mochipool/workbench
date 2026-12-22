package native

import (
	"bytes"
	"encoding/json"
)

// textEnvelope renders a cardano-cli text envelope: three fields, the given
// indent, a trailing newline.
func textEnvelope(typ, desc, cborHex, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	if err := enc.Encode(struct {
		Type        string `json:"type"`
		Description string `json:"description"`
		CborHex     string `json:"cborHex"`
	}{typ, desc, cborHex}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil // Encode ends with a newline
}
