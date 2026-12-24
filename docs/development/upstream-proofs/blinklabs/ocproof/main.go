// ocproof takes the operational certificate of a pool that is registered on Cardano
// preprod and shows what the library bursa does with it and with other encodings of
// the same certificate.
//
//	ocproof FILE POOL_ID_BECH32
//
// FILE is the certificate as cardano-cli and cardano-node read it (a text envelope).
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/blinklabs-io/bursa"
	"github.com/blinklabs-io/gouroboros/cbor"
	"golang.org/x/crypto/blake2b"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", a...)
	os.Exit(1)
}

func bstr(x []byte) []byte { return append([]byte{0x58, byte(len(x))}, x...) }

func main() {
	if len(os.Args) != 3 {
		die("ocproof FILE POOL_ID_BECH32")
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		die("%v", err)
	}
	var env struct {
		Type    string `json:"type"`
		CborHex string `json:"cborHex"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		die("the file is not a text envelope: %v", err)
	}
	cert, err := hex.DecodeString(env.CborHex)
	if err != nil {
		die("%v", err)
	}
	fmt.Printf("file              %s, %d bytes of CBOR, sha256 %x\n", env.Type, len(cert), sha256.Sum256(cert))

	// 1. bursa reads it, and it is the certificate of the pool on preprod.
	d, err := bursa.DecodeOpCert(cert)
	if err != nil {
		die("bursa.DecodeOpCert: %v", err)
	}
	h, _ := blake2b.New(28, nil)
	h.Write(d.ColdVKey)
	poolHex := hex.EncodeToString(h.Sum(nil))
	signed := func(d *bursa.DecodedOpCert) bool {
		msg := append([]byte{}, d.KESVKey...)
		msg = binary.BigEndian.AppendUint64(msg, d.IssueNumber)
		msg = binary.BigEndian.AppendUint64(msg, d.KESPeriod)
		return ed25519.Verify(d.ColdVKey, msg, d.ColdSig)
	}
	fmt.Printf("bursa reads it    counter %d, KES period %d, KES key %x…, cold key %x…\n", d.IssueNumber, d.KESPeriod, d.KESVKey[:6], d.ColdVKey[:6])
	fmt.Printf("cold signature    valid: %v\n", signed(d))
	fmt.Printf("pool id           %s (blake2b-224 of the cold key in the certificate)\n", poolHex)

	q, _ := json.Marshal(map[string]any{"_pool_bech32_ids": []string{os.Args[2]}})
	var pools []struct {
		Bech32 string `json:"pool_id_bech32"`
		Hex    string `json:"pool_id_hex"`
		Status string `json:"pool_status"`
		Ticker string `json:"ticker"`
	}
	for try := 0; try < 6 && len(pools) == 0; try++ {
		req, _ := http.NewRequest("POST", "https://preprod.koios.rest/api/v1/pool_info", bytes.NewReader(q))
		req.Header.Set("Content-Type", "application/json")
		if resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req); err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			json.Unmarshal(b, &pools)
		}
		if len(pools) == 0 {
			time.Sleep(5 * time.Second)
		}
	}
	if len(pools) != 1 {
		die("Koios preprod does not know %s", os.Args[2])
	}
	fmt.Printf("preprod (Koios)   %s is %s, id %s: same pool: %v\n\n", pools[0].Bech32, pools[0].Status, pools[0].Hex, strings.EqualFold(pools[0].Hex, poolHex))

	// 2. The library returns the parts and has no function that writes them. These are
	// the lines a caller writes itself; they give the bytes of the file.
	again, err := cbor.Encode([]any{[]any{d.KESVKey, d.IssueNumber, d.KESPeriod, d.ColdSig}, d.ColdVKey})
	if err != nil {
		die("%v", err)
	}
	fmt.Printf("written by hand   the parts bursa returned, encoded by the caller, are the file's bytes: %v\n\n", bytes.Equal(again, cert))

	// 3. Other encodings of the same certificate.
	n := func(v uint64, width int) []byte { // an unsigned integer in a chosen width
		switch width {
		case 1:
			return []byte{0x18, byte(v)}
		case 2:
			return []byte{0x19, byte(v >> 8), byte(v)}
		case 4:
			return []byte{0x1a, byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
		}
		b := []byte{0x1b}
		return binary.BigEndian.AppendUint64(b, v)
	}
	min := func(v uint64) []byte {
		b, _ := cbor.Encode(v)
		return b
	}
	j := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	kes, sig, cold := bstr(d.KESVKey), bstr(d.ColdSig), bstr(d.ColdVKey)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"as in the file", j([]byte{0x82, 0x84}, kes, min(d.IssueNumber), min(d.KESPeriod), sig, cold)},
		{"counter in 8 bytes", j([]byte{0x82, 0x84}, kes, n(d.IssueNumber, 8), min(d.KESPeriod), sig, cold)},
		{"KES period in 8 bytes", j([]byte{0x82, 0x84}, kes, min(d.IssueNumber), n(d.KESPeriod, 8), sig, cold)},
		{"indefinite outer array", j([]byte{0x9f, 0x84}, kes, min(d.IssueNumber), min(d.KESPeriod), sig, cold, []byte{0xff})},
		{"indefinite inner array", j([]byte{0x82, 0x9f}, kes, min(d.IssueNumber), min(d.KESPeriod), sig, []byte{0xff}, cold)},
	}
	fmt.Printf("%-24s %-6s %-10s %-10s %-11s %s\n", "encoding", "bytes", "same bytes", "bursa", "same fields", "signature")
	for _, c := range cases {
		v, err := bursa.DecodeOpCert(c.raw)
		if err != nil {
			fmt.Printf("%-24s %-6d %-10v refused: %v\n", c.name, len(c.raw), bytes.Equal(c.raw, cert), err)
			continue
		}
		same := v.IssueNumber == d.IssueNumber && v.KESPeriod == d.KESPeriod && bytes.Equal(v.KESVKey, d.KESVKey) && bytes.Equal(v.ColdSig, d.ColdSig) && bytes.Equal(v.ColdVKey, d.ColdVKey)
		fmt.Printf("%-24s %-6d %-10v %-10s %-11v valid: %v\n", c.name, len(c.raw), bytes.Equal(c.raw, cert), "reads it", same, signed(v))
	}
}
