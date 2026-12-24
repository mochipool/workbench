// nsproof submits, on Cardano preprod through Koios, transactions that mint under
// a native script written in several CBOR forms, and prints for each what the
// library gouroboros makes of it and what the network answered.
//
//	nsproof key          make a throw-away key (key.seed) and print its address
//	nsproof run [N...]   run the cases (or cases N...) against the one UTxO of that
//	                     address; each transaction is also written to tx-N.hex
//	nsproof send FILE    submit the transaction in FILE (hex) and print the answer
//	nsproof make N HASH#INDEX LOVELACE [POLICY.NAME=QUANTITY ...]
//	                     write the transaction of case N over that input to tx-N.hex,
//	                     without the network
//
// send needs no key and no funds: it is how anyone repeats the answers with the
// transactions kept beside this program.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/blinklabs-io/gouroboros/cbor"
	"github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/ledger/conway"
	"golang.org/x/crypto/blake2b"
)

const koios = "https://preprod.koios.rest/api/v1"

// ---- CBOR, written by hand so that every byte is chosen here ----------------------

func head(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n < 1<<8:
		return []byte{m | 24, byte(n)}
	case n < 1<<16:
		return []byte{m | 25, byte(n >> 8), byte(n)}
	case n < 1<<32:
		return []byte{m | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	b := []byte{m | 27}
	for i := 7; i >= 0; i-- {
		b = append(b, byte(n>>(8*i)))
	}
	return b
}

func uintB(n uint64) []byte  { return head(0, n) }
func bytesB(b []byte) []byte { return append(head(2, uint64(len(b))), b...) }
func arr(items ...[]byte) []byte {
	return append(head(4, uint64(len(items))), bytes.Join(items, nil)...)
}
func mapB(kv ...[]byte) []byte { return append(head(5, uint64(len(kv)/2)), bytes.Join(kv, nil)...) }

func blake(size int, b []byte) []byte {
	h, _ := blake2b.New(size, nil)
	h.Write(b)
	return h.Sum(nil)
}

// ---- bech32 -----------------------------------------------------------------------

const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func polymod(v []byte) uint32 {
	gen := []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, x := range v {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(x)
		for i := range 5 {
			if top>>i&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32(hrp string, data []byte) string {
	var five []byte
	acc, bits := 0, 0
	for _, b := range data {
		acc = acc<<8 | int(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			five = append(five, byte(acc>>bits&31))
		}
	}
	if bits > 0 {
		five = append(five, byte(acc<<(5-bits)&31))
	}
	var exp []byte
	for _, c := range hrp {
		exp = append(exp, byte(c>>5))
	}
	exp = append(exp, 0)
	for _, c := range hrp {
		exp = append(exp, byte(c&31))
	}
	pm := polymod(append(append(exp, five...), 0, 0, 0, 0, 0, 0)) ^ 1
	out := hrp + "1"
	for _, d := range five {
		out += string(charset[d])
	}
	for i := range 6 {
		out += string(charset[pm>>(5*(5-i))&31])
	}
	return out
}

// ---- Koios ------------------------------------------------------------------------

func post(path, contentType string, body []byte) (int, []byte) {
	for attempt := 0; ; attempt++ {
		req, _ := http.NewRequest("POST", koios+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Accept", "application/json")
		resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode < 500 && resp.StatusCode != 429 || attempt >= 5 {
				return resp.StatusCode, b
			}
		} else if attempt >= 5 {
			return 0, []byte(err.Error())
		}
		time.Sleep(5 * time.Second)
	}
}

type utxo struct {
	Hash   string `json:"tx_hash"`
	Index  uint64 `json:"tx_index"`
	Value  string `json:"value"`
	Assets []struct {
		Policy string `json:"policy_id"`
		Name   string `json:"asset_name"`
		Qty    string `json:"quantity"`
	} `json:"asset_list"`
}

func utxos(addr string) []utxo {
	q, _ := json.Marshal(map[string]any{"_addresses": []string{addr}, "_extended": true})
	code, b := post("/address_utxos", "application/json", q)
	var out []utxo
	if code != 200 || json.Unmarshal(b, &out) != nil {
		fmt.Fprintf(os.Stderr, "address_utxos: %d %s\n", code, b)
		os.Exit(1)
	}
	return out
}

// ---- the transaction --------------------------------------------------------------

type coin struct {
	hash     []byte
	index    uint64
	lovelace uint64
	assets   map[string]uint64 // policy hex + "." + name hex
}

const (
	fee   = 250_000
	start = 250 // the validity interval starts here; both time locks ask for no more
)

var assetName = []byte("p")

func value(c coin) []byte {
	if len(c.assets) == 0 {
		return uintB(c.lovelace)
	}
	byPolicy := map[string][]string{}
	for k := range c.assets {
		p, _, _ := strings.Cut(k, ".")
		byPolicy[p] = append(byPolicy[p], k)
	}
	var policies []string
	for p := range byPolicy {
		policies = append(policies, p)
	}
	sort.Strings(policies)
	var kv [][]byte
	for _, p := range policies {
		sort.Strings(byPolicy[p])
		var names [][]byte
		for _, k := range byPolicy[p] {
			_, n, _ := strings.Cut(k, ".")
			nb, _ := hex.DecodeString(n)
			names = append(names, bytesB(nb), uintB(c.assets[k]))
		}
		pb, _ := hex.DecodeString(p)
		kv = append(kv, bytesB(pb), mapB(names...))
	}
	return arr(uintB(c.lovelace), mapB(kv...))
}

// build is a Conway transaction that spends in, mints one token under script and
// pays everything back to addr. The script's bytes go into the witness set as given.
func build(in coin, addr, script []byte, key ed25519.PrivateKey) (tx []byte, out coin) {
	policy := blake(28, append([]byte{0}, script...))
	out = coin{index: 0, lovelace: in.lovelace - fee, assets: map[string]uint64{}}
	for k, v := range in.assets {
		out.assets[k] = v
	}
	out.assets[hex.EncodeToString(policy)+"."+hex.EncodeToString(assetName)]++
	body := mapB(
		uintB(0), arr(arr(bytesB(in.hash), uintB(in.index))),
		uintB(1), arr(mapB(uintB(0), bytesB(addr), uintB(1), value(out))),
		uintB(2), uintB(fee),
		uintB(8), uintB(start),
		uintB(9), mapB(bytesB(policy), mapB(bytesB(assetName), uintB(1))),
	)
	out.hash = blake(32, body)
	sig := ed25519.Sign(key, out.hash)
	wits := mapB(
		uintB(0), arr(arr(bytesB(key.Public().(ed25519.PublicKey)), bytesB(sig))),
		uintB(1), arr(script),
	)
	return bytes.Join([][]byte{{0x84}, body, wits, {0xf5, 0xf6}}, nil), out
}

// submit offers the transaction to the network and returns the answer on one line.
func submit(tx []byte) (code int, text string) {
	for try := 1; ; try++ {
		var answer []byte
		code, answer = post("/submittx", "application/cbor", tx)
		text = strings.Join(strings.Fields(string(answer)), " ")
		// The service's own node was not reachable: the transaction was read
		// and never offered to a node. That is no answer about it.
		if !strings.Contains(text, "TxCmdTxSubmitConnectionError") || try >= 20 {
			return code, text
		}
		fmt.Printf("   preprod        the service could not reach its node (try %d); again in 15 s\n", try)
		time.Sleep(15 * time.Second)
	}
}

// send submits a transaction that is kept in a file, and says what gouroboros makes
// of the same bytes.
func send() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "nsproof send FILE")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	tx, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("file           %s, %d bytes\n", os.Args[2], len(tx))
	decoded, tErr := conway.NewConwayTransactionFromCbor(tx)
	fmt.Printf("gouroboros     whole transaction: err = %v\n", tErr)
	if tErr == nil {
		fmt.Printf("transaction    %s\n", decoded.Hash())
		for _, s := range decoded.WitnessSet.WsNativeScripts.Items() {
			fmt.Printf("native script  %x, decoded as %T\n", s.Cbor(), s.Item())
		}
	}
	code, text := submit(tx)
	fmt.Printf("preprod        HTTP %d: %s\n", code, text)
}

func loadKey() ed25519.PrivateKey {
	b, err := os.ReadFile("key.seed")
	if err != nil {
		fmt.Fprintln(os.Stderr, "no key.seed: run nsproof key first")
		os.Exit(1)
	}
	seed, _ := hex.DecodeString(strings.TrimSpace(string(b)))
	return ed25519.NewKeyFromSeed(seed)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "nsproof key | run [N...] | send FILE | make N HASH#INDEX LOVELACE [POLICY.NAME=QUANTITY ...]")
		os.Exit(2)
	}
	if os.Args[1] == "send" {
		send()
		return
	}
	if os.Args[1] == "key" {
		if _, err := os.Stat("key.seed"); err != nil {
			seed := make([]byte, 32)
			rand.Read(seed)
			os.WriteFile("key.seed", []byte(hex.EncodeToString(seed)+"\n"), 0o600)
		}
	}
	key := loadKey()
	kh := blake(28, key.Public().(ed25519.PublicKey))
	addrBytes := append([]byte{0x60}, kh...) // enterprise address, test networks
	addr := bech32("addr_test", addrBytes)
	if os.Args[1] == "key" {
		fmt.Println(addr)
		return
	}

	sigScript := func(typ byte) []byte { return append([]byte{0x82, typ, 0x58, 0x1c}, kh...) }
	cases := []struct {
		name   string
		script []byte
	}{
		{"slot 5 as simple value 5: [4, simple(5)]", []byte{0x82, 0x04, 0xe5}},
		{"control, slot 5 as an integer: [4, 5]", []byte{0x82, 0x04, 0x05}},
		{"slot 250 inside tag 256: [4, 256(250)]", []byte{0x82, 0x04, 0xd9, 0x01, 0x00, 0x18, 0xfa}},
		{"control, slot 250 as an integer: [4, 250]", []byte{0x82, 0x04, 0x18, 0xfa}},
		{"type 0 as simple value 0: [simple(0), key hash]", sigScript(0xe0)},
		{"control, type 0 as an integer: [0, key hash]", sigScript(0x00)},
	}

	if os.Args[1] == "make" {
		// nsproof make N HASH#INDEX LOVELACE [POLICY.NAME=QUANTITY ...]
		if len(os.Args) < 5 {
			fmt.Fprintln(os.Stderr, "nsproof make N HASH#INDEX LOVELACE [POLICY.NAME=QUANTITY ...]")
			os.Exit(2)
		}
		n, _ := strconv.Atoi(os.Args[2])
		h, ix, _ := strings.Cut(os.Args[3], "#")
		in := coin{assets: map[string]uint64{}}
		in.hash, _ = hex.DecodeString(h)
		in.index, _ = strconv.ParseUint(ix, 10, 64)
		in.lovelace, _ = strconv.ParseUint(os.Args[4], 10, 64)
		for _, a := range os.Args[5:] {
			k, q, _ := strings.Cut(a, "=")
			in.assets[k], _ = strconv.ParseUint(q, 10, 64)
		}
		if n < 1 || n > len(cases) || len(in.hash) != 32 || in.lovelace <= fee {
			fmt.Fprintln(os.Stderr, "nsproof make: no such case, or not an input")
			os.Exit(2)
		}
		tx, out := build(in, addrBytes, cases[n-1].script, key)
		file := fmt.Sprintf("tx-%d.hex", n)
		os.WriteFile(file, []byte(hex.EncodeToString(tx)+"\n"), 0o644)
		fmt.Printf("%s: %s, transaction %x, %d bytes\n", file, cases[n-1].name, out.hash, len(tx))
		return
	}

	us := utxos(addr)
	for try := 0; len(us) != 1 && try < 12; try++ { // one of the service's backends may be behind
		time.Sleep(5 * time.Second)
		us = utxos(addr)
	}
	if len(us) != 1 {
		fmt.Fprintf(os.Stderr, "%s has %d UTxOs, want 1\n", addr, len(us))
		os.Exit(1)
	}
	cur := coin{index: us[0].Index, assets: map[string]uint64{}}
	cur.hash, _ = hex.DecodeString(us[0].Hash)
	cur.lovelace, _ = strconv.ParseUint(us[0].Value, 10, 64)
	for _, a := range us[0].Assets {
		q, _ := strconv.ParseUint(a.Qty, 10, 64)
		cur.assets[a.Policy+"."+a.Name] = q
	}
	fmt.Printf("address   %s\nstart     %s#%d, %d lovelace\n\n", addr, us[0].Hash, cur.index, cur.lovelace)

	for i, c := range cases {
		if len(os.Args) > 2 && !strings.Contains(" "+strings.Join(os.Args[2:], " ")+" ", " "+strconv.Itoa(i+1)+" ") {
			continue // run 2 6: those cases only
		}
		tx, out := build(cur, addrBytes, c.script, key)
		fmt.Printf("== %s\n", c.name)
		fmt.Printf("   script bytes   %x\n", c.script)
		fmt.Printf("   policy id      %x\n", blake(28, append([]byte{0}, c.script...)))
		var ns common.NativeScript
		_, sErr := cbor.DecodeExact(c.script, &ns)
		_, tErr := conway.NewConwayTransactionFromCbor(tx)
		fmt.Printf("   gouroboros     script: err = %v; whole transaction: err = %v\n", sErr, tErr)
		fmt.Printf("   transaction    %x (%d bytes)\n", out.hash, len(tx))
		os.WriteFile(fmt.Sprintf("tx-%d.hex", i+1), []byte(hex.EncodeToString(tx)+"\n"), 0o644)
		code, text := submit(tx)
		fmt.Printf("   preprod        HTTP %d: %s\n", code, text)
		if code != 202 && code != 200 {
			fmt.Printf("   result         REFUSED by the network\n\n")
			continue
		}
		fmt.Printf("   result         ACCEPTED; waiting for a block")
		want := hex.EncodeToString(out.hash)
		found := false
		for range 60 {
			time.Sleep(10 * time.Second)
			fmt.Print(".")
			for _, u := range utxos(addr) {
				found = found || u.Hash == want
			}
			if found {
				break
			}
		}
		if !found {
			fmt.Println("\n   not seen in a block within 10 minutes; stopping")
			os.Exit(1)
		}
		fmt.Printf(" in a block\n\n")
		cur = out
	}
}
