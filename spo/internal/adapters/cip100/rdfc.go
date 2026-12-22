package cip100

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The RDF dataset canonicalisation that the CIPs name (URDNA2015, the algorithm
// that became W3C RDFC-1.0): every blank node gets a name that depends only on
// the dataset, and the statements are written sorted.

type nodeKind uint8

const (
	noNode nodeKind = iota // the default graph
	iriNode
	blankNode
	literalNode
)

type node struct {
	kind               nodeKind
	value, dtype, lang string
}

type quad struct {
	s node
	p string
	o node
	g node
}

// text writes a statement as canonical N-Quads. rename gives the names of blank
// nodes; nil keeps them.
func (q quad) text(rename func(string) string) string {
	var b strings.Builder
	put := func(n node) {
		switch n.kind {
		case iriNode:
			b.WriteString("<" + n.value + ">")
		case blankNode:
			name := n.value
			if rename != nil {
				name = rename(name)
			}
			b.WriteString("_:" + name)
		case literalNode:
			b.WriteByte('"')
			literalEscaper.WriteString(&b, n.value)
			b.WriteByte('"')
			if n.lang != "" {
				b.WriteString("@" + n.lang)
			} else if n.dtype != "" && n.dtype != "http://www.w3.org/2001/XMLSchema#string" {
				b.WriteString("^^<" + n.dtype + ">")
			}
		}
	}
	put(q.s)
	b.WriteString(" <" + q.p + "> ")
	put(q.o)
	if q.g.kind != noNode {
		b.WriteByte(' ')
		put(q.g)
	}
	b.WriteString(" .\n")
	return b.String()
}

// Only these four are escaped by URDNA2015 and by the tools that sign. RDFC-1.0
// also escapes the other control characters.
var literalEscaper = strings.NewReplacer(`"`, `\"`, `\`, `\\`, "\n", `\n`, "\r", `\r`)

// maxWork bounds the canonicalisation, in bytes written and hashed. The naming of
// blank nodes that look alike tries permutations, which is exponential on a
// crafted document, and a list of equal values costs the square of its length. The
// heaviest signed document known, a parameter update with three cost models of up
// to 350 numbers, needs 1.4 million units.
const maxWork = 32 << 20

var errWork = errors.New("the document takes too much work to canonicalise: it has many parts that look alike, as only a crafted document does")

type issuer struct {
	prefix string
	names  map[string]string
	order  []string
}

func newIssuer(prefix string) *issuer { return &issuer{prefix: prefix, names: map[string]string{}} }

func (i *issuer) issue(id string) string {
	if n, ok := i.names[id]; ok {
		return n
	}
	n := i.prefix + strconv.Itoa(len(i.order))
	i.names[id] = n
	i.order = append(i.order, id)
	return n
}

func (i *issuer) clone() *issuer {
	return &issuer{prefix: i.prefix, names: maps.Clone(i.names), order: slices.Clone(i.order)}
}

type canon struct {
	quads []quad
	of    map[string][]int // the statements that name a blank node
	hash  map[string]string
	final *issuer
	work  int
}

func (c *canon) spend(n int) error {
	c.work += n + 32
	if c.work > maxWork {
		return errWork
	}
	return nil
}

// less16 orders text by UTF-16 code units, as the JavaScript tools that sign do.
// It differs from the order of the bytes only where a character above U+FFFF
// meets one from U+E000 to U+FFFF.
func less16(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	if n == len(a) || n == len(b) {
		return len(a) - len(b)
	}
	for n > 0 && !utf8.RuneStart(a[n]) {
		n--
	}
	ra, _ := utf8.DecodeRuneInString(a[n:])
	rb, _ := utf8.DecodeRuneInString(b[n:])
	if (ra > 0xffff) != (rb > 0xffff) {
		// the first code unit of a character above U+FFFF is a surrogate
		unit := func(r rune) rune {
			if r > 0xffff {
				return 0xd800
			}
			return r
		}
		return int(unit(ra)) - int(unit(rb))
	}
	return int(ra) - int(rb)
}

// canonicalise returns the canonical N-Quads of a dataset.
func canonicalise(quads []quad) (string, int, error) {
	c := &canon{quads: quads, of: map[string][]int{}, hash: map[string]string{}, final: newIssuer("c14n")}
	var ids []string
	for i, q := range quads {
		for _, n := range [...]node{q.s, q.o, q.g} {
			if n.kind != blankNode {
				continue
			}
			l := c.of[n.value]
			if l == nil {
				ids = append(ids, n.value)
			}
			if len(l) == 0 || l[len(l)-1] != i {
				c.of[n.value] = append(l, i)
			}
		}
	}
	alike := map[string][]string{}
	for _, id := range ids {
		h, err := c.firstDegree(id)
		if err != nil {
			return "", c.work, err
		}
		c.hash[id] = h
		alike[h] = append(alike[h], id)
	}
	hashes := make([]string, 0, len(alike))
	for h := range alike {
		hashes = append(hashes, h)
	}
	slices.Sort(hashes)
	for _, h := range hashes {
		if len(alike[h]) == 1 {
			c.final.issue(alike[h][0])
		}
	}
	for _, h := range hashes {
		if len(alike[h]) == 1 {
			continue
		}
		var results []pathResult
		for _, id := range alike[h] {
			if _, ok := c.final.names[id]; ok {
				continue
			}
			tmp := newIssuer("b")
			tmp.issue(id)
			r, err := c.nDegree(id, tmp)
			if err != nil {
				return "", c.work, err
			}
			results = append(results, r)
		}
		slices.SortStableFunc(results, func(a, b pathResult) int { return strings.Compare(a.hash, b.hash) })
		for _, r := range results {
			for _, id := range r.issued.order {
				c.final.issue(id)
			}
		}
	}
	lines := make([]string, len(quads))
	for i, q := range quads {
		lines[i] = q.text(c.final.issue)
		if err := c.spend(len(lines[i])); err != nil {
			return "", c.work, err
		}
	}
	slices.SortFunc(lines, less16)
	return strings.Join(slices.Compact(lines), ""), c.work, nil
}

func (c *canon) firstDegree(id string) (string, error) {
	lines := make([]string, 0, len(c.of[id]))
	for _, i := range c.of[id] {
		l := c.quads[i].text(func(n string) string {
			if n == id {
				return "a"
			}
			return "z"
		})
		if err := c.spend(len(l)); err != nil {
			return "", err
		}
		lines = append(lines, l)
	}
	slices.SortFunc(lines, less16)
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type pathResult struct {
	hash   string
	issued *issuer
}

func (c *canon) name(id string, tmp *issuer) string {
	if n, ok := c.final.names[id]; ok {
		return "_:" + n
	}
	if n, ok := tmp.names[id]; ok {
		return "_:" + n
	}
	return c.hash[id]
}

func (c *canon) nDegree(id string, tmp *issuer) (pathResult, error) {
	related := map[string][]string{}
	for _, i := range c.of[id] {
		q := c.quads[i]
		for _, r := range [...]struct {
			n   node
			pos string
		}{{q.s, "s"}, {q.o, "o"}, {q.g, "g"}} {
			if r.n.kind != blankNode || r.n.value == id {
				continue
			}
			in := r.pos
			if r.pos != "g" {
				in += "<" + q.p + ">"
			}
			in += c.name(r.n.value, tmp)
			if err := c.spend(len(in)); err != nil {
				return pathResult{}, err
			}
			sum := sha256.Sum256([]byte(in))
			h := hex.EncodeToString(sum[:])
			related[h] = append(related[h], r.n.value)
		}
	}
	hashes := make([]string, 0, len(related))
	for h := range related {
		hashes = append(hashes, h)
	}
	slices.Sort(hashes)
	var data strings.Builder
	for _, h := range hashes {
		data.WriteString(h)
		chosen, issued, err := c.bestPath(related[h], tmp)
		if err != nil {
			return pathResult{}, err
		}
		data.WriteString(chosen)
		tmp = issued
	}
	if err := c.spend(data.Len()); err != nil {
		return pathResult{}, err
	}
	sum := sha256.Sum256([]byte(data.String()))
	return pathResult{hash: hex.EncodeToString(sum[:]), issued: tmp}, nil
}

// bestPath tries every order of the related nodes that share a hash and keeps the
// one whose path sorts first.
func (c *canon) bestPath(ids []string, tmp *issuer) (string, *issuer, error) {
	best := ""
	var bestIssued *issuer
	if len(ids) == 1 {
		// One order: nothing to compare, and no caller uses tmp again, so it needs
		// no copy. A list is a chain of these.
		return c.path(ids, tmp, "")
	}
	order := slices.Clone(ids)
	slices.Sort(order)
	for more := true; more; more = nextPermutation(order) {
		if err := c.spend(64 * len(tmp.order)); err != nil {
			return "", nil, err
		}
		path, issued, err := c.path(order, tmp.clone(), best)
		if err != nil {
			return "", nil, err
		}
		if issued != nil && (bestIssued == nil || path < best) {
			best, bestIssued = path, issued
		}
	}
	return best, bestIssued, nil
}

// path is the path of one order, with names issued by issued; a nil issuer in the
// answer says that it cannot beat best.
func (c *canon) path(order []string, issued *issuer, best string) (string, *issuer, error) {
	path := ""
	var recurse []string
	grow := func(s string) (lost bool, err error) {
		path += s
		return best != "" && path > best, c.spend(len(path))
	}
	for _, id := range order {
		n, ok := c.final.names[id]
		if !ok {
			if _, seen := issued.names[id]; !seen {
				recurse = append(recurse, id)
			}
			n = issued.issue(id)
		}
		if lost, err := grow("_:" + n); lost || err != nil {
			return "", nil, err
		}
	}
	for _, id := range recurse {
		r, err := c.nDegree(id, issued)
		if err != nil {
			return "", nil, err
		}
		s := "_:" + issued.issue(id) + "<" + r.hash + ">"
		issued = r.issued
		if lost, err := grow(s); lost || err != nil {
			return "", nil, err
		}
	}
	return path, issued, nil
}

func nextPermutation(s []string) bool {
	i := len(s) - 2
	for i >= 0 && s[i] >= s[i+1] {
		i--
	}
	if i < 0 {
		return false
	}
	j := len(s) - 1
	for s[j] <= s[i] {
		j--
	}
	s[i], s[j] = s[j], s[i]
	slices.Reverse(s[i+1:])
	return true
}
