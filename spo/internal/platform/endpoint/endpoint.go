// Package endpoint normalises where a chain provider lives, to decide whether
// two providers are on one host (ADR 0006: a cross-check needs different
// operators, so two sources behind one host are one source).
//
// Nothing is resolved over the network: a name is compared as written, after
// lower-casing, removing trailing dots, the port, IPv6 brackets and an IPv6
// zone. A numeric IPv4 host is read in every form a resolver accepts (decimal
// 2130706433, hexadecimal 0x7f000001, octal, short 127.1), an IPv4-mapped IPv6
// address as the IPv4 address, so two spellings of one address are one host.
// Every address of 127.0.0.0/8, ::1, "localhost" and a Unix socket path are all
// "this machine".
package endpoint

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Loopback is the host name given to everything on this machine.
const Loopback = "this machine"

// Host is the normalised host of an endpoint: a URL (https://host:port/path),
// "tcp://host:port", "unix:PATH" or a bare socket path, and loopback is true
// when it is this machine. An endpoint with no host gives "" and false.
func Host(raw string) (host string, loopback bool) {
	raw = strings.TrimSpace(raw)
	switch {
	case raw == "":
		return "", false
	case strings.HasPrefix(raw, "unix:"), strings.HasPrefix(raw, "/"), strings.HasPrefix(raw, "./"), !strings.Contains(raw, "://") && !strings.Contains(raw, ":"):
		return Loopback, true
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		// host:port with no scheme
		h, _, serr := net.SplitHostPort(raw)
		if serr != nil {
			return "", false
		}
		return normalise(h)
	}
	return normalise(u.Hostname())
}

// PlainHTTP reports whether a URL's host may be reached without TLS: the name
// localhost, or a loopback address written as one. It takes less than Host's
// loopback, which answers another question (are two hosts one): a name under
// .localhost, a name with a trailing dot or a legacy number is given to the
// resolver, so somebody on the network may be the one who answers for it.
func PlainHTTP(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	return strings.EqualFold(h, "localhost") || ip != nil && ip.IsLoopback()
}

func normalise(h string) (string, bool) {
	h = strings.ToLower(strings.TrimRight(strings.Trim(h, "[]"), "."))
	// An IPv6 zone (fe80::1%eth0, or %25eth0 as a URL writes it) names an
	// interface of this machine, not another host.
	if k := strings.IndexByte(h, '%'); k >= 0 {
		h = h[:k]
	}
	if h == "" {
		return "", false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return Loopback, true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		ip = legacyIPv4(h)
	}
	if ip != nil {
		// Every address of 127.0.0.0/8, ::1, the unspecified addresses and their
		// IPv4-mapped forms are this machine.
		if ip.IsLoopback() || ip.IsUnspecified() {
			return Loopback, true
		}
		return ip.String(), false
	}
	return h, false
}

// legacyIPv4 reads the numeric IPv4 forms a resolver accepts and net.ParseIP
// does not: a single number (2130706433), hexadecimal (0x7f000001), octal
// (0177.0.0.1) and the short forms in which the last number fills the rest
// (127.1, 127.0.1). nil when h is not one.
func legacyIPv4(h string) net.IP {
	parts := strings.Split(h, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return nil
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return nil
		}
		base := 10
		switch {
		case strings.HasPrefix(p, "0x"):
			base, p = 16, p[2:]
			if p == "" {
				return nil
			}
		case len(p) > 1 && p[0] == '0':
			base, p = 8, p[1:]
		}
		v, err := strconv.ParseUint(p, base, 32)
		if err != nil {
			return nil
		}
		vals[i] = v
	}
	last := vals[len(vals)-1]
	if last >= 1<<(8*uint(5-len(vals))) {
		return nil
	}
	var n uint64
	for i, v := range vals[:len(vals)-1] {
		if v > 255 {
			return nil
		}
		n |= v << (8 * uint(3-i))
	}
	n |= last
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

// Same reports whether two endpoints are on one host: the same normalised
// name, or both on this machine. An endpoint with no host is never the same.
func Same(a, b string) bool {
	ha, _ := Host(a)
	hb, _ := Host(b)
	return ha != "" && ha == hb
}

// HasDemeterKey reports a URL in Demeter's form with the API key as the first
// label of the host name (https://dmtr_....host). Such a URL is a secret, and a
// host name is seen by every resolver on the way; the key belongs in a header.
func HasDemeterKey(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	return err == nil && strings.HasPrefix(strings.ToLower(u.Hostname()), "dmtr_")
}

// CheckNode says whether a node address is of a form that can be dialled: a socket
// path, unix:PATH or tcp://host:port.
func CheckNode(addr string) error {
	switch {
	case addr == "":
		return errors.New("the node address is empty")
	case strings.ContainsAny(addr, "\r\n\x00"):
		return errors.New("the node address has a control character")
	case strings.HasPrefix(addr, "tcp://"):
		if _, _, err := net.SplitHostPort(strings.TrimPrefix(addr, "tcp://")); err != nil {
			return fmt.Errorf("tcp address %q: want tcp://host:port", addr)
		}
	case strings.HasPrefix(addr, "unix:"):
		if strings.TrimLeft(strings.TrimPrefix(strings.TrimPrefix(addr, "unix:"), "//"), "/") == "" {
			return fmt.Errorf("unix address %q names no path", addr)
		}
	case strings.Contains(addr, "://"):
		return fmt.Errorf("address scheme in %q is not supported; use a socket path or tcp://host:port", addr)
	}
	return nil
}
