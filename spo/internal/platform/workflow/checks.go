package workflow

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// The checks of answers and the conversions into what the commands take. Amounts are
// asked in ada and shares in percent, as people say them.

var (
	nameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	tickerRE = regexp.MustCompile(`^[A-Za-z0-9]{3,5}$`)
	hostRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
)

func checkName(s string) error {
	if !nameRE.MatchString(s) {
		return errors.New("use letters, digits, - and _ only")
	}
	return nil
}

// decimal reads a number with at most places digits after the point as a whole number
// of its smallest part.
func decimal(s string, places int) (uint64, error) {
	whole, part, point := strings.Cut(s, ".")
	if whole == "" || point && part == "" || len(part) > places {
		return 0, fmt.Errorf("%q is not a number with at most %d decimals", s, places)
	}
	for _, c := range whole + part {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("%q is not a number", s)
		}
	}
	return strconv.ParseUint(whole+part+strings.Repeat("0", places-len(part)), 10, 64)
}

const maxAda = 45_000_000_000

func checkAda(s string) error {
	n, err := decimal(s, 6)
	if err != nil {
		return err
	}
	if n > maxAda*1_000_000 {
		return errors.New("that is more ada than there is")
	}
	return nil
}

// lovelace is an amount in ada as lovelace, "" for an answer that is none.
func lovelace(ada string) string {
	n, err := decimal(ada, 6)
	if err != nil {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

func checkAmount(s string) error {
	if strings.EqualFold(s, "all") {
		return nil
	}
	if n, err := decimal(s, 6); err == nil && n == 0 {
		return errors.New("give more than 0")
	}
	return checkAda(s)
}

func amount(s string) string {
	if strings.EqualFold(s, "all") {
		return "ALL"
	}
	return lovelace(s)
}

func checkPercent(s string) error {
	n, err := decimal(strings.TrimSuffix(s, "%"), 2)
	if err != nil {
		return err
	}
	if n > 10000 {
		return errors.New("a share is from 0 to 100 percent")
	}
	return nil
}

// share is a percentage as the decimal the pool settings hold: 5 is 0.05.
func share(percent string) string {
	n, err := decimal(strings.TrimSuffix(percent, "%"), 2)
	if err != nil {
		return ""
	}
	s := fmt.Sprintf("%d.%04d", n/10000, n%10000)
	for strings.HasSuffix(s, "0") && len(s) > len("0.00") {
		s = s[:len(s)-1]
	}
	return s
}

func splitRelay(s string) (host, port string, err error) {
	host, port, ok := strings.Cut(s, ":")
	if strings.HasPrefix(s, "[") { // [IPv6]:PORT
		host, port, ok = strings.Cut(s[1:], "]:")
	}
	n, perr := strconv.ParseUint(port, 10, 16)
	if !ok || perr != nil || n == 0 {
		return "", "", errors.New("write it as HOST:PORT, for example relay.example.com:3001")
	}
	return host, port, nil
}

func checkRelays(s string) error {
	for _, one := range strings.Split(s, ",") {
		host, _, err := splitRelay(strings.TrimSpace(one))
		if err != nil {
			return err
		}
		if _, err := netip.ParseAddr(host); err != nil && !hostRE.MatchString(host) {
			return fmt.Errorf("%q is neither a host name nor an IP address", host)
		}
	}
	return nil
}

// relays are HOST:PORT,... as the pool settings take them: TYPE:ENTRY:PORT.
func relays(s string) []string {
	var out []string
	for _, one := range strings.Split(s, ",") {
		host, port, err := splitRelay(strings.TrimSpace(one))
		if err != nil {
			continue
		}
		typ := "DNS"
		if a, err := netip.ParseAddr(host); err == nil {
			if typ = "IP"; a.Is6() {
				typ = "IP6"
			}
		}
		out = append(out, typ+":"+host+":"+port)
	}
	return out
}

func checkTicker(s string) error {
	if !tickerRE.MatchString(s) {
		return errors.New("a ticker is 3 to 5 letters or digits")
	}
	return nil
}

func atMost(n int) func(string) error {
	return func(s string) error {
		if len(s) > n {
			return fmt.Errorf("at most %d characters", n)
		}
		return nil
	}
}

func checkURL(max int) func(string) error {
	return func(s string) error {
		if !strings.HasPrefix(s, "https://") && !strings.HasPrefix(s, "http://") {
			return errors.New("start it with https://")
		}
		return atMost(max)(s)
	}
}

func checkWhole(s string) error {
	if _, err := strconv.ParseUint(s, 10, 32); err != nil {
		return errors.New("a whole number")
	}
	return nil
}

func oneOf(words ...string) func(string) error {
	return func(s string) error {
		for _, w := range words {
			if s == w {
				return nil
			}
		}
		return errors.New("one of " + strings.Join(words, ", "))
	}
}
