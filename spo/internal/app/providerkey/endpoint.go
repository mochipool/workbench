package providerkey

import (
	"errors"
	"fmt"
)

// Kind is the kind of provider a word names: "demeter" is a hosted Ogmios.
func Kind(word string) string {
	if word == "demeter" {
		return "ogmios"
	}
	return word
}

// Endpoint is what an endpoint, as the operator wrote it, says of itself.
type Endpoint struct {
	Given bool // false for none: the network's default is meant
	Web   bool // an absolute http or https URL
	HTTPS bool
	// Local is a host of this machine, written so that no resolver answers for it.
	Local bool
	// KeyInHost is an API key as a label of the host name.
	KeyInHost bool
	// Extra is a user name, a password, a query or a fragment.
	Extra bool
}

// CheckEndpoint is which endpoint the provider of the word may have. An Ogmios has no
// default, and its API key is in a record: none may be in config.toml, in a name lookup,
// or cross the network in the clear.
//
// spec: SPO-Xcustody-PRE-804
func CheckEndpoint(word string, e Endpoint) error {
	ogmios := Kind(word) == "ogmios"
	switch {
	case !e.Given && ogmios:
		return fmt.Errorf("%s has no default endpoint: give yours with: spo provider set %s --url URL", word, word)
	case !e.Given:
		return nil
	case !e.Web:
		return errors.New("--url must be an absolute http(s) URL")
	case !ogmios:
		return nil
	case e.KeyInHost:
		return errors.New("this endpoint has the API key in its host name, which would put the key in config.toml and in name lookups: give the endpoint without the key, and store the key with: spo provider token set demeter")
	case e.Extra:
		return errors.New("--url must not carry credentials, a query or a fragment; store an API key with: spo provider token set " + word)
	case !e.HTTPS && !e.Local:
		return errors.New("--url must be https: the API key and your queries would cross the network in the clear (http is accepted for this machine only)")
	}
	return nil
}
