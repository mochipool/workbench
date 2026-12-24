// Package providerport is what naming the chain providers of a workspace asks of the
// operator's settings file.
package providerport

import "errors"

// Koios, Ogmios and Node are the providers a workspace can name.
type (
	Koios  struct{ URL, ParametersURL string }
	Ogmios struct{ URL, TokenRecord string }
	Node   struct {
		Address        string
		TimeoutSeconds int
	}
)

// Providers are the providers that the settings name, nil for one that they do not, and
// what of the other settings a change of them looks at.
type Providers struct {
	Koios  *Koios
	Ogmios *Ogmios
	Node   *Node
	Order  []string // of preference; empty for the default

	Network, Mode string // read only
	// Removed: the file named a provider this program no longer has, and it is left out.
	Removed bool
	// Refusal is why the file must not be written again; nil when it may be.
	Refusal error
}

// ErrNoSettings: there is no settings file.
var ErrNoSettings = errors.New("there is no settings file")

// Settings is the settings file of one workspace.
type Settings interface {
	// Edit reads the providers, calls change, and writes them back with every other
	// setting as it was read. Nothing is written when change fails. A file that names a
	// removed provider is an error unless withoutRemoved.
	Edit(withoutRemoved bool, change func(*Providers) error) error
}
