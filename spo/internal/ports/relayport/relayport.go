// Package relayport is what the use cases of a group's own relay need of the
// machine it runs on.
package relayport

import "github.com/mochipool/workbench/spo/internal/domain/relay"

// File keeps the state of one relay.
type File interface {
	// Create writes the state of a new relay, and never replaces one.
	Create(relay.State) error
	Load() (relay.State, error)
	// Update reads, changes and writes as one step: two at once lose nothing. When
	// change fails, nothing is written.
	Update(change func(*relay.State) error) error
}

// Certifier makes a certificate for a host and the hash that members pin.
type Certifier func(host string) (certPEM, keyPEM string, hash [32]byte, err error)
