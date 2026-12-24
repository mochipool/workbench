package config

import (
	"errors"
	"io/fs"

	"github.com/mochipool/workbench/spo/internal/ports/providerport"
)

// ProviderSettings is providerport.Settings on the configuration file of a directory.
type ProviderSettings string

var _ providerport.Settings = ProviderSettings("")

// Edit implements providerport.Settings.
func (dir ProviderSettings) Edit(withoutRemoved bool, change func(*providerport.Providers) error) error {
	c, err := load(string(dir), withoutRemoved)
	if errors.Is(err, fs.ErrNotExist) {
		return providerport.ErrNoSettings
	}
	if err != nil {
		return err
	}
	p := providerport.Providers{Koios: (*providerport.Koios)(c.Koios), Ogmios: (*providerport.Ogmios)(c.Ogmios), Node: (*providerport.Node)(c.Node),
		Order: c.Order, Network: c.Network, Mode: c.Mode, Removed: c.RemovedProvider, Refusal: c.RewriteRefusal()}
	if err := change(&p); err != nil {
		return err
	}
	c.Koios, c.Ogmios, c.Node, c.Order = (*Koios)(p.Koios), (*Ogmios)(p.Ogmios), (*Node)(p.Node), p.Order
	return Save(string(dir), c)
}
