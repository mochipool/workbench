//go:build !unix

package config

import (
	"fmt"
	"os"
)

// readFile reads the settings file p. Without a Unix owner and mode to check, the
// file never names a Vault or KMS backend (SPO-Xunlock-PRE-050): it fails closed.
func readFile(p string) (data []byte, untrusted error, err error) {
	data, err = os.ReadFile(p)
	if err != nil {
		return nil, nil, err
	}
	if len(data) > MaxFileSize {
		return nil, nil, fmt.Errorf("%s is larger than %d bytes", p, MaxFileSize)
	}
	return data, fmt.Errorf("%w: %s: %w", ErrUntrustedFile, p, fmt.Errorf("%w (its owner and mode cannot be checked on this platform)", ErrPlatformUnchecked)), nil
}
