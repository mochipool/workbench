//go:build !linux || !(amd64 || arm64)

package camera

import "github.com/mochipool/workbench/spo/internal/ports/peerport"

// Open implements peerport.Camera.
func (Camera) Open(string) (peerport.Shots, error) { return nil, ErrNone }
