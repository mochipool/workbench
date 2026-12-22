//go:build linux || darwin

package location

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"

	"github.com/mochipool/workbench/spo/internal/adapters/sqlitestore"
	"github.com/mochipool/workbench/spo/internal/ports/stateport"
)

// SealedFiles implements stateport.SealedFiles on the sealed store.
type SealedFiles struct{}

func (SealedFiles) Facts(path string) (stateport.Facts, error) {
	pol, _, err := sqlitestore.Describe(path)
	if err != nil {
		return stateport.Facts{}, err
	}
	ws, h, err := sqlitestore.InspectHead(path)
	if err != nil {
		return stateport.Facts{}, err
	}
	return stateport.Facts{Workspace: hex.EncodeToString(ws), Policy: string(pol), Head: stateport.Head(h)}, nil
}

func (SealedFiles) Contains(path string, h stateport.Head) (bool, error) {
	return sqlitestore.FileContains(path, sqlitestore.Head(h))
}

func (SealedFiles) SeedHead(path, workspace string, h stateport.Head) error {
	ws, err := hex.DecodeString(workspace)
	if err != nil {
		return err
	}
	return sqlitestore.WriteHeadRecord(path, ws, sqlitestore.Head(h))
}

// HeadMemory implements stateport.HeadMemory: a head record in the workspace
// directory, named after the location it is about.
type HeadMemory struct{ path string }

// MemoryOf is the record of l in the workspace directory home.
func MemoryOf(home string, l Location) HeadMemory {
	sum := sha256.Sum256([]byte(l.String()))
	return HeadMemory{filepath.Join(home, "store-"+hex.EncodeToString(sum[:8]))}
}

func (m HeadMemory) Load() (string, stateport.Head, bool, error) {
	ws, h, found, err := sqlitestore.ReadHeadRecord(m.path)
	return hex.EncodeToString(ws), stateport.Head(h), found, err
}

func (m HeadMemory) Advance(workspace string, h stateport.Head) error {
	ws, err := hex.DecodeString(workspace)
	if err != nil {
		return err
	}
	return sqlitestore.AdvanceHeadRecord(m.path, ws, sqlitestore.Head(h))
}

func (m HeadMemory) Replace(workspace string, h stateport.Head) error {
	ws, err := hex.DecodeString(workspace)
	if err != nil {
		return err
	}
	return sqlitestore.WriteHeadRecord(m.path, ws, sqlitestore.Head(h))
}
