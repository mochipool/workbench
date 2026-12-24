// Package initfiles is custodyport.NewWorkspaceFiles on a directory of this computer.
package initfiles

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mochipool/workbench/spo/internal/ports/custodyport"
)

// Dir is a workspace directory by its path.
type Dir string

var _ custodyport.NewWorkspaceFiles = Dir("")

// beside is what the sealed store keeps beside its file, in the order it is removed.
var beside = []string{"", ".head", ".head.lock", "-wal", "-shm", "-journal"}

func (d Dir) path(f custodyport.WorkspaceFile) string { return filepath.Join(string(d), string(f)) }

// MakeDir implements custodyport.NewWorkspaceFiles.
func (d Dir) MakeDir() error { return os.MkdirAll(string(d), 0o700) }

// Has implements custodyport.NewWorkspaceFiles.
func (d Dir) Has(f custodyport.WorkspaceFile) bool {
	_, err := os.Lstat(d.path(f))
	return err == nil
}

// Unfinished implements custodyport.NewWorkspaceFiles.
func (d Dir) Unfinished() string {
	var m struct {
		ID string `json:"id"`
	}
	raw, err := os.ReadFile(d.path(custodyport.InitMarker))
	if err != nil || json.Unmarshal(raw, &m) != nil {
		return ""
	}
	return m.ID
}

// Mark implements custodyport.NewWorkspaceFiles.
func (d Dir) Mark(u custodyport.Unfinished) error {
	path := d.path(custodyport.InitMarker)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "{\"policy\":%q,\"started\":%q,\"id\":%q}\n", u.Policy, u.Started.UTC().Format(time.RFC3339), u.ID)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

// Remove implements custodyport.NewWorkspaceFiles.
func (d Dir) Remove(files ...custodyport.WorkspaceFile) {
	for _, f := range files {
		if f != custodyport.SealedFile {
			os.Remove(d.path(f))
			continue
		}
		for _, suffix := range beside {
			os.Remove(d.path(f) + suffix)
		}
	}
}
