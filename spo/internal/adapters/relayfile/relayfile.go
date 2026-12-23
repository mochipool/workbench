//go:build unix

// Package relayfile keeps the state of a relay (domain/relay) in one file of a
// directory. The file is not sealed: a relay must start again after a reboot with
// nobody there, and its one secret, the key of its certificate, opens no message.
package relayfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/ports/relayport"
)

// Name is the file in the directory.
const Name = "relay.json"

// Dir is the directory of one relay.
type Dir string

var _ relayport.File = Dir("")

const maxBytes = 32 << 20 // more than MaxMembers passes

type file struct {
	Version int      `json:"spo-relay"`
	Address string   `json:"address"`
	Cert    string   `json:"certificate"`
	Key     string   `json:"private_key"`
	Members []member `json:"members"`
}

type member struct {
	Name string   `json:"name"`
	Keys []string `json:"keys"`
}

// Create writes the state of a new relay. It never replaces one.
//
// spec: SPO-Xrelay-SEC-003
func (d Dir) Create(s relay.State) error {
	dir := string(d)
	b, err := encode(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := write(dir, b)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	err = os.Link(tmp, filepath.Join(dir, Name)) // fails when there is one
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("there is a relay in %s already (%s): nothing was changed. A new one would have another certificate, and every member would need its new address", dir, Name)
	}
	return err
}

// Load reads the state.
//
// spec: SPO-Xrelay-SEC-003
func (d Dir) Load() (relay.State, error) {
	dir := string(d)
	path := filepath.Join(dir, Name)
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return relay.State{}, fmt.Errorf("there is no relay in %s: make one with spo relay init --host HOST, or name its directory with -C", dir)
	}
	if err != nil {
		return relay.State{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return relay.State{}, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return relay.State{}, fmt.Errorf("%s holds the relay's private key and others can read or change it: chmod 600 %s", path, path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return relay.State{}, err
	}
	s, err := decode(b)
	if err != nil {
		return relay.State{}, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Update changes the state. Two that run at once do not lose a change.
func (d Dir) Update(change func(*relay.State) error) error {
	dir := string(d)
	h, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer h.Close()
	if err := unix.Flock(int(h.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	s, err := d.Load()
	if err != nil {
		return err
	}
	if err := change(&s); err != nil {
		return err
	}
	b, err := encode(s)
	if err != nil {
		return err
	}
	tmp, err := write(dir, b)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := os.Rename(tmp, filepath.Join(dir, Name)); err != nil {
		return err
	}
	return h.Sync()
}

// write puts b in a new private file of dir.
func write(dir string, b []byte) (name string, err error) {
	f, err := os.CreateTemp(dir, Name+".tmp-*") // mode 0600
	if err != nil {
		return "", err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func encode(s relay.State) ([]byte, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	f := file{Version: 1, Address: s.Address.String(), Cert: s.CertPEM, Key: s.KeyPEM, Members: []member{}}
	for _, m := range s.Members {
		f.Members = append(f.Members, member{m.Name, relay.HexKeys(m.Keys)})
	}
	return json.MarshalIndent(f, "", "  ")
}

func decode(b []byte) (relay.State, error) {
	var f file
	if len(b) > maxBytes || json.Unmarshal(b, &f) != nil || f.Version != 1 {
		return relay.State{}, errors.New("this is not a relay's file, or one of a newer version of spo")
	}
	a, err := relay.Parse(f.Address)
	if err != nil {
		return relay.State{}, err
	}
	s := relay.State{Address: a, CertPEM: f.Cert, KeyPEM: f.Key}
	for _, m := range f.Members {
		keys, err := relay.ParseKeys(m.Keys)
		if err != nil {
			return relay.State{}, fmt.Errorf("member %q: %w", m.Name, err)
		}
		s.Members = append(s.Members, relay.Member{Name: m.Name, Keys: keys})
	}
	return s, s.Check()
}
