// Package relayadmin is what the operator of a group's own relay does: make it, and
// say which members it serves. It has no part in a workspace.
package relayadmin

import (
	"github.com/mochipool/workbench/spo/internal/domain/relay"
	"github.com/mochipool/workbench/spo/internal/ports/relayport"
)

// Service is the relay of one directory.
type Service struct {
	File        relayport.File
	Certificate relayport.Certifier
}

// Init makes a relay that serves nobody yet, and returns its address.
//
// spec: SPO-Xrelay-IF-003, SPO-Xrelay-SEC-002
func (s Service) Init(host string, port, stun int) (relay.Address, error) {
	a := relay.Address{Host: host, Port: port, STUN: stun, Cert: [32]byte{1}}
	if err := a.Check(); err != nil { // before a key is made
		return relay.Address{}, err
	}
	st := relay.State{}
	var err error
	if st.CertPEM, st.KeyPEM, a.Cert, err = s.Certificate(host); err != nil {
		return relay.Address{}, err
	}
	st.Address = a
	return a, s.File.Create(st)
}

// Allow admits the keys of a pass file under the operator's name for the member, in
// place of an older pass. The label is what the maker of the pass calls itself.
//
// spec: SPO-Xrelay-IF-002, SPO-Xrelay-IF-003
func (s Service) Allow(name string, pass []byte) (p relay.Pass, replaced bool, err error) {
	if p, err = relay.ParsePass(pass); err != nil {
		return relay.Pass{}, false, err
	}
	err = s.File.Update(func(st *relay.State) (err error) {
		replaced, err = st.Allow(name, p)
		return err
	})
	return p, replaced, err
}

// Deny takes a member away.
//
// spec: SPO-Xrelay-IF-003
func (s Service) Deny(name string) error {
	return s.File.Update(func(st *relay.State) error { return st.Deny(name) })
}
