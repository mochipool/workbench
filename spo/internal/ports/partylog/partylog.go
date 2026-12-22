// Package partylog is the audit log of what happens between parties as a record of
// the store. The rules of the log are party.EventLog's; this package reads and writes
// it, in the transaction of the caller, so that an event commits with the change it
// records. Collaboration, Mail and Peer link all write to the one log, so it is with
// the shared ports.
package partylog

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/mochipool/workbench/spo/internal/domain/party"
	"github.com/mochipool/workbench/spo/internal/ports"
)

var eventsRef = ports.NamedRef{Name: "log", Kind: ports.MultisigEvents}

func read(r ports.NamedReader) (party.EventLog, error) {
	var l party.EventLog
	b, err := r.Get(eventsRef)
	if errors.Is(err, ports.ErrNotFound) {
		return l, nil
	}
	if err != nil {
		return l, err
	}
	if len(b) > 0 && b[0] == '[' { // the older form: one list, all security
		if err := json.Unmarshal(b, &l.Security); err != nil {
			return l, fmt.Errorf("the multi-party event log is corrupt: %w", err)
		}
		return l, nil
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return l, fmt.Errorf("the multi-party event log is corrupt: %w", err)
	}
	return l, nil
}

func change(w ports.NamedWriter, f func(*party.EventLog)) error {
	l, err := read(w)
	if err != nil {
		return err
	}
	f(&l)
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return w.Put(eventsRef, b)
}

// Events reads the security log, oldest first.
func Events(r ports.NamedReader) ([]party.Event, error) {
	l, err := read(r)
	return l.Security, err
}

// Noise reads the ring of unauthenticated refusals, oldest first, and how many
// there have been in all.
func Noise(r ports.NamedReader) (ring []party.Event, total uint64, err error) {
	l, err := read(r)
	return l.Noise, l.NoiseTotal, err
}

// Append is party.EventLog.Append inside the caller's transaction.
func Append(w ports.NamedWriter, e party.Event) error {
	return change(w, func(l *party.EventLog) { l.Append(e) })
}

// AppendRefusal is party.EventLog.Refuse inside the caller's transaction.
func AppendRefusal(w ports.NamedWriter, e party.Event) error {
	return change(w, func(l *party.EventLog) { l.Refuse(e) })
}

// AppendNoise is party.EventLog.Unknown inside the caller's transaction.
func AppendNoise(w ports.NamedWriter, e party.Event) error {
	return change(w, func(l *party.EventLog) { l.Unknown(e) })
}
