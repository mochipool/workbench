package governance

import (
	"context"
	"errors"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/governance"
	"github.com/mochipool/workbench/spo/internal/domain/txparam"
	"github.com/mochipool/workbench/spo/internal/ports"
)

type memFiles map[string][]byte

func (m memFiles) ReadMetadataFile(p string) ([]byte, error) {
	if b, ok := m[p]; ok {
		return b, nil
	}
	return nil, ports.ErrNotFound
}

// The extra parameters of the certificate scripts reach every transaction: the metadata
// file and the message are in the body, and a missing file is refused before the operator
// is asked.
//
// spec: SPO-21d-IF-002, SPO-23c-IF-002, SPO-24b-IF-004, SPO-25b-IF-003
func TestExtrasReachEveryTransaction(t *testing.T) {
	for name, build := range map[string]func(t *testing.T, r *rig) func(*txparam.Extras) error{
		"drep retire": func(t *testing.T, r *rig) func(*txparam.Extras) error {
			dr := &fakeDReps{src: "koios", l: r.l, r: registeredDRep(500_000_000, "")}
			uc := RetireDRep{Base: r.base, Certs: r.certs, DReps: dr, Sources: SingleSourceAcknowledged, OnSingle: noopHook}
			return func(ex *txparam.Extras) error {
				_, err := uc.Run(context.Background(), RetireDRepRequest{DRep: "d", Payer: "w.payment", Extras: ex})
				return err
			}
		},
		"committee authorize": func(t *testing.T, r *rig) func(*txparam.Extras) error {
			uc := r.authorize(&fakeCommittee{l: r.l, cold: chain.None[governance.CommitteeMember]()})
			return func(ex *txparam.Extras) error {
				_, err := uc.Run(context.Background(), AuthorizeRequest{Cold: "m", Hot: "h", Payer: "w.payment", Extras: ex})
				return err
			}
		},
		"vote": func(t *testing.T, r *rig) func(*txparam.Extras) error {
			f := r.voteFile(t, "d_1", governance.RoleDRep, r.drep, 1, governance.Yes)
			return func(ex *txparam.Extras) error {
				_, err := RegisterVote{Base: r.base, Votes: fakeVotes{}}.Run(context.Background(), RegisterVoteRequest{Voter: "d.drep", Payer: "w.payment", Files: []string{f}, Extras: ex})
				return err
			}
		},
		"action": func(t *testing.T, r *rig) func(*txparam.Extras) error {
			r.online()
			r.chain.utxos[0].Lovelace = 500_000_000_000
			f := r.actionFile("a_1", governance.InfoAction)
			return func(ex *txparam.Extras) error {
				_, err := RegisterAction{Base: r.base, Actions: fakeActionFiles{}, Rewards: fakeRewards{registeredStake()}}.Run(context.Background(), RegisterActionRequest{Payer: "w.payment", Files: []string{f}, Extras: ex})
				return err
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			run := func(word string) (*rig, error) {
				r := newRig(t)
				r.base.Files = memFiles{"m.json": []byte(`{"721":{"name":"demo"}}`)}
				ex, err := txparam.Parse([]string{word, "msg:hello"}, txparam.ForCertificate)
				if err != nil {
					t.Fatal(err)
				}
				return r, build(t, r)(&ex)
			}
			r, err := run("m.json")
			if err != nil {
				t.Fatal(err)
			}
			body := r.ledger.specs[len(r.ledger.specs)-1]
			if len(body.MetadataFiles) != 1 || len(body.Message) != 1 {
				t.Errorf("metadata %+v message %v", body.MetadataFiles, body.Message)
			}
			r, err = run("gone.json")
			if !errors.Is(err, txparam.ErrBadMetadataFile) || r.l.count("confirm") != 0 {
				t.Errorf("a missing file: %v", err)
			}
		})
	}
}
