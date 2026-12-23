package stake

import (
	"context"
	"errors"
	"testing"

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
// spec: SPO-06-IF-002, SPO-22b-IF-002, SPO-08b-IF-002
func TestExtrasReachEveryTransaction(t *testing.T) {
	for name, build := range map[string]func(t *testing.T, r *rig) func(*txparam.Extras) error{
		"delegate": func(t *testing.T, r *rig) func(*txparam.Extras) error {
			uc := r.pool()
			r.rewards.r = registered(nil)
			return func(ex *txparam.Extras) error {
				_, err := uc.Run(context.Background(), DelegationRegisterRequest{Delegator: "w.staking", Payer: "w.payment", Extras: ex})
				return err
			}
		},
		"vote-delegate": func(t *testing.T, r *rig) func(*txparam.Extras) error {
			r.rewards.r = registered(nil)
			uc, _ := r.vote(keyDRep)
			return func(ex *txparam.Extras) error {
				_, err := uc.Run(context.Background(), DelegationRegisterRequest{Delegator: "w.staking", Payer: "w.payment", Extras: ex})
				return err
			}
		},
		"deregister": func(t *testing.T, r *rig) func(*txparam.Extras) error {
			uc := r.dereg(2_000_000)
			return func(ex *txparam.Extras) error {
				_, err := uc.Run(context.Background(), RegisterRequest{Stake: "w", Payer: "w.payment", Extras: ex})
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
			body := bodyOf(t, r.queue.got[0])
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
