package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/mochipool/workbench/spo/internal/domain/chain"
	"github.com/mochipool/workbench/spo/internal/domain/custody"
	"github.com/mochipool/workbench/spo/internal/domain/party"
)

// The page gives the scope of the lost peer back in a command that is typed as it is
// printed, so every pool in it must be one that the command takes.
//
// spec: SPO-Xcustody-IF-015
func TestThePageForALostPeerNamesItsPools(t *testing.T) {
	id := chain.PoolID{7}.Bech32()
	s, err := party.NewScope([]custody.Role{custody.RoleStake}, []string{id}, false)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	printLostPeer(&out, lostFacts{}, party.Party{Name: "bob", Roles: []party.Role{party.RoleCoordinator}, Scope: s}, 0, 0)
	m := regexp.MustCompile(`--pool (\S+)`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no pool:\n%s", out.String())
	}
	got, err := party.NewScope(s.KeyRoles, []string{m[1]}, false)
	if err != nil || !got.Equal(s) || !strings.Contains(out.String(), "--key-role stake") {
		t.Errorf("%s: %v\n%s", m[1], err, out.String())
	}
}
