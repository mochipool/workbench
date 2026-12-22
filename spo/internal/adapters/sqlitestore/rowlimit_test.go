package sqlitestore

import (
	"errors"
	"os"
	"runtime"
	"testing"

	"github.com/mochipool/workbench/spo/internal/platform/seal"
)

// Whoever keeps the file (a bucket) can put a value of any size in a row that is read
// before the file is authenticated. No such value is loaded: the read fails, and what
// it allocates stays far below the size of the value.
//
// spec: SPO-Xstate-SEC-008
func TestAHugeValueIsNotReadBeforeTheUnlock(t *testing.T) {
	const huge = 48 << 20
	for name, stmt := range map[string]string{
		"audit mac":    `UPDATE audit SET mac = zeroblob(?1)`,
		"workspace id": `UPDATE meta SET workspace_id = zeroblob(?1)`,
		"policy":       `UPDATE meta SET policy = CAST(zeroblob(?1) AS TEXT)`,
		"slot salt":    `UPDATE keyslots SET salt = zeroblob(?1)`,
		"a new table":  `CREATE TABLE extra (a TEXT DEFAULT '` + string(make0(huge)) + `')`,
	} {
		t.Run(name, func(t *testing.T) {
			s, path, _ := scratch(t)
			seq, _ := s.Head()
			s.Close()
			db := rawDB(t, path)
			args := []any{huge}
			if name == "a new table" {
				args = nil
			}
			for _, q := range []string{`PRAGMA ignore_check_constraints = 1`, `PRAGMA journal_mode = DELETE`} {
				if _, err := db.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := db.Exec(stmt, args...); err != nil {
				t.Skipf("the schema does not take it: %v", err)
			}
			db.Close()
			_ = os.Remove(path + "-shm")
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, _, derr := Describe(path)
			_, _, herr := InspectHead(path)
			_, cerr := FileContains(path, Head{Seq: seq, MAC: make([]byte, seal.MACSize)})
			_, ferr := InspectBackupFacts(path)
			runtime.ReadMemStats(&after)
			if derr == nil && herr == nil && cerr == nil && ferr == nil {
				t.Error("nothing refused the file")
			}
			if got := after.TotalAlloc - before.TotalAlloc; got > huge/2 {
				t.Errorf("%d MiB were allocated for a value of %d MiB (%v; %v; %v; %v)", got>>20, huge>>20, derr, herr, cerr, ferr)
			}
		})
	}
}

// Nor are a great many small rows collected.
//
// spec: SPO-Xstate-SEC-008
func TestManySlotsAreNotReadBeforeTheUnlock(t *testing.T) {
	s, path, _ := scratch(t)
	s.Close()
	db := rawDB(t, path)
	if _, err := db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 2000)
		INSERT INTO keyslots (id, kind, kdf_memory_kib, kdf_passes, kdf_lanes, salt, key_commit, nonce, wrapped_key)
		SELECT randomblob(length(k.id)), k.kind, k.kdf_memory_kib, k.kdf_passes, k.kdf_lanes, k.salt, k.key_commit, k.nonce, k.wrapped_key
		FROM n, (SELECT * FROM keyslots LIMIT 1) k`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if _, _, err := Describe(path); !errors.Is(err, ErrCorrupt) {
		t.Errorf("%v", err)
	}
}

func make0(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = 'x'
	}
	return b
}
