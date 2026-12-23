package sqlitestore

import (
	"context"
	"database/sql"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

// maxStructuralRow bounds a value or a row that is read before the file is
// authenticated: the meta row, a key slot, an audit row, the text of a schema object.
// Each is a few KiB. Whoever keeps the file (a bucket) chooses what is in it, and
// without a bound one value of the size of the file is copied into memory many times
// before the first check looks at it.
const maxStructuralRow = 1 << 20

// maxStructuralRows bounds how many key slots and schema objects are read, for the
// same reason. No workspace comes near it.
const maxStructuralRows = 1024

// limitRows makes SQLite refuse, on the one connection of db, every value and row over
// maxStructuralRow. The function it returns lifts the limit, for the records, which are
// as large as what the operator stored.
//
// spec: SPO-Xstate-SEC-008
func limitRows(ctx context.Context, db *sql.DB) (lift func() error, err error) {
	set := func(n int) (was int, err error) {
		c, err := db.Conn(ctx)
		if err != nil {
			return 0, err
		}
		defer c.Close()
		return sqlite.Limit(c, sqlite3.SQLITE_LIMIT_LENGTH, n)
	}
	was, err := set(maxStructuralRow)
	if err != nil {
		return nil, err
	}
	return func() error { _, err := set(was); return err }, nil
}

// withStructure is withReadOnly for a caller that reads structural data only, of a
// file that nothing has authenticated.
func withStructure(ctx context.Context, path string, fn func(db *sql.DB) error) error {
	return withReadOnly(path, func(db *sql.DB) error {
		if _, err := limitRows(ctx, db); err != nil {
			return err
		}
		return fn(db)
	})
}
