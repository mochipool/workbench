package sqlitestore

import (
	"context"
	"database/sql"
	"fmt"
	"os"
)

// CheckpointWAL folds the write-ahead log into the database file and truncates
// it (PRAGMA wal_checkpoint(TRUNCATE)), so that the versions of records that
// committed transactions replaced do not stay in the log. It waits for the
// handle's gate like any operation, and reports a checkpoint that could not
// finish (another connection holds the log) as an error. It implements
// ports.WALCheckpointer. Earlier backups of the workspace are not touched.
func (s *Store) CheckpointWAL(ctx context.Context) error {
	if err := s.writable(); err != nil {
		return err
	}
	release, err := s.enter(ctx)
	if err != nil {
		return err
	}
	defer release()
	var busy, logFrames, done int
	if err := s.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &done); err != nil {
		return fmt.Errorf("sqlitestore: checkpoint: %w", err)
	}
	if busy != 0 {
		return fmt.Errorf("sqlitestore: the write-ahead log could not be truncated (another connection holds it)")
	}
	return nil
}

// foldWAL is a checkpoint at the end of a writing handle. SQLite makes one by
// itself, but only when the last connection of all closes and only when that one may
// write: beside a read-only handle of another process the log would stay. It is best
// effort: the log holds committed, sealed rows, and the next writer folds it.
func foldWAL(db *sql.DB, path string) {
	if !hasWAL(path) {
		return
	}
	var busy, logFrames, done int
	_ = db.QueryRowContext(context.Background(), `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &done)
}

// dropSides removes the -wal and -shm that SQLite leaves beside the file when its
// last connection was read-only (such a connection makes them and cannot delete
// them). The caller has closed its connection and still holds lock, its shared lock
// on the file, which it is about to close.
//
// Every connection that uses these files is opened under that lock, so with the
// exclusive one nobody has them open. A log that still holds something is left: it is
// what a killed writer committed, and the next writing open folds it.
//
// spec: SPO-Xstate-INV-650
func dropSides(path string, lock *os.File) {
	found := false
	for _, side := range []string{"-wal", "-shm"} {
		if _, err := os.Lstat(path + side); err == nil {
			found = true
		}
	}
	if !found || hasWAL(path) || upgradeLock(lock) != nil {
		return
	}
	_ = clearDestSides(path) // looks at the log again, now that nobody can add to it
}
