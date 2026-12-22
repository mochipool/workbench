package nodefiles

import "os"

// WithFS returns a writer whose file-system rule is f. It is the only way the
// rule is relaxed, and it exists in test builds of this package only. Under a
// test run as root the writer also takes itself for another user, so that the
// rest of the helper is exercised; the file ownership rules still see the real
// uid, which owns every file the test makes.
func WithFS(f func(fsType int64) bool) Writer {
	w := Writer{allowFS: f}
	if os.Geteuid() == 0 {
		w.euid = func() int { return 1 }
	}
	return w
}

// AsEUID returns the release writer with the root refusal looking at uid.
func AsEUID(uid int) Writer { return Writer{euid: func() int { return uid }} }

// RamfsMagic is the file-system type the release rule accepts.
const RamfsMagic = ramfsMagic
