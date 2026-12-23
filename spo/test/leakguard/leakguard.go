// Package leakguard fails a test package that ends with more locked memory
// than it began with: a secret.Buffer that nobody destroyed. Every buffer
// locks at least one page against RLIMIT_MEMLOCK, so a leak that repeats ends
// a long run, or a long-lived program, with secret.ErrMemoryLimit.
//
// It is put in place by TestMain. It counts the buffers of this process only,
// so what a child process leaks is that process's to check.
package leakguard

import (
	"fmt"
	"os"

	"github.com/mochipool/workbench/spo/internal/platform/secret"
)

// Run runs the tests and returns their exit code, which is not 0 when locked
// buffers are left alive. atExit is called after the tests and before the
// count: it releases what lives for the whole run.
func Run(run func() int, atExit ...func()) int {
	base := secret.Budget().Live
	code := run()
	for _, f := range atExit {
		f()
	}
	if left := secret.Budget().Live - base; left > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: the tests of this package left %d locked buffer(s) alive (a secret.Buffer not destroyed)\n", left)
		if code == 0 {
			code = 1
		}
	}
	return code
}
