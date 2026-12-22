//go:build darwin

package secret

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// systemLimits names what macOS allows to be locked beyond the limit of the
// process: a lock is refused for these too.
func systemLimits() string {
	s := ""
	for _, name := range []string{"hw.memsize", "vm.global_user_wire_limit", "vm.user_wire_limit"} {
		v, err := unix.SysctlUint64(name)
		if err != nil {
			s += fmt.Sprintf("; %s: %v", name, err)
			continue
		}
		s += fmt.Sprintf("; %s=%d", name, v)
	}
	return s
}
