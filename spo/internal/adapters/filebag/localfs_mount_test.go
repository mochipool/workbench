package filebag

import "testing"

func TestDarwinLocalFS(t *testing.T) {
	for _, c := range []struct {
		local bool
		name  string
		ok    bool
	}{
		{true, "apfs", true},
		{true, "hfs", true},
		{false, "nfs", false},
		{false, "smbfs", false},
		{false, "webdav", false},
		{true, "macfuse", false},
		{true, "osxfuse", false},
		{false, "", false},
	} {
		if err := darwinLocalFS(c.local, c.name); (err == nil) != c.ok {
			t.Errorf("local=%v type=%q: %v", c.local, c.name, err)
		}
	}
}
