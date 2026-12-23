package archtest

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"tailscale.com/feature/featuretags"
)

// releaseKeep is the tailscale.com features the release links: the userspace
// network stack and its offload, NAT traversal (without it, and the UDP
// transport it pulls in, every byte goes through the DERP relay), the embedded
// LetsEncrypt roots (DERP still verifies on a host with a broken CA store) and
// HTTP proxy support. Every other omittable feature is cut from the release
// with its ts_omit_ tag.
var releaseKeep = []featuretags.FeatureTag{"netstack", "gro", "nattraversal", "bakedroots", "useproxy"}

// releaseTags reads release-tags.txt, the one list tools/spo.nix builds with.
func releaseTags(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../release-tags.txt")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// The list is every omittable feature of the tailscale.com in use but those
// releaseKeep needs. An upgrade that adds a feature fails here until the list
// is extended or the feature is kept on purpose. A misspelt tag, which the
// compiler ignores, fails too.
func TestReleaseTagsMatchTheFeatureRegistry(t *testing.T) {
	keep := map[featuretags.FeatureTag]bool{}
	for _, f := range releaseKeep {
		for dep := range featuretags.Requires(f) {
			keep[dep] = true
		}
	}
	var want []string
	for f := range featuretags.Features {
		if f != "" && f.IsOmittable() && !keep[f] {
			want = append(want, f.OmitTag())
		}
	}
	slices.Sort(want)
	if got := releaseTags(t); got != strings.Join(want, ",") {
		t.Errorf("release-tags.txt is out of date; it must hold:\n%s", strings.Join(want, ","))
	}
}

// Under the release tags `spo` links none of the trees the tags cut: SSH and
// SFTP servers, the web client and D-Bus. The websocket library is linked since
// tailcat v0.8.0, which imports tailscale.com/feature/derpwebsocket (DERP inside
// a websocket when a proxy refuses the DERP upgrade); no tag cuts that.
func TestReleaseBuildLinksNoCutTree(t *testing.T) {
	cut := []string{
		"github.com/pkg/sftp",
		"github.com/tailscale/gliderssh",
		"github.com/u-root/u-root",
		"github.com/creack/pty",
		"github.com/tailscale/web-client-prebuilt",
		"github.com/godbus/dbus",
		"tailscale.com/client/web",
	}
	out, err := exec.Command("go", "list", "-tags", releaseTags(t), "-deps", module+"/cmd/spo").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, "github.com/tailscale/tailcat") {
		t.Fatal("cmd/spo no longer links tailcat: the check below proves nothing")
	}
	for _, p := range deps {
		for _, c := range cut {
			if p == c || strings.HasPrefix(p, c+"/") {
				t.Errorf("the release build of spo links %s", p)
			}
		}
	}
}
