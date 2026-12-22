// Package ports is what every context asks for: the records of the workspace and their
// kinds, guarded secrets, the clock, the tools of the release set. A port of one context
// is in a package of its own below (spec/domain/ports.md). It takes from the domain only
// the shared kernel.
package ports

import "context"

// ToolName names an external tool of the release set.
type ToolName string

const (
	CardanoCLI    ToolName = "cardano-cli"
	CardanoNode   ToolName = "cardano-node"
	CardanoHWCLI  ToolName = "cardano-hw-cli"
	CardanoSigner ToolName = "cardano-signer"
	Bech32        ToolName = "bech32"
	GPG           ToolName = "gpg"
	// The libfido2 command-line tools (ADR 0011, decision 8).
	FIDO2Token  ToolName = "fido2-token"
	FIDO2Cred   ToolName = "fido2-cred"
	FIDO2Assert ToolName = "fido2-assert"
)

// Tool is a located and version-checked external tool.
type Tool struct {
	Name    ToolName
	Path    string // absolute
	Version string // as the tool reports it; empty for tools with no gate
}

// Toolchain locates the external tools and applies the compatibility gates
// before a tool is first used.
type Toolchain interface {
	// Tool returns the tool after checking that it is present and that the
	// version it reports passes the release set's gates. It fails otherwise.
	Tool(ctx context.Context, name ToolName) (Tool, error)
}
