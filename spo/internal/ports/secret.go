package ports

import "github.com/mochipool/workbench/spo/internal/platform/secret"

// Secret is guarded memory for key material (ADR 0004). Use cases name the
// type through this alias because the dependency rule keeps them away from
// the platform packages.
type Secret = secret.Buffer
