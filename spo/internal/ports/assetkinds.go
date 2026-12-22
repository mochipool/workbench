package ports

// The policy and asset artefacts (ports.PolicyVKey, PolicySKey, PolicyHwsFile,
// PolicyScript, PolicyID and AssetFile, SPO-Pfiles-OUT-031 to OUT-033) are
// declared with the other artefact families in workspace.go.

// AssetPending is the first version's pending update of an asset record (hazard
// H9); the Name is the transaction id in hex. It is only read now: a workspace
// written by that version still settles, and nothing writes the kind. Not
// secret. See assets.Pending.
const AssetPending Kind = "asset-pending"

// PendingUpdate is an update of a local record (an asset record, or a pool's
// registration or retirement record) that waits for its transaction to be
// confirmed in a block; the Name is the transaction id in hex. Not secret. See
// assets.Pending and spec/extensions/Xconfirm.md.
const PendingUpdate Kind = "pending-update"

func init() {
	kinds[AssetPending] = kindInfo{}
	kinds[PendingUpdate] = kindInfo{}
}
