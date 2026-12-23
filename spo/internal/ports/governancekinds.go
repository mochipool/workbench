package ports

// Governance artefacts (SPO-Pfiles-OUT-024 to OUT-030). The Name of a
// reference is the operator's name: the DRep for the `drep.*` kinds, the
// committee member for the `cc-*` kinds (a hot key's certificate is named after the
// hot key, a resignation after the cold key), `<voter>_<yymmddHHMMSS>` for a vote
// file and `<stake>_<yymmddHHMMSS>` (or `<stake>_<actionType>_...`) for an
// action file. A pool voter's key is the pool's NodeVKey.
const (
	DRepSKey      Kind = "drep.skey"
	DRepHwsFile   Kind = "drep.hwsfile"
	DRepID        Kind = "drep.id"
	DRepMnemonics Kind = "drep.mnemonics"
	DRepRegCert   Kind = "drep-reg.cert"
	DRepRetCert   Kind = "drep-ret.cert"

	CCColdVKey      Kind = "cc-cold.vkey"
	CCColdSKey      Kind = "cc-cold.skey"
	CCColdHwsFile   Kind = "cc-cold.hwsfile"
	CCColdHash      Kind = "cc-cold.hash"
	CCColdMnemonics Kind = "cc-cold.mnemonics"
	CCHotVKey       Kind = "cc-hot.vkey"
	CCHotSKey       Kind = "cc-hot.skey"
	CCHotHwsFile    Kind = "cc-hot.hwsfile"
	CCHotHash       Kind = "cc-hot.hash"
	CCHotMnemonics  Kind = "cc-hot.mnemonics"
	CCHotCert       Kind = "cc-hot.cert"
	CCColdRetCert   Kind = "cc-cold-ret.cert"

	VoteDRepFile  Kind = "drep.vote"
	VoteCCHotFile Kind = "cc-hot.vote"
	VotePoolFile  Kind = "pool.vote"
	GovActionFile Kind = "action"
)

func init() {
	for k, info := range map[Kind]kindInfo{
		DRepSKey: {secret: true}, DRepHwsFile: {}, DRepID: {}, DRepMnemonics: {secret: true}, DRepRegCert: {}, DRepRetCert: {},
		CCColdVKey: {}, CCColdSKey: {secret: true}, CCColdHwsFile: {}, CCColdHash: {}, CCColdMnemonics: {secret: true},
		CCHotVKey: {}, CCHotSKey: {secret: true}, CCHotHwsFile: {}, CCHotHash: {}, CCHotMnemonics: {secret: true},
		CCHotCert: {}, CCColdRetCert: {},
		VoteDRepFile: {}, VoteCCHotFile: {}, VotePoolFile: {}, GovActionFile: {},
	} {
		kinds[k] = info
	}
}
