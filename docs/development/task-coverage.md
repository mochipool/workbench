# Task coverage: what an operator can do with `spo`

Every task of the upstream scripts, from the [specification](../../spec/README.md): which `spo` command does it, what is missing, and whether several people can do it together. Checked on 2026-12-22. "Test" names one test that runs it; most have more. Every chain, peer link and device in these tests is a stand-in.

**58 tasks: 54 done, 2 partly, 0 not built, 2 out of scope.** The 52 upstream scripts are all in the table; some are more than one task.

"Together" means that the signatures come from keys on different computers. *By link* is a request to an enrolled peer over a session, *by file* a witness file. Two rules hold everywhere:

* **The peer link carries requests for stake keys, and for the payment keys of the members of a shared wallet that pays, delegates, withdraws its rewards into itself or deregisters** (SPO-Xparty-SEC-604, SEC-606).
* **Every other key signs by file only:** a payment key for its holder's own money, pool cold, DRep, committee cold and hot, policy. Nothing for them is queued (SPO-Xparty-SEC-600 has the reasons). So does a member for any other body of a shared wallet.

The shared machinery is `spo pool witness` for a registration and `spo tx witness` for everything built with `--collect NAME` ([reference](../reference/spo-cli.md)).

## The tasks

### Keys and wallets

| Upstream | Task | `spo` | State | What is missing or different | Together with peers | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `02` | Payment-only address | `wallet new NAME` | done | - | shared wallets are below | `TestWalletNewThroughCommands` |
| `03a` | Wallet with payment and stake keys, phrase or hardware | `wallet new NAME --stake`, `--mnemonic`, `--hardware [--hybrid]` | done | The gpg `enc` form is replaced by the sealed store | - | `TestWalletNewThroughCommands` |
| `01_protectKey` | Encrypt or decrypt a key file in place | `key convert`, `workspace export` | out of scope | Signing keys are never plain files; the store seals them. Encrypted upstream files are read | - | `TestEncryptedKeysThroughGPG` |
| `01_queryAddress` | UTxOs or stake status of an address | `address` | done | Ticker and decimals of tokens are the registry's claim, marked so | - | `TestOnlineAddressQueryReadsTheNode`<br>`TestAddressShowsWhatTheRegistrySaysOfAToken` |
| (beyond upstream) | Shared wallet: M of N members pay together | `wallet export-key`, `wallet shared new [--stake]`, `show`, `send [--asset]`, `delegate`, `claim-rewards`, `deregister` | done | Payment and stake part are one script, not the two of CIP-1854 | payments and stake actions by link or file | `TestJourneySharedWalletOverASession`<br>`TestJourneySharedStakeDelegationOverASession`<br>`TestJourneySharedClaimRewardsOverASession`<br>`TestJourneySharedDeregistrationOverASession`<br>`TestJourneySharedWalletPayment`<br>`TestJourneySharedWalletSendsTokens`<br>`TestJourneySharedStakeDelegation` |

### Payments

| Upstream | Task | `spo` | State | What is missing or different | Together with peers | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `01_sendLovelaces` | Send lovelace | `wallet send` | done | - | by file with `--collect`; from a shared wallet by link or file | `TestWalletSendOfflineQueuesASignedTransaction` |
| `01_sendAssets` | Send native assets | `wallet send-assets` | done | - | by file with `--collect`; from a shared wallet by link or file | `TestSendAssetsFlagsReachTheUseCase` |
| `01_claimRewards` | Withdraw rewards | `wallet claim-rewards` | done | - | link or file, with `--collect` | `TestStakeLifecycleOffline` |
| `01_workOffline` | Transfer file for the air gap | `offline new`, `add`, `info`, `execute`, `attach`, `extract`, `clear`, `witness` | done | No token registry entries in the snapshot | - | `TestOfflineTransferFileOnASealedWorkspace` |

### Stake accounts

| Upstream | Task | `spo` | State | What is missing or different | Together with peers | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `03b` | Register a stake address | `stake register` | done | - | link or file, with `--collect` | `TestStakeLifecycleOffline` |
| `03c` | Status of a stake address | `stake status` | done | - | - | `TestStakeLifecycleOffline` |
| `05b` | Delegation certificate | `stake delegation-cert` | done | - | from an owner's public key | `TestStakeLifecycleOffline` |
| `06` | Delegate to a pool, move a pledge | `stake delegate` | done | - | link or file, with `--collect` | `TestJourneyCollectVoteRetireDelegate` |
| `08a` | Deregistration certificate | part of `stake deregister` | done | - | - | `TestStakeLifecycleOffline` |
| `08b` | Deregister a stake address | `stake deregister` | done | - | link or file, with `--collect` | `TestStakeDeregisterWithTwoProvidersNeedsNoSingleSourceFlag` |
| `22a` | Vote-delegation certificate | `stake vote-delegation-cert` | done | - | from an owner's public key | `TestStakeLifecycleOffline` |
| `22b` | Delegate the vote to a DRep | `stake vote-delegate` | done | - | link or file, with `--collect` | `TestStakeVoteDelegate` |

### Pool keys and periodic work

| Upstream | Task | `spo` | State | What is missing or different | Together with peers | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `04a` | Cold keys and issue counter | `pool keys generate`, `pool opcert new-counter` | done | - | no: never leaves its computer | `TestPoolKeyChainThroughCommands` |
| `04b` | VRF key | `pool vrf generate` | done | - | - | `TestPoolKeyChainThroughCommands` |
| `04c` | Next KES key | `pool kes generate` | done | - | - | `TestKesGenerateAndOpcertIssueOnASealedWorkspace` |
| `04d` | Operational certificate | `pool opcert issue` | done | Refuses a wrong counter, two sources that differ and a provider that is behind. Offline it cannot check: run `pool opcert check` before the node gets it | the cold computer alone | `TestOnlineOpcertIssueNeedsTheProvidersToAgree`<br>`TestHardwareColdKeyAndOpCert` |
| `04e` | Check the certificate against the chain | `pool opcert check`, `pool opcert counter`, `status --check` | done | The KES expiry warning (`spo status --check`, exit 30 soon, 31 urgent, expired or unknown; [Watch KES expiry](../how-to/watch-kes-expiry.md)) reads the workspace only, not the chain: a certificate issued elsewhere is unknown to it. Upstream has no reminder | - | `TestOnlineOpcertCheckUsesTheNodesCounterAndGenesis`, `TestStatusOfASealedWorkspaceShowsTheKesExpiry` |
| `04f` | BLS key (testnet) | `pool bls generate` | done | - | - | `TestPoolBLSGenerate` |
| (beyond upstream) | Hand the KES, VRF and certificate to the node | `node export`, `spo node-keys deliver` | done | - | - | `TestNodeExportWritesOnlyCiphertextForTheRecipient`, `TestNodeKeysDeliverOnARealRamfs` |

### Pool registration, update, retirement

| Upstream | Task | `spo` | State | What is missing or different | Together with peers | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `05a` | Certificate and metadata | `pool descriptor new`, `set`, `pool cert generate`, `pool metadata show` | partly | No ITN witness for the ticker; no BLS part of protocol 12 | - | `TestPoolRegistrationAndRetirementOffline` |
| `05c` | Register the pool | `pool register` | done | No ticker-protection service is asked unless you name one (`[tickers] url`); it is not sent the protection key | link or file | `TestJourney04AskAndAnswer`<br>`TestJourney08ColdKeyAndCoOwner`<br>`TestPoolRegistrationAsksTheTickerList` |
| `05c` | Update the pool (re-registration) | `pool descriptor set`, `pool cert generate`, `pool register` | done | - | link or file | `TestJourneyPoolUpdateWithACoOwner` |
| `05d` | Witnesses of a registration | `pool witness export`, `sign`, `import`, `status`, `info`, `assign`, `clear` | done | Witness files travel in the transfer file with `offline witness add`, `list`, `sign`, `import`: a command, not a question after the build | link (stake keys), file or transfer file | `TestPoolWitnessSignInfoAndClear`, `TestJourneyWitnessesInTheTransferFile` |
| `05e` | Pool state on the chain | `pool status` | done | - | - | `TestPoolImportFromTheChainThenIssueAnOpcert` |
| `07a` | Retirement certificate | `pool retire-cert` | done | - | - | `TestPoolRegistrationAndRetirementOffline` |
| `07b` | Retire the pool | `pool retire` | done | - | cold key by file, with `--collect`; co-owners are told (`tx witness tell`) | `TestPoolRegistrationAndRetirementOffline`<br>`TestJourneyCollectVoteRetireDelegate` |
| `0x` | Import a running pool | `pool import`, `pool export-info`, `workspace import` | done | Into the store, not a directory of key files | - | `TestPoolImportFromTheChainThenIssueAnOpcert` |
| `15` | Calidus key: make, register, look up, sign | `pool calidus new`, `register-metadata`, `status`, `sign` | done | - | no | `TestCalidusKeyAndRegistrationThroughCommands`<br>`TestCalidusSignThroughCommands` |

### Governance

| Upstream | Task | `spo` | State | What is missing or different | Together with peers | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `21a` | DRep keys | `drep keys generate` | done | - | - | `TestGovernanceOffline` |
| `21b` | Register or update a DRep | `drep register` | done | A document whose author signatures do not verify is refused (upstream shows it and goes on); `--anchor-unverified` goes on | by file, with `--collect` | `TestGovernanceOffline`<br>`TestJourneyDRepRegistrationCollected` |
| `21c` | DRep on the chain | `drep status` | done | - | - | `TestGovernanceLightModeAgainstALoopbackKoios` |
| `21d` | Retire a DRep | `drep retire` | done | - | by file, with `--collect` | `TestGovernanceOffline` |
| `23a` | Committee cold key | `committee keys generate-cold` | done | - | - | `TestGovernanceOffline` |
| `23b` | Committee hot key | `committee keys generate-hot` | done | - | - | `TestGovernanceOffline` |
| `23c` | Authorize the hot key | `committee authorize` | done | Not offline, as upstream | by file, with `--collect` | `TestCommitteeAuthorizeAndResign` |
| `23d` | Committee key on the chain | `committee status` | done | - | - | `TestGovernanceLightModeAgainstALoopbackKoios` |
| `23e` | Resign | `committee resign` | done | Not offline, as upstream; anchor as above | by file, with `--collect` | `TestCommitteeAuthorizeAndResign` |
| `24a` | Make a vote (pool, DRep, committee) | `vote create` | done | Anchor as above, for the action's document too | - | `TestGovernanceLightModeAgainstALoopbackKoios` |
| `24b` | Submit votes | `vote submit` | done | - | pool, DRep and committee keys by file, with `--collect`; co-owners of a pool are told (`tx witness tell`) | `TestGovernanceOffline`<br>`TestJourneyCollectVoteRetireDelegate` |
| `24c` | Votes so far | `vote tally` | done | - | - | `TestVoteTallyFromTheProvidersSummary` |
| `25a` | Make an action (all seven kinds, treasury and constitution too) | `action create` | done | Anchor as above | - | `TestGovernanceOffline` |
| `25b` | Submit actions | `action submit` | done | Actions under the guardrails script need a software payer | by file, with `--collect` | `TestJourneyTreasuryWithdrawalCollected`<br>`TestGuardrailsParameterChangeAgainstALoopbackKoios` |

### Tokens

| Upstream | Task | `spo` | State | What is missing or different | Together with peers | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `10` | Minting policy | `policy new` | done | One key and a time lock, as upstream | no | `TestMintAcrossTheAirGapSettlesOnTheOfflineMachine` |
| `11a` | Mint | `asset mint`, `asset settle` | done | - | by file, with `--collect` | `TestJourneyMintCollected`<br>`TestMintAcrossTheAirGapSettlesOnTheOfflineMachine` |
| `11b` | Burn | `asset burn` | done | - | by file, with `--collect` | `TestPolicyMintBurnAndShowThroughTheCommands` |
| `12a` | Registry entry | `asset meta generate` | done | - | - | `TestAssetMetaGenerateAndCheckAgainstARegistry` |
| `12b` | Check the registry | `asset meta check` | done | - | - | `TestAssetMetaGenerateAndCheckAgainstARegistry` |

### Catalyst and polls

| Upstream | Task | `spo` | State | What is missing or different | Together with peers | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `09a` | Voting key and its QR code | `catalyst key new`, `catalyst key qrcode` | done | No PNG file of the code | - | `TestCatalystQRCodeThroughCommands` |
| `09a` | Voting registration | `catalyst register` | done | - | no | `TestCatalystRegistrationThroughCommands` |
| `09a` | Voting power query | `catalyst status` | partly | Built from upstream's requests; **never run against the Catalyst service**, only a stand-in | - | `TestCatalystStatusAgainstAStandIn` |
| `13a` | Answer an SPO poll | `poll show`, `poll answer` | done | - | - | `TestPollAnswerAsksConfirmsAndWrites` |
| `13b` | Send the answer | `poll submit` | done | - | no | `TestPollSubmitQueuesAnAnswerWithTheColdKeyAsRequiredSigner` |

### Leftovers

| Upstream | Task | `spo` | State | What is missing or different | Together with peers | Test |
| --- | --- | --- | --- | --- | --- | --- |
| `05a` | ITN ticker witness | - | out of scope | The incentivized testnet ended; `pool cert generate` refuses a descriptor that asks for it | - | - |

## What is left, most valuable first

Nothing that an upstream task needs is missing. What stays by file, and why, is in COL-4 of the [register](./go-reference-implementation-concerns.md): the combined certificates, a script's own stake key slot, and every body of a shared wallet beyond the four shapes of SPO-Xparty-SEC-606.

## What a real device must still confirm

The [device checklist](./hardware-device-checklist.md) has the general checks. For tasks done together, also:

* a hardware cold key that witnesses a retirement or a vote **built on another computer**;
* what the device does with a body that was not made canonical because the building computer has no converter: `spo` prints `NOT CHECKED`;
* a hardware DRep, committee or policy key in a collection;
* a collection with both software and hardware holders;
* a hardware payment key as a member of a shared wallet (a script input).

## The waivers

`spo/spec-coverage.toml` lists the requirements that no test cites, with a reason each. The audit of 2026-12-22 went through all 397. Fifteen were implemented and now have a test, which leaves 382. Fifteen more had an out-of-date reason, now rewritten. Since then `catalyst status` has removed the seven waivers of the voting power query.

| Group | Count | Verdict |
| --- | --- | --- |
| Passwords and `enc` key files, key text, printed passphrases | 114 | justified: the sealed store replaces them |
| Usage text, argument count, prompts | 37 | justified: they belong to the command line |
| Shown only, or wording | 61 | justified |
| External tools: `cardano-cli`, `jq`, `bech32` | 36 | justified: done natively |
| Settings | 25 | justified: they are in `spo.toml` |
| Temporary files, file modes | 20 | justified: bodies stay in memory |
| Shell details, advice, the rule for minimum outputs before Babbage | 52 | justified |
| Hardware details owned by the adapter | 13 | justified; see the device checklist |
| Upstream defects not copied, true by construction | 5 | justified |
| Token registry | 8 | **gap** 1 for the four that concern display; the rest are settings |
| Witness files in the transfer file | 3 | done by another command, `offline witness` |
| ITN and BLS keys read by a tool | 1 | out of scope |

The groups were sorted by the words of the reasons, so a count can be off by a few at the edges.
