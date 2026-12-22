status: final
d4dbfe426b8e675b2d895c3ef6763747ca6110ac

# netns: done

Contains the feature tip up to 48b2f55 (so also 77a1ecc). e2b34f7 (governance) is not merged; a trial merge conflicts only in the generated `spec/domain/use-cases.md` (`python3 spec/tools/specctl.py index`). No go.mod change.

## Journeys (`SPO_NETLAB=1`; network namespaces on one kernel, not separate machines)

| Journey | Result | Seen |
| --- | --- | --- |
| TwoHomes | passed | direct; move mid-session 3-4 s, never offline; relay restart; UDP lost, then by relay |
| FourNetworks | passed | direct where the NATs allow it, otherwise by relay |
| ServiceMode | passed | waiting mail delivered 1-2 s after `spo serve` starts |
| CoOwnerSigns | passed | submitted to the chain stand-in |
| BadLine | passed | 150 ms each way, 2 % loss; a cut line reads offline after 44 s |
| Revoked | passed | seen after 2-4 s |
| Holder | passed | held message, answer and receipt |

None was "not runnable here". No packet left the lab. All seven passed on the merge with 7fdfea4; after later merges only CoOwnerSigns was run again (48b2f55, passed).

## The late "offline"

Ours, fixed in `tailcat/stream`: the engine closed before the reset had left it. Lab control, peer behind the relay: 42.5 s before, 3-4 s after. The handover's test passed 43 of 45 cases without the fix; the corrected one fails 24 of 24 without it and passes 24 of 24 with it.

## Checks on d4dbfe4

Full suite: 137 packages ok, 23 without tests, 0 failures. vet, gofmt, darwin/arm64 build, archtest with plainlayout, releasetags: ok. Spec coverage 0 errors, linkcheck 0 broken. TestProcs 7 of 7, run on 77a1ecc, not repeated after the ticker merge.

## Open

* NET1: a reset lost on the line, or a cut line, is noticed only after up to 45 s (accepted).
* NET2: the tunnel probes a peer's private addresses, which may be another machine in the operator's own LAN (accepted).
* After w-grpc is merged, run TestNetlab and the reset test again: it may touch the same teardown.
* The suite is not in CI (root, nftables).
* Issue #44: the simulated part is settled; the run between real machines is owed (handoff rows 43, 45, 47). Only that shows carrier-grade NAT, IPv6, real MTU and middleboxes, the public relay map, clock differences and sleep.
