status: final
e099b975237bf65eb30731c66dc891593fba97f3

1. Feature tip 572d438c plus documentation only: all seven TestNetlab journeys and the reset test (24 of 24) pass; nothing regressed (revoked peer 2.5 and 2.7 s, cut line offline after 43.4 s and mail 4.4 s after it is back, mail 12 s after a relay restart, inside the earlier 7 to 16 s).
2. No honest peer comes near the frame bound: 186 connections counted by a binary with a note added to `grpcwire/frames.go` (not committed; the journeys ran with it), none refused, at most 6 of 10000 used, also with 160 queued messages of 3.5 KB on the slow line and after a relay restart. A plain session shows such an end only as "offline", without the reason. The limit on calls was not passed either. `party serve` is not in the lab, so its bound and its changed hello were not exercised there.
3. Full suite 147 packages ok, 39 without tests; spec coverage 0 errors, linkcheck 0 broken. No Go file differs from the tip, so vet, darwin, releasetags and TestProcs were not repeated.
