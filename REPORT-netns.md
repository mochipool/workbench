status: final
e05bde006711b67476608b03172fa345368bcbd0

# netns: the journeys on the gRPC wire

Feature tip 0ee88b14 with documentation changes only: no journey regressed, so no code was changed.

| Journey (`SPO_NETLAB=1`) | Result | gRPC wire | Before |
| --- | --- | --- | --- |
| TwoHomes | passed, 4 runs of 4 | direct both ways; relay after UDP is lost; message after the move 2.7-5.9 s, never offline; mail after the relay restart 6.6, 6.7, 6.8 and once 16.1 s | 7.1-8.8 s after the restart |
| FourNetworks | passed | direct to the public host; hard NAT with ordinary NAT, and the no-UDP host, by relay | the same |
| ServiceMode | passed | delivered 1.2 and 1.6 s after `serve` starts | 1.0-1.9 s |
| CoOwnerSigns | passed | submitted to the chain stand-in | the same |
| BadLine (150 ms each way, 2 %) | passed | direct, then by relay; cut line offline after 44.1 s; mail 4.3 s after it is back | 44.1 s; 3.2 s |
| Revoked | passed | 2.8 s behind the relay, 2.1 s direct | 4.3 s; 2.4 s |
| Holder | passed | held message, answer and receipt | the same |

No packet left the lab. Network namespaces on one kernel, not separate machines; the path is inferred from byte counters.

The 16.1 s was looked into, as it was twice the older figure: three more runs with each binary (gRPC 6.6-6.8 s, before 7.1-8.8 s) did not show it again, and the redial backoff in `peerlink/link.go` is the same. The cause of that one run is not established; a retransmission timer that had backed off during the outage would explain it.

Reset test on this tip: 24 of 24 cases pass; with the old listener.go and dialer.go 12 of 12 fail.

Docs: the "Networks" table with this tip and its numbers; register row GRPC-1 says what the lab covers and stays open for the internet, a public DERP server and days of one connection.

Checks: full suite 145 packages ok, 38 without tests, 0 failures; spec coverage 0 errors; linkcheck 0 broken. No Go file differs from 0ee88b14, so vet, the darwin build, releasetags and TestProcs were not repeated.
