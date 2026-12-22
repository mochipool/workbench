status: final
commit: 9d24daf6a9797fa5685e8715028ff786f7ed02e7

# s3real: done

Branch `claude/w-s3real`. Contains 77a1ecc and the feature tip 84bafd0; the later tip 0ae65ae is not merged. A trial merge with it conflicts in `docs/development/real-service-tests.md` (keep both sides' sections) and `spec/domain/use-cases.md` (generated: run `specctl.py index`). go.mod and go.sum are unchanged.

## High finding, fixed (S3R-1)

Two sessions at once on a store that ignores `If-None-Match`: the second session's `objlease.Init` wrote a released record over the held one.

* `Init` reads before it writes. Proved by `TestASessionKeepsItsPlaceWhereCreatesOverwrite` (objstate) and `TestInit` (objlease).
* The whole conditional-write test runs before a session takes its place. Proved by `TestASessionIsRefusedWhereCreatesOverwrite` (cmd/spo).
* Each fix was removed in a scratch worktree, and these tests failed.

The three client tests that had never run pass, and each fails without its fix: `TestARefusedPutEndsItsConnection` (S3R-2), `TestTheTestOfConditionalWritesSettlesALostAnswer` (S3R-3), `TestTheVersionListingOfMinIO` (S3R-4).

## Real servers

The table is in `docs/development/real-service-tests.md`.

* SeaweedFS 4.59: the whole suite passes on 9d24daf.
* LocalStack 4.14.0: client, versions, sink, workspace and backup pass on 9d24daf. Lease, write races and turns pass, last run one merge earlier (ae3e4e7).
* Garage 2.1.0: ignores conditional writes; `store move` refuses it and says why. Run before the merges.
* MinIO: no result is claimed.
* CI `services` job: its SeaweedFS and LocalStack steps were run by hand from the YAML and exit 0. LocalStack was started with `docker run`. The Vault and KMS steps were not run, and no GitHub runner has run the job.

## Checks on 9d24daf

Full suite: 139 packages ok, 0 failed. gofmt, build, darwin/arm64 build and vet clean. archtest with `plainlayout` and releasetags with the release tags ok. Spec coverage 0 errors, 0 broken links.

One failure in an earlier full run (ae3e4e7), cause not found: `TestPeerLinkUnderReleaseTags`, `spo/test/releasetags/peerlink_test.go:153`, "the connection ended". It passed every time after, 24 runs under load included. This branch does not change the peer link.

## Decisions to check

* `internal/archtest/state_test.go`: `test/s3real` may import `s3client`. The list is not a counted one, but it grew by one.
* A session whose credential may not write at the location is refused at its start; before, it failed later.
* netguard is this branch's version, a superset of vault's.

## Open

* AWS, R2 and GCS (no credentials; the owner's command is on the page), a slow link, a computer cut off in the middle of a change, a day of `spo serve`.
* S3R-5 (minor): the test of conditional writes is sequential and cannot prove that racing writes have one winner. S6, S22, S-OL1, S-ST1 and S-ST5 are annotated and stay open.
* Issues #13 and #17 are settled for independent S3 servers, not for a cloud provider's bucket.
