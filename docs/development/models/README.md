# Models

`StateCheckpoints.tla` is the model of a workspace in a bucket with a signed checkpoint beside it (issue #21, [ADR 0012](../../explanation/adr/0012-server-backup-and-deployment.md) stage 5 as [ADR 0016](../../explanation/adr/0016-one-binary-peer-mail.md) leaves it; spec [Xstate](../../../spec/extensions/Xstate.md) SEC-004 to SEC-007 and INV-013). It is checked with TLC, by hand; nothing in the build runs it. Run it again after a change to those rules or to `spo/internal/app/workstate/checkpoint.go`:

```bash
java -cp tla2tools.jar tlc2.TLC -config hostile.cfg StateCheckpoints.tla
```

Each `.cfg` says in its first line what must come out. Two computers and three to five states are enough for every trace below; TLC visits all of them in seconds. Last run: 2026-12-22, TLC 2.19 (`tla2tools.jar` 1.7.4).

| Configuration | Result | What it shows |
| --- | --- | --- |
| `honest` | no error, 46,698 states | No false alarm, whatever the order of changes and signatures. |
| `pointer` | no error, 54,320 | The bucket puts the pointer back: every computer notices, one that never saw the workspace too. |
| `hostile` | no error, 843,085 | It puts the checkpoint back too: no computer goes behind what it saw, and a pinned attach gives a state with a signed head at least as new as the pin asks. |
| `accept` | no error, 796,445 | The same with `--accept-rollback` in use. |
| `without-record`, `without-checkpoint`, `without-condition` | each fails | Every rule is needed: the invariant named in the file breaks when the rule is switched off. |
| `split-view` | fails | **The limit.** A bucket that puts both objects back can show two computers two histories, and neither notices by itself. Comparing heads shows it (`store verify --head`). |

Not modelled: leases, claims and lost answers (Xstate INV-002 to INV-004 make a change one step), the theft of the checkpoint key, and time.
