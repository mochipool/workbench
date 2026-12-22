+++
id = "Xstate"
kind = "extension"
title = "Where the sealed workspace is: locations, the pointer, one writer, and what a computer remembers"
status = "draft"
contexts = ["pool-operations"]
use_cases = []
depends_on = ["Xobjstore", "Xbackup"]
+++

# Xstate: the workspace at a location

This spec is not upstream behaviour. It specifies [ADR 0016](../../docs/explanation/adr/0016-one-binary-peer-mail.md) decision 6 (issues #39 and #40): the binary keeps no state of its own, and the sealed workspace is wherever the operator says. The packages are `internal/domain/wsstate` (the aggregate), `internal/ports/stateport`, `internal/app/workstate` (the use case), `internal/adapters/objstate` (a bucket) and `cmd/spo/location.go` (the only code that knows what a location is). The lease is [Xobjstore](./Xobjstore.md)'s. No real object store was contacted to write or test it (issue #13).

Terms. A **location** is where the sealed state is. A **sealed copy** is a sealed workspace file as `store backup` writes it. The **pointer** is the object `state`: which sealed copy is current and whose claim it carries. A **claim** is a writer's authority over the pointer. The **record** is the newest head (sequence and MAC of the audit chain) this computer saw at a location.

## Interface

- **SPO-Xstate-IF-001** Under the prefix of a bucket location there are three kinds of object: `state`, `lease` and `blobs/<generation>-<32 lower-case hex>`. `state` is nine lines, each `name value` and a newline, in this order: `spo-workspace 1`, `workspace` (32 lower-case hex), `generation`, `writer` (32 lower-case hex, all zeros for nobody), `revision`, `status` (`live` or `retired`), `blob` (a name of the third kind), `size` (1 byte to 1 GiB) and `sha256` of the sealed copy. (A test object of PRE-005 is there for a moment.) Counters are decimals from 1 without a leading zero. Anything else, or more than 512 bytes, is refused; decoding accepts only what encoding writes. A sealed copy is read with its size and SHA-256 checked against the pointer.
- **SPO-Xstate-IF-002** The location is `--store`, else the variable `SPO_STORE`, else `[store] location` of `spo.toml`, else the workspace directory (`-C`). It is `s3://bucket[/prefix]` or a directory of this computer (relative to the current directory; in `spo.toml`, to the file). A location that names the workspace directory is the default. With the default nothing changes: no request, no session, the same files. A `spo.toml` that cannot be read is an error when the directory holds no workspace file, since it may name a location. The settings stay in `-C` whatever the location. `[store] device`, or `SPO_DEVICE`, is the label of IF-101 of Xobjstore.
- **SPO-Xstate-IF-003** `store location` prints the location and, for a bucket, the workspace id, whether it is held and by whom, and the record; it asks no credential. `store attach` opens the workspace at a location once, read-only, with the operator's credential, then writes `[store]` (into a new `spo.toml` with `--network`) and the record; `--head SEQUENCE:MAC` is a head the state must contain; a refusal writes no `spo.toml`. `store move` moves the workspace (INV-008) and changes `[store]`.
- **SPO-Xstate-IF-004** A command on a bucket location works on a copy in a new directory of mode 0700 under the system's temporary directory, holding sealed files only. It is removed when the command ends, whatever way it ends. Its owner holds a lock on it, and every command that makes one first removes those of this user whose lock is free (a killed process); one that is locked, or has no lock file, is left alone.
- **SPO-Xstate-IF-005** A command that only reads takes no lease and opens the copy read-only: a write is refused by the store itself and by the session, and no wrap of a cold key is rotated. It works while another computer holds the workspace, and says that one does.

## Preconditions

- **SPO-Xstate-PRE-001** A workspace whose policy is neither `hardware` nor `strict` is never sent to a bucket: `store move` refuses it before a passphrase is asked and before any request, and a change that would make a workspace in a bucket a `standard` one is not stored (the rule of SPO-Xbackup-PRE-001: a bucket holder could guess the passphrase offline).
- **SPO-Xstate-PRE-002** A retired pointer is never opened, claimed or committed to: the workspace was moved away, and the message says how to follow it.
- **SPO-Xstate-PRE-003** Every command is classified for a workspace that is not in the workspace directory: it does not open it, reads it, may change it, or is refused. `init`, `store restore`, `store convert` and `workspace migrate` are refused, as is a command nobody classified. The refusal, and the wait for the lease, come before anything is asked. A command wrongly classified as reading fails at its first write.
- **SPO-Xstate-PRE-004** A bucket location needs a `spo.toml` on this computer (the record is kept beside it); without one the command names `store attach`. A location with another scheme, no bucket, or an empty, `.` or `..` component is refused.
- **SPO-Xstate-PRE-005** `store move` to a bucket first tries the bucket with one small test object under `selftest/`, which it deletes: a create over an existing object and an overwrite with a wrong ETag must be refused, different bytes must have different ETags, and a write must be read and listed at once. A bucket that fails is refused and nothing of the workspace is sent, since the fence (INV-002) rests on it. That two racing writes have one winner cannot be shown this way.

## Invariants

- **SPO-Xstate-INV-001** What is sent to a location is a sealed copy, the pointer, the lease or a test object that holds nothing of it, and nothing else. A sealed copy is made by the store (`VACUUM INTO`, as a backup) and is sent only after it was recognised as a sealed workspace with the expected id and head. Names, payloads and settings are never sent in the clear.
- **SPO-Xstate-INV-002** (Fencing.) A writer claims the pointer before it reads the copy it builds on: a conditional write that raises the generation (above the last one and at least to its lease's) and names the writer. Every later write of the pointer is conditional on the ETag this writer last had, and is made only while the pointer carries its claim. So once another writer claimed, no write of the earlier one can land, whatever that one believes about its lease or its clocks; one that landed before the claim is what the new writer builds on.
- **SPO-Xstate-INV-003** One writer at a time: a writer holds the lease (Xobjstore) for the length of its command and renews it every quarter of the term. A second writer waits up to 2 minutes, longer than a crashed holder takes to lapse, and is then refused with nothing changed.
- **SPO-Xstate-INV-004** A sealed copy is created once and never overwritten, and the pointer names it only after it was stored, so an interrupted upload leaves the state as it was and there is never a torn one. A change of the pointer whose answer was lost is settled by reading the pointer: made, not made, or unknown. Unknown is reported as unknown, never as a failure; the session changes nothing after it and lets its lease lapse. The copy a commit replaced is removed after that commit. Other copies the pointer does not name are removed by the next writer, only after its working copy was unlocked and verified, since until then the state may prove to be an older one and a copy it does not name the newest.
- **SPO-Xstate-INV-005** After a command, this computer holds nothing of the workspace but `spo.toml` and the record (ids, a sequence number, a MAC), and what the operator had written out (the transfer file, exports, party folders, a file set aside by a move). There is no cache.
- **SPO-Xstate-INV-006** No code outside `cmd/spo` knows where the state is: only it imports the state adapter; the domain, the ports and the use case name no location, and the aggregate imports the standard library only.
- **SPO-Xstate-INV-007** The store reports a commit as done only when it is the state at the location. A commit that was not published ends the handle: every later operation on it is refused, reads included, and the record does not move. A rekey of unknown outcome still returns its new recovery key, as valid only if the change took effect.
- **SPO-Xstate-INV-008** `store move` opens and verifies the workspace, stores a sealed copy at the new place, reads it back, then retires the old place, then changes `spo.toml`. It never replaces a workspace in use or another workspace, and it retires the old place only in the state that was copied. When the old place cannot be retired the new copy is taken back; when that is not known, the error says that there may be two and how to tell. A file is renamed to `workspace.spo.moved-<sequence>`, never deleted.

## Security

- **SPO-Xstate-SEC-001** (Freshness.) The authenticated generation of a state is the head of its audit chain. Before the working copy is unlocked its head file is set to the record, so the store refuses a state that does not contain the newest head this computer saw: an older one, or one that parted from it. The record moves only after a state was unlocked and verified, or a commit confirmed; `--accept-rollback` replaces it. A writer cannot build on a state served late: its claim is conditional on the current pointer. When the pointer itself was put back, a copy of a later generation than the pointer's shows it: a writer refuses before it claims (a claim would hide it), changes and deletes nothing, on a computer without a record too, unless `--accept-rollback` is given. A pointer put back within one writer's session has no such trace and is found by the record only.
- **SPO-Xstate-SEC-002** (The limit.) A computer with no record cannot tell an old state from the current one, and is told so with the sequence it was given; `--head` closes the gap. A state older than the current one but not older than the record is not noticed by a reader. Two computers that a hostile bucket shows different histories find out only when one of them is shown the other's.
- **SPO-Xstate-SEC-003** `spo.toml` is never read from a location: it names the servers and the unlock backend. `[store] location` is not used from a `spo.toml` that another user may change (the rule of SPO-Xunlock-PRE-050); the command fails.

## Outputs

- **SPO-Xstate-OUT-001** A command that waits, is refused or reads while the workspace is held names the holder by its device label, or by the start of its random id when it chose none, and says that a crashed holder is passed over after about a minute.

## What is assumed

The assumptions of Xobjstore about conditional writes hold for the pointer too: of two writes conditional on one ETag at most one is applied, and different bytes give different ETags. Every pointer write raises the revision. A delete of the pointer or the lease by another principal is not defended against: it loses the state's name, not the sealed copies, and the bucket policy should deny it.
