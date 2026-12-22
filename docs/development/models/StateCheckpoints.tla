-------------------------- MODULE StateCheckpoints --------------------------
(***************************************************************************)
(* The model of ADR 0012 stage 5 as it is built for a workspace that is    *)
(* kept in the operator's bucket (issue #21; spec Xstate, "Checkpoints").  *)
(*                                                                         *)
(* A state is a node of a tree: the audit chain up to it is its path to    *)
(* the root, so "the state contains the head h" is "h is on the path". The *)
(* bucket holds a pointer (cur) and one checkpoint object (ck). A computer *)
(* remembers the newest head it saw (rec). Fencing, leases and lost        *)
(* answers are not modelled: Xstate INV-002 to INV-004 make a commit one   *)
(* step, and this model starts from there. An open reads the pointer and   *)
(* the checkpoint in one step here; the program reads the pointer again    *)
(* when the checkpoint is not contained (workstate.compare), which gives   *)
(* the same answers.                                                       *)
(*                                                                         *)
(* A hostile bucket may put the pointer back to any state it ever held     *)
(* (HostilePointer) and the checkpoint object to any that was ever signed, *)
(* or to none (HostileCheckpoint). It cannot make a state or a signature.        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Computers,          \* the operator's computers
          MaxNode,            \* how many states are ever made
          HostilePointer, HostileCheckpoint, \* BOOLEAN
          MayAccept,          \* BOOLEAN: the operator may say --accept-rollback
          CheckRecord, CheckCheckpoint, CheckConditionalPut \* the rules, to switch off

None == 0
Nodes == 1..MaxNode
Root == 1

VARIABLES
  made,     \* how many states exist; they are 1..made
  parent,   \* the state each was built on
  held,     \* the states the pointer ever named
  cur,      \* the state the pointer names
  signed,   \* the heads the checkpoint key ever signed
  stored,   \* the heads the checkpoint object ever held
  ck,       \* the head of the checkpoint object, or None
  rec,      \* what each computer remembers, or None
  asked,    \* per computer: a checkpoint being signed <<head, the object it read>>
  honest,   \* the bucket did nothing hostile so far
  last      \* what the last step accepted: a record, for the invariants

vars == <<made, parent, held, cur, signed, stored, ck, rec, asked, honest, last>>

RECURSIVE Path(_)
Path(n) == IF n = None THEN {} ELSE {n} \cup Path(parent[n])
Contains(state, h) == h = None \/ h \in Path(state)
Depth(n) == Cardinality(Path(n))

Nothing == [who |-> None, state |-> None, min |-> None, pinned |-> FALSE, had |-> None, ck |-> None, word |-> FALSE]
Accepted(c, pinned, min, word) ==
  [who |-> c, state |-> cur, min |-> min, pinned |-> pinned, had |-> rec[c], ck |-> ck, word |-> word]

\* what every open checks, before the state is unlocked and before the record moves
MayOpen(c) ==
  /\ CheckRecord => Contains(cur, rec[c])
  /\ CheckCheckpoint => Contains(cur, ck)

Init ==
  /\ made = 1 /\ parent = [n \in Nodes |-> None] /\ held = {Root} /\ cur = Root
  /\ signed = {} /\ stored = {} /\ ck = None
  /\ rec = [c \in Computers |-> None]
  /\ asked = [c \in Computers |-> <<None, None>>]
  /\ honest = TRUE /\ last = Nothing

\* a command that only reads, and the attachment of a computer without a pin
Read(c) ==
  /\ MayOpen(c)
  /\ last' = Accepted(c, FALSE, None, FALSE)
  /\ rec' = [rec EXCEPT ![c] = cur]
  /\ UNCHANGED <<made, parent, held, cur, signed, stored, ck, asked, honest>>

\* a command, or a turn of a session, that changes the workspace
Write(c) ==
  /\ made < MaxNode /\ MayOpen(c)
  /\ made' = made + 1
  /\ parent' = [parent EXCEPT ![made + 1] = cur]
  /\ cur' = made + 1 /\ held' = held \cup {made + 1}
  /\ rec' = [rec EXCEPT ![c] = made + 1]
  /\ last' = Accepted(c, FALSE, None, FALSE)
  /\ UNCHANGED <<signed, stored, ck, asked, honest>>

\* attach --pin KEY[:min]: the checkpoint must be there and be the key's
Attach(c, min) ==
  /\ rec[c] = None
  /\ ck /= None /\ Depth(ck) >= min /\ MayOpen(c)
  /\ last' = Accepted(c, TRUE, min, FALSE)
  /\ rec' = [rec EXCEPT ![c] = cur]
  /\ UNCHANGED <<made, parent, held, cur, signed, stored, ck, asked, honest>>

\* store checkpoint: the state is opened, its head is signed (that takes a touch:
\* others go on meanwhile), then the object is replaced if it is the one read
Sign(c) ==
  /\ asked[c][1] = None /\ MayOpen(c)
  /\ asked' = [asked EXCEPT ![c] = <<cur, ck>>]
  /\ signed' = signed \cup {cur}
  /\ rec' = [rec EXCEPT ![c] = cur]
  /\ last' = Accepted(c, FALSE, None, FALSE)
  /\ UNCHANGED <<made, parent, held, cur, stored, ck, honest>>

Store(c) ==
  /\ asked[c][1] /= None
  /\ asked' = [asked EXCEPT ![c] = <<None, None>>]
  /\ IF CheckConditionalPut => ck = asked[c][2]
     THEN ck' = asked[c][1] /\ stored' = stored \cup {asked[c][1]}
     ELSE UNCHANGED <<ck, stored>>
  /\ last' = Nothing
  /\ UNCHANGED <<made, parent, held, cur, signed, rec, honest>>

\* the operator's word: the state that is there is the one wanted. A checkpoint
\* it does not contain is removed by the command that writes.
Accept(c) ==
  /\ MayAccept /\ ~MayOpen(c)
  /\ last' = Accepted(c, FALSE, None, TRUE)
  /\ rec' = [rec EXCEPT ![c] = cur]
  /\ ck' = IF Contains(cur, ck) THEN ck ELSE None
  /\ UNCHANGED <<made, parent, held, cur, signed, stored, asked, honest>>

PutPointerBack ==
  /\ HostilePointer /\ \E n \in held : n /= cur /\ cur' = n
  /\ honest' = FALSE /\ last' = Nothing
  /\ UNCHANGED <<made, parent, held, signed, stored, ck, rec, asked>>

PutCheckpointBack ==
  /\ HostileCheckpoint /\ \E n \in signed \cup {None} : n /= ck /\ ck' = n
  /\ honest' = FALSE /\ last' = Nothing
  /\ UNCHANGED <<made, parent, held, cur, signed, stored, rec, asked>>

Next ==
  \/ \E c \in Computers : Read(c) \/ Write(c) \/ Sign(c) \/ Store(c) \/ Accept(c)
  \/ \E c \in Computers, m \in 1..MaxNode : Attach(c, m)
  \/ PutPointerBack \/ PutCheckpointBack

Spec == Init /\ [][Next]_vars

(* ---- what is claimed ---- *)

TypeOK ==
  /\ made \in Nodes /\ cur \in 1..made /\ held \subseteq 1..made
  /\ signed \subseteq 1..made /\ stored \subseteq signed /\ ck \in {None} \cup signed
  /\ \A c \in Computers : rec[c] \in 0..made

\* No computer accepts a state that lacks what it saw, whatever the bucket does.
NoRollbackPastRecord == last.who /= None /\ ~last.word => Contains(last.state, last.had)

\* No open, on any computer, accepts a state beside a checkpoint it lacks.
NoStateBesideAForeignCheckpoint == last.who /= None /\ ~last.word => Contains(last.state, last.ck)

\* A pinned first attachment gives a state that contains a head the key signed,
\* at least as new as the pin asks, whatever the bucket does.
PinnedAttachIsSigned == last.pinned =>
  \E h \in signed : Contains(last.state, h) /\ Depth(h) >= last.min

\* When only the pointer was put back, every computer notices, one that never saw
\* the workspace too: what it accepts contains the newest checkpoint stored.
NewestStoredIsKept == ~HostileCheckpoint /\ ~MayAccept => \A h \in stored : ck /= None /\ Contains(ck, h)

\* Without a hostile step nothing is ever refused.
NoFalseAlarm == honest => \A c \in Computers : MayOpen(c)

\* NOT claimed, and TLC shows why: a bucket that keeps the checkpoint back too can
\* show two computers two histories, and neither notices by itself.
NoSplitView == \A c, d \in Computers :
  rec[c] /= None /\ rec[d] /= None => Contains(rec[c], rec[d]) \/ Contains(rec[d], rec[c])
=============================================================================
