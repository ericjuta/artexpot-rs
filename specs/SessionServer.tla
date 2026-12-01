--------------------------- MODULE SessionServer ---------------------------
(*
 * Formal model of concurrent HTTP session handling, task delivery, and
 * write-once result storage in ArtexPot c2/server.py vs artexpot-rs.
 *
 * Upstream reference: NebuSec/ArtexPot @ 45e6add, c2/server.py:
 *   - _wjson()   lines 59-66  (PID-only temp file, TOCTOU on overwrite=False)
 *   - _deliver() lines 191-215 (unsynchronized list/read/replace outside LOCK)
 *   - session()  lines 218-277 (releases LOCK after updating s["q"])
 *
 * Constants:
 *   DeliverLocked      = FALSE models upstream c2/server.py; TRUE models artexpot-rs
 *   UniqueAtomicResult = FALSE models upstream _wjson;       TRUE models artexpot-rs O_EXCL
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Workers,
    Tasks,
    MaxSeq,
    DeliverLocked,
    UniqueAtomicResult

VARIABLES
    lastSeq,
    queued,
    delivered,
    received,
    lost,
    deliveryLock,
    workerPc,
    workerSnap,
    workerBatch,
    resultExists,
    resultWrites,
    tmpHolders,
    tmpCollision

vars == <<
    lastSeq, queued, delivered, received, lost, deliveryLock,
    workerPc, workerSnap, workerBatch,
    resultExists, resultWrites, tmpHolders, tmpCollision
>>

TypeOK ==
    /\ lastSeq \in 0..MaxSeq
    /\ queued \subseteq Tasks
    /\ delivered \subseteq Tasks
    /\ received \subseteq Tasks
    /\ lost \subseteq Tasks
    /\ deliveryLock \in Workers \cup {"none"}
    /\ workerPc \in [Workers -> {"idle", "delivering", "responding", "writing_res", "crashed"}]
    /\ workerSnap \in [Workers -> SUBSET Tasks]
    /\ workerBatch \in [Workers -> SUBSET Tasks]
    /\ resultExists \in BOOLEAN
    /\ resultWrites \in 0..Cardinality(Workers)
    /\ tmpHolders \subseteq Workers
    /\ tmpCollision \in BOOLEAN

Init ==
    /\ lastSeq = 0
    /\ queued = Tasks
    /\ delivered = {}
    /\ received = {}
    /\ lost = {}
    /\ deliveryLock = "none"
    /\ workerPc = [w \in Workers |-> "idle"]
    /\ workerSnap = [w \in Workers |-> {}]
    /\ workerBatch = [w \in Workers |-> {}]
    /\ resultExists = FALSE
    /\ resultWrites = 0
    /\ tmpHolders = {}
    /\ tmpCollision = FALSE

(*
 * session() lines 239-243 + 268 -> _deliver() line 194:
 * Worker accepts a valid strictly-increasing sequence number q > lastSeq,
 * advances lastSeq, and begins delivery by listing queue/<sid>/.
 * When DeliverLocked = TRUE, acquiring the delivery lock serializes _deliver.
 *)
BeginDeliver(w, q) ==
    /\ workerPc[w] = "idle"
    /\ q \in (lastSeq + 1)..MaxSeq
    /\ IF DeliverLocked THEN deliveryLock = "none" ELSE TRUE
    /\ lastSeq' = q
    /\ deliveryLock' = IF DeliverLocked THEN w ELSE deliveryLock
    /\ workerPc' = [workerPc EXCEPT ![w] = "delivering"]
    /\ workerSnap' = [workerSnap EXCEPT ![w] = queued]
    /\ workerBatch' = [workerBatch EXCEPT ![w] = {}]
    /\ UNCHANGED <<queued, delivered, received, lost, resultExists, resultWrites, tmpHolders, tmpCollision>>

(*
 * _deliver() lines 198-212:
 * Worker picks a task t from its snapshot workerSnap[w].
 * - If t is still in queued: reads t, moves it to delivered, adds to workerBatch[w].
 * - If t was already moved by another concurrent worker:
 *   In upstream c2/server.py, if the other thread moved t between open(fp) and
 *   os.replace(fp, dd/n), os.replace raises FileNotFoundError! That exception
 *   escapes session() (caught at H_._h line 309), returning "ok\n" instead of
 *   the sealed reply, so all tasks already in workerBatch[w] are moved to
 *   delivered/ on disk yet never sent to the client (silently lost).
 *)
DeliverStep(w, t) ==
    /\ workerPc[w] = "delivering"
    /\ t \in workerSnap[w]
    /\ IF t \in queued
       THEN /\ queued' = queued \ {t}
            /\ delivered' = delivered \cup {t}
            /\ workerSnap' = [workerSnap EXCEPT ![w] = @ \ {t}]
            /\ workerBatch' = [workerBatch EXCEPT ![w] = @ \cup {t}]
            /\ UNCHANGED <<lastSeq, received, lost, deliveryLock, workerPc,
                           resultExists, resultWrites, tmpHolders, tmpCollision>>
       ELSE (* FileNotFoundError on os.replace(fp, dd/n) aborts session() *)
            /\ lost' = lost \cup workerBatch[w]
            /\ workerPc' = [workerPc EXCEPT ![w] = "crashed"]
            /\ workerSnap' = [workerSnap EXCEPT ![w] = {}]
            /\ workerBatch' = [workerBatch EXCEPT ![w] = {}]
            /\ deliveryLock' = IF deliveryLock = w THEN "none" ELSE deliveryLock
            /\ UNCHANGED <<lastSeq, queued, delivered, received,
                           resultExists, resultWrites, tmpHolders, tmpCollision>>

(*
 * _deliver() returns `out`, session() seals and sends HTTP response (line 269).
 *)
FinishDeliver(w) ==
    /\ workerPc[w] = "delivering"
    /\ workerSnap[w] = {}
    /\ received' = received \cup workerBatch[w]
    /\ workerBatch' = [workerBatch EXCEPT ![w] = {}]
    /\ workerPc' = [workerPc EXCEPT ![w] = "idle"]
    /\ deliveryLock' = IF deliveryLock = w THEN "none" ELSE deliveryLock
    /\ UNCHANGED <<lastSeq, queued, delivered, lost, workerSnap,
                   resultExists, resultWrites, tmpHolders, tmpCollision>>

(*
 * session() lines 259, 262 -> _wjson(..., overwrite=False) lines 59-64:
 * Worker handles a result report for the same tid.
 * In upstream c2/server.py (UniqueAtomicResult = FALSE):
 *   1. Checks `if not overwrite and os.path.exists(path): return` outside LOCK
 *   2. Opens shared temp path `.tid.json.<pid>.tmp` (same PID across threads!)
 * In artexpot-rs (UniqueAtomicResult = TRUE):
 *   Uses atomic O_CREAT|O_EXCL create_new on the final path (or lock + unique tmp).
 *)
BeginWriteResult(w) ==
    /\ workerPc[w] = "idle"
    /\ ~resultExists
    /\ IF UniqueAtomicResult
       THEN /\ resultExists' = TRUE
            /\ resultWrites' = resultWrites + 1
            /\ UNCHANGED <<lastSeq, queued, delivered, received, lost, deliveryLock,
                           workerPc, workerSnap, workerBatch, tmpHolders, tmpCollision>>
       ELSE /\ workerPc' = [workerPc EXCEPT ![w] = "writing_res"]
            /\ tmpCollision' = (tmpCollision \/ (tmpHolders # {}))
            /\ tmpHolders' = tmpHolders \cup {w}
            /\ UNCHANGED <<lastSeq, queued, delivered, received, lost, deliveryLock,
                           workerSnap, workerBatch, resultExists, resultWrites>>

(*
 * _wjson() line 66: os.replace(tmp, path) commits the result file.
 *)
CommitWriteResult(w) ==
    /\ workerPc[w] = "writing_res"
    /\ resultExists' = TRUE
    /\ resultWrites' = resultWrites + 1
    /\ tmpHolders' = tmpHolders \ {w}
    /\ workerPc' = [workerPc EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<lastSeq, queued, delivered, received, lost, deliveryLock,
                   workerSnap, workerBatch, tmpCollision>>

Next ==
    \/ \E w \in Workers, q \in 1..MaxSeq : BeginDeliver(w, q)
    \/ \E w \in Workers, t \in Tasks     : DeliverStep(w, t)
    \/ \E w \in Workers                  : FinishDeliver(w)
    \/ \E w \in Workers                  : BeginWriteResult(w)
    \/ \E w \in Workers                  : CommitWriteResult(w)

Spec == Init /\ [][Next]_vars

(* ---- Safety Properties (Promises) ---- *)

(* No task moved to delivered/ is silently dropped due to a concurrent handler crash *)
NoSilentTaskLoss == lost = {}

(* No two workers simultaneously claim the same task in flight *)
NoDuplicateClaim ==
    \A w1, w2 \in Workers : w1 # w2 => (workerBatch[w1] \cap workerBatch[w2] = {})

(* Write-once result file is committed at most once *)
ResultWriteOnce == resultWrites <= 1

(* Two threads never open the same PID-keyed temp file simultaneously *)
NoTempFileCollision == ~tmpCollision

=============================================================================
