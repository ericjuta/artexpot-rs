---------------------------- MODULE TlsListener ----------------------------
(*
 * Formal model of the ArtexPot TLS listener hello replay protection and
 * session teardown lifecycle (listener/hp-shelld.py vs artexpot-listener).
 *
 * Upstream reference: NebuSec/ArtexPot @ 45e6add, listener/hp-shelld.py:
 *   - seen_hellos = {} (line 56): RAM-only replay cache wiped on daemon restart
 *     even though close_stale() (line 297) explicitly supports restarts.
 *   - serve() (lines 230-249) vs on_ctl() (lines 263-275): on_ctl grabs a ref
 *     to live[sid] and awaits s.lock; serve() exits linger, releases s.lock,
 *     and closes s.log in finally: without marking s.closed under s.lock.
 *
 * Constants:
 *   PersistSeenHellos = FALSE models upstream hp-shelld.py; TRUE models artexpot-listener
 *   GuardedTeardown   = FALSE models upstream hp-shelld.py; TRUE models artexpot-listener
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Hellos,
    MaxTime,
    Window,
    PersistSeenHellos,
    GuardedTeardown

VARIABLES
    now,
    helloTs,
    seenMem,
    seenDisk,
    acceptedCount,
    sessState,
    logOpen,
    sessLock,
    ctlState,
    writeAfterClose

vars == <<
    now, helloTs, seenMem, seenDisk, acceptedCount,
    sessState, logOpen, sessLock, ctlState, writeAfterClose
>>

TypeOK ==
    /\ now \in 0..MaxTime
    /\ helloTs \in [Hellos -> 0..MaxTime]
    /\ seenMem \subseteq Hellos
    /\ seenDisk \subseteq Hellos
    /\ acceptedCount \in [Hellos -> 0..2]
    /\ sessState \in {"none", "lingering", "closing", "closed"}
    /\ logOpen \in BOOLEAN
    /\ sessLock \in {"free", "serve", "ctl"}
    /\ ctlState \in {"idle", "has_ref", "in_lock"}
    /\ writeAfterClose \in BOOLEAN

Init ==
    /\ now = 0
    /\ helloTs = [h \in Hellos |-> 0]
    /\ seenMem = {}
    /\ seenDisk = {}
    /\ acceptedCount = [h \in Hellos |-> 0]
    /\ sessState = "none"
    /\ logOpen = FALSE
    /\ sessLock = "free"
    /\ ctlState = "idle"
    /\ writeAfterClose = FALSE

(* Clock tick *)
Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<helloTs, seenMem, seenDisk, acceptedCount,
                   sessState, logOpen, sessLock, ctlState, writeAfterClose>>

(*
 * check_hello() lines 100-117 + serve() lines 200-230:
 * Accepts a 57-byte hello if |now - ts| <= Window and not in seenMem.
 * Opens a lingering session with an open transcript log.
 *)
AcceptHello(h) ==
    /\ sessState \in {"none", "closed"}
    /\ ctlState = "idle"
    /\ now - helloTs[h] <= Window
    /\ helloTs[h] - now <= Window
    /\ h \notin seenMem
    /\ seenMem' = seenMem \cup {h}
    /\ seenDisk' = IF PersistSeenHellos THEN seenDisk \cup {h} ELSE seenDisk
    /\ acceptedCount' = [acceptedCount EXCEPT ![h] = @ + 1]
    /\ sessState' = "lingering"
    /\ logOpen' = TRUE
    /\ sessLock' = "free"
    /\ UNCHANGED <<now, helloTs, ctlState, writeAfterClose>>

(*
 * Daemon restart (main() + close_stale() lines 297-317):
 * Marks open session expired/closed. Reloads seenDisk into seenMem if persisted;
 * otherwise seenMem starts empty (upstream hp-shelld.py line 56).
 *)
Restart ==
    /\ sessState' = IF sessState \in {"lingering", "closing"} THEN "closed" ELSE sessState
    /\ logOpen' = FALSE
    /\ sessLock' = "free"
    /\ ctlState' = "idle"
    /\ seenMem' = IF PersistSeenHellos THEN seenDisk ELSE {}
    /\ UNCHANGED <<now, helloTs, seenDisk, acceptedCount, writeAfterClose>>

(*
 * on_ctl() lines 267-274:
 * Control handler looks up live[sid] while lingering and queues to acquire s.lock.
 *)
CtlGrabRef ==
    /\ sessState = "lingering"
    /\ ctlState = "idle"
    /\ ctlState' = "has_ref"
    /\ UNCHANGED <<now, helloTs, seenMem, seenDisk, acceptedCount,
                   sessState, logOpen, sessLock, writeAfterClose>>

(*
 * serve() lines 234-240:
 * Linger expires: serve() removes sid from live and acquires s.lock to send exit.
 *)
ServeBeginClose ==
    /\ sessState = "lingering"
    /\ sessLock = "free"
    /\ sessState' = "closing"
    /\ sessLock' = "serve"
    /\ UNCHANGED <<now, helloTs, seenMem, seenDisk, acceptedCount,
                   logOpen, ctlState, writeAfterClose>>

(*
 * serve() lines 241-249:
 * Releases s.lock and closes s.log in finally:.
 * When GuardedTeardown = TRUE, s.log is closed AND sessState is set to "closed"
 * atomically while holding s.lock so any waiter sees closed before touching s.log.
 *)
ServeFinishClose ==
    /\ sessState = "closing"
    /\ sessLock = "serve"
    /\ sessState' = "closed"
    /\ logOpen' = FALSE
    /\ sessLock' = "free"
    /\ UNCHANGED <<now, helloTs, seenMem, seenDisk, acceptedCount, ctlState, writeAfterClose>>

(*
 * Session.exec() lines 163-169:
 * Control coroutine acquires s.lock and attempts to write to s.log.
 * In upstream hp-shelld.py (GuardedTeardown = FALSE), it only checks `if self.eof:`,
 * NOT whether serve() already closed s.log in finally:!
 *)
CtlAcquireAndWrite ==
    /\ ctlState = "has_ref"
    /\ sessLock = "free"
    /\ IF GuardedTeardown /\ sessState = "closed"
       THEN /\ ctlState' = "idle"
            /\ UNCHANGED <<now, helloTs, seenMem, seenDisk, acceptedCount,
                           sessState, logOpen, sessLock, writeAfterClose>>
       ELSE /\ writeAfterClose' = (writeAfterClose \/ ~logOpen)
            /\ ctlState' = "idle"
            /\ UNCHANGED <<now, helloTs, seenMem, seenDisk, acceptedCount,
                           sessState, logOpen, sessLock>>

Next ==
    \/ Tick
    \/ \E h \in Hellos : AcceptHello(h)
    \/ Restart
    \/ CtlGrabRef
    \/ ServeBeginClose
    \/ ServeFinishClose
    \/ CtlAcquireAndWrite

Spec == Init /\ [][Next]_vars

(* ---- Safety Properties (Promises) ---- *)

(* Each 57-byte hello is accepted at most once, even across daemon restarts *)
HelloAcceptedAtMostOnce ==
    \A h \in Hellos : acceptedCount[h] <= 1

(* Control handler never writes to a closed session transcript *)
NoWriteAfterClose == ~writeAfterClose

=============================================================================
