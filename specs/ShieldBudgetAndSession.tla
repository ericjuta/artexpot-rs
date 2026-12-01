---------------------- MODULE ShieldBudgetAndSession ----------------------
(*
 * Formal model of artexpot-shield per-source RPM budgets, bounded decoy session
 * cardinality (anti-OOM eviction), disk-persisted edge nonce replay defense,
 * and cross-process flock-serialized policy generation updates.
 *
 * Constants:
 *   EnforceCardinalityCap = TRUE  (Fixed) vs FALSE (Buggy: unbounded sessions)
 *   PersistNonces         = TRUE  (Fixed) vs FALSE (Buggy: RAM-only nonce cache)
 *   UsePolicyFlock        = TRUE  (Fixed) vs FALSE (Buggy: stale policy clobber)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Sources,
    MaxSessions,
    MaxRpm,
    Nonces,
    EnforceCardinalityCap,
    PersistNonces,
    UsePolicyFlock

VARIABLES
    mode,
    sessions,
    rpmCount,
    throttled,
    seenNoncesMem,
    seenNoncesDisk,
    nonceAccepts,
    policyGen,
    writerLoadedGen,
    staleClobber

vars == <<
    mode, sessions, rpmCount, throttled, seenNoncesMem, seenNoncesDisk,
    nonceAccepts, policyGen, writerLoadedGen, staleClobber
>>

TypeOK ==
    /\ mode \in {"observe", "enforce"}
    /\ sessions \subseteq Sources
    /\ rpmCount \in [Sources -> 0..MaxRpm]
    /\ throttled \in [Sources -> BOOLEAN]
    /\ seenNoncesMem \subseteq Nonces
    /\ seenNoncesDisk \subseteq Nonces
    /\ nonceAccepts \in [Nonces -> 0..2]
    /\ policyGen \in 1..3
    /\ writerLoadedGen \in 0..3
    /\ staleClobber \in BOOLEAN

Init ==
    /\ mode = "observe"
    /\ sessions = {}
    /\ rpmCount = [s \in Sources |-> 0]
    /\ throttled = [s \in Sources |-> FALSE]
    /\ seenNoncesMem = {}
    /\ seenNoncesDisk = {}
    /\ nonceAccepts = [n \in Nonces |-> 0]
    /\ policyGen = 1
    /\ writerLoadedGen = 0
    /\ staleClobber = FALSE

(* Switch mode cleanly; switching back to observe clears active throttle flags *)
SwitchMode(m) ==
    /\ m \in {"observe", "enforce"}
    /\ m # mode
    /\ mode' = m
    /\ throttled' = IF m = "observe" THEN [s \in Sources |-> FALSE] ELSE throttled
    /\ UNCHANGED <<sessions, rpmCount, seenNoncesMem, seenNoncesDisk,
                   nonceAccepts, policyGen, writerLoadedGen, staleClobber>>

(* Admit a source into the decoy session table in Enforce mode *)
AdmitSession(s) ==
    /\ mode = "enforce"
    /\ s \notin sessions
    /\ IF EnforceCardinalityCap /\ Cardinality(sessions) >= MaxSessions THEN
           \E victim \in sessions :
               sessions' = (sessions \ {victim}) \cup {s}
       ELSE
           sessions' = sessions \cup {s}
    /\ UNCHANGED <<mode, rpmCount, throttled, seenNoncesMem, seenNoncesDisk,
                   nonceAccepts, policyGen, writerLoadedGen, staleClobber>>

(* Per-source request against the 30-600 RPM budget *)
ConsumeBudget(s) ==
    IF mode = "observe" THEN
        (* Observe mode bypasses throttling completely *)
        /\ throttled' = [throttled EXCEPT ![s] = FALSE]
        /\ UNCHANGED <<mode, sessions, rpmCount, seenNoncesMem, seenNoncesDisk,
                       nonceAccepts, policyGen, writerLoadedGen, staleClobber>>
    ELSE IF rpmCount[s] < MaxRpm THEN
        /\ rpmCount' = [rpmCount EXCEPT ![s] = @ + 1]
        /\ UNCHANGED <<mode, sessions, throttled, seenNoncesMem, seenNoncesDisk,
                       nonceAccepts, policyGen, writerLoadedGen, staleClobber>>
    ELSE
        (* Exceeded RPM budget in Enforce: return 429 + Retry-After *)
        /\ throttled' = [throttled EXCEPT ![s] = TRUE]
        /\ UNCHANGED <<mode, sessions, rpmCount, seenNoncesMem, seenNoncesDisk,
                       nonceAccepts, policyGen, writerLoadedGen, staleClobber>>

(* Sliding/fixed RPM window reset *)
ResetWindow ==
    /\ rpmCount' = [s \in Sources |-> 0]
    /\ throttled' = [s \in Sources |-> FALSE]
    /\ UNCHANGED <<mode, sessions, seenNoncesMem, seenNoncesDisk,
                   nonceAccepts, policyGen, writerLoadedGen, staleClobber>>

(* Accept an edge/sensor nonce at most once; persist to disk when PersistNonces = TRUE *)
AcceptNonce(n) ==
    /\ n \notin seenNoncesMem
    /\ seenNoncesMem' = seenNoncesMem \cup {n}
    /\ seenNoncesDisk' = IF PersistNonces THEN seenNoncesDisk \cup {n} ELSE seenNoncesDisk
    /\ nonceAccepts' = [nonceAccepts EXCEPT ![n] = @ + 1]
    /\ UNCHANGED <<mode, sessions, rpmCount, throttled, policyGen, writerLoadedGen, staleClobber>>

(* Daemon restart reloads persisted nonces from disk if PersistNonces = TRUE *)
DaemonRestart ==
    /\ seenNoncesMem' = IF PersistNonces THEN seenNoncesDisk ELSE {}
    /\ writerLoadedGen' = 0
    /\ UNCHANGED <<mode, sessions, rpmCount, throttled, seenNoncesDisk,
                   nonceAccepts, policyGen, staleClobber>>

(* Process A begins a policy update by reading policyGen (acquiring flock when UsePolicyFlock) *)
PolicyBeginWrite ==
    /\ writerLoadedGen = 0
    /\ policyGen < 3
    /\ writerLoadedGen' = policyGen
    /\ UNCHANGED <<mode, sessions, rpmCount, throttled, seenNoncesMem, seenNoncesDisk,
                   nonceAccepts, policyGen, staleClobber>>

(* Concurrent operator CLI update bumps policyGen; serialized under flock when UsePolicyFlock *)
PolicyCliBump ==
    /\ policyGen < 3
    /\ (UsePolicyFlock => writerLoadedGen = 0)
    /\ policyGen' = policyGen + 1
    /\ UNCHANGED <<mode, sessions, rpmCount, throttled, seenNoncesMem, seenNoncesDisk,
                   nonceAccepts, writerLoadedGen, staleClobber>>

(* Process A finishes writing its policy snapshot *)
PolicyFinishWrite ==
    /\ writerLoadedGen > 0
    /\ IF writerLoadedGen < policyGen THEN
           /\ staleClobber' = TRUE
           /\ writerLoadedGen' = 0
           /\ UNCHANGED <<mode, sessions, rpmCount, throttled, seenNoncesMem, seenNoncesDisk,
                          nonceAccepts, policyGen>>
       ELSE
           /\ policyGen' = IF policyGen < 3 THEN policyGen + 1 ELSE policyGen
           /\ writerLoadedGen' = 0
           /\ UNCHANGED <<mode, sessions, rpmCount, throttled, seenNoncesMem, seenNoncesDisk,
                          nonceAccepts, staleClobber>>

Next ==
    \/ SwitchMode("observe")
    \/ SwitchMode("enforce")
    \/ \E s \in Sources : AdmitSession(s)
    \/ \E s \in Sources : ConsumeBudget(s)
    \/ ResetWindow
    \/ \E n \in Nonces : AcceptNonce(n)
    \/ DaemonRestart
    \/ PolicyBeginWrite
    \/ PolicyCliBump
    \/ PolicyFinishWrite

Spec == Init /\ [][Next]_vars

(* ---- Safety Properties ---- *)

PerSourceBudgetEnforced ==
    \A s \in Sources :
        /\ rpmCount[s] <= MaxRpm
        /\ (mode = "observe" => ~throttled[s])

BoundedSessionCardinality ==
    Cardinality(sessions) <= MaxSessions

EdgeNonceAcceptedAtMostOnce ==
    \A n \in Nonces : nonceAccepts[n] <= 1

NoStalePolicyClobber ==
    ~staleClobber

=============================================================================
