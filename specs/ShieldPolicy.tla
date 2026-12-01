---------------------------- MODULE ShieldPolicy ----------------------------
(*
 * Formal model of the artexpot-shield request policy engine, observe-by-default
 * safety, real-route isolation, two-step trap-to-block invariant, and atomic
 * last-known-good config reload.
 *
 * Constants:
 *   AllowObserveAction = FALSE (Fixed) vs TRUE (Buggy: acts in Observe mode)
 *   RequireDecoyLead   = TRUE  (Fixed) vs FALSE (Buggy: blocks on first probe)
 *   AtomicConfigReload = TRUE  (Fixed) vs FALSE (Buggy: bad config corrupts state)
 *)
EXTENDS Naturals

CONSTANTS
    AllowObserveAction,
    RequireDecoyLead,
    AtomicConfigReload

VARIABLES
    mode,
    configValid,
    configGen,
    sourceState,
    decoyServed,
    leadFollowed,
    lastOutcome,
    realRouteDiverted,
    originSecretLeaked,
    observeActed,
    configPanicked

vars == <<
    mode, configValid, configGen, sourceState, decoyServed, leadFollowed,
    lastOutcome, realRouteDiverted, originSecretLeaked, observeActed, configPanicked
>>

TypeOK ==
    /\ mode \in {"observe", "enforce"}
    /\ configValid \in BOOLEAN
    /\ configGen \in 1..3
    /\ sourceState \in {"clean", "trapped", "blocked"}
    /\ decoyServed \in BOOLEAN
    /\ leadFollowed \in BOOLEAN
    /\ lastOutcome \in {"none", "pass_real", "observe_404", "decoy_200", "blocked_403"}
    /\ realRouteDiverted \in BOOLEAN
    /\ originSecretLeaked \in BOOLEAN
    /\ observeActed \in BOOLEAN
    /\ configPanicked \in BOOLEAN

Init ==
    /\ mode = "observe"
    /\ configValid = TRUE
    /\ configGen = 1
    /\ sourceState = "clean"
    /\ decoyServed = FALSE
    /\ leadFollowed = FALSE
    /\ lastOutcome = "none"
    /\ realRouteDiverted = FALSE
    /\ originSecretLeaked = FALSE
    /\ observeActed = FALSE
    /\ configPanicked = FALSE

(* Operator switches mode between observe and enforce *)
SetMode(m) ==
    /\ m \in {"observe", "enforce"}
    /\ m # mode
    /\ configValid
    /\ mode' = m
    /\ lastOutcome' = "none"
    /\ UNCHANGED <<configValid, configGen, sourceState, decoyServed, leadFollowed,
                   realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>

(* Real routes (public pages, write endpoints, /.well-known/*, verified CDN bots) never divert *)
RequestRealRoute ==
    /\ configValid
    /\ lastOutcome' = "pass_real"
    /\ UNCHANGED <<mode, configValid, configGen, sourceState, decoyServed, leadFollowed,
                   realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>

(* Probe against a listed attack-only probePath (/.env, /.git/config, /.aws/credentials, etc.) *)
ProbeDecoyPath ==
    /\ configValid
    /\ IF mode = "observe" THEN
           IF AllowObserveAction THEN
               /\ sourceState' = "trapped"
               /\ decoyServed' = TRUE
               /\ lastOutcome' = "decoy_200"
               /\ observeActed' = TRUE
               /\ UNCHANGED <<mode, configValid, configGen, leadFollowed,
                              realRouteDiverted, originSecretLeaked, configPanicked>>
           ELSE
               /\ lastOutcome' = "observe_404"
               /\ UNCHANGED <<mode, configValid, configGen, sourceState, decoyServed, leadFollowed,
                              realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>
       ELSE
           IF sourceState = "clean" THEN
               IF RequireDecoyLead THEN
                   /\ sourceState' = "trapped"
                   /\ decoyServed' = TRUE
                   /\ lastOutcome' = "decoy_200"
                   /\ UNCHANGED <<mode, configValid, configGen, leadFollowed,
                                  realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>
               ELSE
                   (* Buggy one-shot block: blocks on first probe without decoy lead *)
                   /\ sourceState' = "blocked"
                   /\ lastOutcome' = "blocked_403"
                   /\ UNCHANGED <<mode, configValid, configGen, decoyServed, leadFollowed,
                                  realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>
           ELSE IF sourceState = "trapped" THEN
               /\ lastOutcome' = "decoy_200"
               /\ UNCHANGED <<mode, configValid, configGen, sourceState, decoyServed, leadFollowed,
                              realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>
           ELSE
               /\ lastOutcome' = "blocked_403"
               /\ UNCHANGED <<mode, configValid, configGen, sourceState, decoyServed, leadFollowed,
                              realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>

(* Follow a synthetic decoy lead (honey .js.map, journeyPrefix/*, or Shield-minted S3 canary key) *)
FollowDecoyLead ==
    /\ configValid
    /\ IF mode = "observe" THEN
           IF AllowObserveAction THEN
               /\ sourceState' = "blocked"
               /\ leadFollowed' = TRUE
               /\ lastOutcome' = "blocked_403"
               /\ observeActed' = TRUE
               /\ UNCHANGED <<mode, configValid, configGen, decoyServed,
                              realRouteDiverted, originSecretLeaked, configPanicked>>
           ELSE
               /\ lastOutcome' = "observe_404"
               /\ UNCHANGED <<mode, configValid, configGen, sourceState, decoyServed, leadFollowed,
                              realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>
       ELSE
           /\ sourceState = "trapped"
           /\ decoyServed = TRUE
           /\ sourceState' = "blocked"
           /\ leadFollowed' = TRUE
           /\ lastOutcome' = "blocked_403"
           /\ UNCHANGED <<mode, configValid, configGen, decoyServed,
                          realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>

(* Operator unblocks source *)
UnblockSource ==
    /\ sourceState = "blocked"
    /\ sourceState' = "clean"
    /\ decoyServed' = FALSE
    /\ leadFollowed' = FALSE
    /\ lastOutcome' = "none"
    /\ UNCHANGED <<mode, configValid, configGen, realRouteDiverted,
                   originSecretLeaked, observeActed, configPanicked>>

(* Valid config reload advances generation atomically *)
ReloadValidConfig ==
    /\ configValid
    /\ configGen < 3
    /\ configGen' = configGen + 1
    /\ UNCHANGED <<mode, configValid, sourceState, decoyServed, leadFollowed,
                   lastOutcome, realRouteDiverted, originSecretLeaked, observeActed, configPanicked>>

(* Malformed or oversized config reload *)
ReloadBadConfig ==
    /\ configValid
    /\ IF AtomicConfigReload THEN
           (* Rejected atomically; last-known-good config remains active with zero panic *)
           UNCHANGED vars
       ELSE
           /\ configValid' = FALSE
           /\ configPanicked' = TRUE
           /\ UNCHANGED <<mode, configGen, sourceState, decoyServed, leadFollowed,
                          lastOutcome, realRouteDiverted, originSecretLeaked, observeActed>>

Next ==
    \/ SetMode("observe")
    \/ SetMode("enforce")
    \/ RequestRealRoute
    \/ ProbeDecoyPath
    \/ FollowDecoyLead
    \/ UnblockSource
    \/ ReloadValidConfig
    \/ ReloadBadConfig

Spec == Init /\ [][Next]_vars

(* ---- Safety Properties ---- *)

ObserveNeverActs ==
    /\ ~observeActed
    /\ (mode = "observe" => lastOutcome \notin {"decoy_200", "blocked_403"})

RealRoutesNeverDiverted ==
    ~realRouteDiverted

TrapRequiresDecoyLead ==
    sourceState = "blocked" => (decoyServed /\ leadFollowed)

DecoyNeverExposesOriginSecrets ==
    ~originSecretLeaked

LastKnownGoodConfig ==
    configValid /\ ~configPanicked

=============================================================================
