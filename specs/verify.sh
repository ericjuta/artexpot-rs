#!/bin/sh
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$DIR"

check_pass() {
  cfg=$1; spec=$2
  out=$(everystate -json -config "$cfg" "$spec")
  printf "PASS  %-34s %s\n" "$cfg" "$out"
}

check_fail() {
  cfg=$1; spec=$2; expected_inv=$3
  set +e
  out=$(everystate -json -config "$cfg" "$spec")
  rc=$?
  set -e
  if [ "$rc" -ne 12 ]; then
    printf "UNEXPECTED rc=%d for %s: %s\n" "$rc" "$cfg" "$out" >&2
    exit 1
  fi
  case "$out" in
    *"\"name\":\"$expected_inv\""*)
      printf "FAIL* %-34s caught expected invariant %s (exit 12)\n" "$cfg" "$expected_inv"
      ;;
    *)
      printf "UNEXPECTED invariant for %s (wanted %s): %s\n" "$cfg" "$expected_inv" "$out" >&2
      exit 1
      ;;
  esac
}

echo "== Verifying artexpot-rs fixed designs =="
check_pass SessionServerFixed.cfg SessionServer.tla
check_pass CanaryHandshakeFixed.cfg CanaryHandshake.tla
check_pass TlsListenerFixed.cfg TlsListener.tla

echo ""
echo "== Reproducing upstream NebuSec/ArtexPot@45e6add bugs =="
check_fail SessionServerBuggy.cfg SessionServer.tla NoTempFileCollision
check_fail SessionServerBuggyDeliver.cfg SessionServer.tla NoSilentTaskLoss
check_fail CanaryHandshakeBuggy.cfg CanaryHandshake.tla NoZombieRegistration
check_fail CanaryHandshakeBuggyForce.cfg CanaryHandshake.tla NoLostForceRegister
check_fail TlsListenerBuggy.cfg TlsListener.tla HelloAcceptedAtMostOnce
check_fail TlsListenerBuggyClose.cfg TlsListener.tla NoWriteAfterClose

echo ""
echo "All formal verification checks matched expected verdicts."
