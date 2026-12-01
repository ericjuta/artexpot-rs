#!/bin/sh
set -eu

STATE_DIR="${ARTEXPOT_STATE:-/state}"
V2_PATH="${ARTEXPOT_V2_PATH:-/v2/telemetry}"
V2_LIFE="${ARTEXPOT_V2_LIFE:-3600}"
CTL_BIN="${ARTEXPOT_CTL_BIN:-/usr/local/bin/artexpot-ctl}"

if [ ! -f "${STATE_DIR}/keys/c2_priv.pem" ]; then
    "${CTL_BIN}" --state-dir "${STATE_DIR}" keygen
fi

"${CTL_BIN}" --state-dir "${STATE_DIR}" init --path "${V2_PATH}" --life "${V2_LIFE}"

if [ -n "${ARTEXPOT_INIT_CANARY:-}" ]; then
    "${CTL_BIN}" --state-dir "${STATE_DIR}" register "${ARTEXPOT_INIT_CANARY}" \
        --ttl "${ARTEXPOT_INIT_CANARY_TTL:-43200}" \
        --max "${ARTEXPOT_INIT_CANARY_MAX:-1}" \
        --force
fi
