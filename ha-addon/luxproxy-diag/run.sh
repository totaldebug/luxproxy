#!/usr/bin/env bash
set -euo pipefail

OPTIONS_FILE="/data/options.json"

read_opt() {
  jq -r --arg key "$1" '.[$key] // ""' "$OPTIONS_FILE"
}

export LUXPROXY_NON_INTERACTIVE="true"
export LUXPROXY_PRINT_REPORT="true"
export LUXPROXY_OUTPUT_DIR="/share/luxproxy-diag"
export LUXPROXY_HOST="$(read_opt dongle_host)"
export LUXPROXY_PORT="$(read_opt dongle_port)"
export LUXPROXY_DONGLE_SN="$(read_opt dongle_serial)"
export LUXPROXY_INVERTER_SN="$(read_opt inverter_serial)"
export LUXPROXY_DONGLE_TYPE="$(read_opt dongle_type)"
export LUXPROXY_CONNECTION_MODE="Home LAN (Home Assistant Add-on)"
export LUXPROXY_INVERTER_MODEL="$(read_opt inverter_model)"
export LUXPROXY_FIRMWARE="$(read_opt firmware_version)"
export LUXPROXY_IDLE_SECS="$(read_opt idle_secs)"

PSK_IDENTITY="$(read_opt psk_identity)"
PSK_HEX="$(read_opt psk_hex)"
PSK_SALT="$(read_opt psk_salt)"
PSK_HASH_ALG="$(read_opt psk_hash_alg)"
PSK_CONCAT_ORDER="$(read_opt psk_concat_order)"
CIPHER_SUITE="$(read_opt cipher_suite)"

if [ -n "$PSK_IDENTITY" ]; then export LUXPROXY_PSK_IDENTITY="$PSK_IDENTITY"; fi
if [ -n "$PSK_HEX" ]; then export LUXPROXY_PSK_HEX="$PSK_HEX"; fi
if [ -n "$PSK_SALT" ]; then export LUXPROXY_PSK_SALT="$PSK_SALT"; fi
if [ -n "$PSK_HASH_ALG" ]; then export LUXPROXY_PSK_HASH_ALG="$PSK_HASH_ALG"; fi
if [ -n "$PSK_CONCAT_ORDER" ]; then export LUXPROXY_PSK_CONCAT_ORDER="$PSK_CONCAT_ORDER"; fi
if [ -n "$CIPHER_SUITE" ]; then export LUXPROXY_CIPHER_SUITE="$CIPHER_SUITE"; fi

mkdir -p "$LUXPROXY_OUTPUT_DIR"
exec /usr/local/bin/luxproxy-diag
