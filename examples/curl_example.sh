#!/usr/bin/env bash
# Example: HMAC-signed request to RconGuard /v1/command with curl + openssl.
# Requires: curl, openssl, jq (jq optional, used only for pretty printing).
set -euo pipefail

URL="${URL:-http://127.0.0.1:8765/v1/command}"
KEY_ID="${KEY_ID:-default}"
SECRET="${SECRET:?set SECRET to the shared secret}"
COMMAND="${1:-save-all}"

BODY=$(jq -n --arg c "$COMMAND" '{"command": $c, "dry-run": false}')
TS=$(date +%s)
NONCE=$(uuidgen)
BODY_HASH=$(printf '%s' "$BODY" | openssl dgst -sha256 -hex | sed 's/^.*= //')
CANONICAL="v1:${TS}:${NONCE}:${BODY_HASH}"
SIGNATURE=$(printf '%s' "$CANONICAL" | openssl dgst -sha256 -hmac "$SECRET" -hex | sed 's/^.*= //')

curl -sS -X POST "$URL" \
  -H "Content-Type: application/json" \
  -H "X-Key-Id: $KEY_ID" \
  -H "X-Timestamp: $TS" \
  -H "X-Nonce: $NONCE" \
  -H "X-Signature-256: sha256=$SIGNATURE" \
  -d "$BODY" | jq .
