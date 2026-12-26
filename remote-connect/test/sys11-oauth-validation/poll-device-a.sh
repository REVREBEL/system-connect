#!/usr/bin/env bash
# SYS-11: poll token endpoint for the pending public-client device authorization.
set -u
SECRETS_DIR="${SECRETS_DIR:?Set SECRETS_DIR to a directory outside the repo}"
AS="https://revrebel.cloudflareaccess.com"
TOKEN="$AS/cdn-cgi/access/oauth/token"
CID_A="323bd04d-3881-408c-ac5f-e1d6d8f70bef"
DCODE_A=$(jq -r '.device_code' "$SECRETS_DIR/device-A.json")
OUT="$SECRETS_DIR/device-token-A-public.json"
deadline=$(( $(date +%s) + 680 ))
interval=5
while [ "$(date +%s)" -lt "$deadline" ]; do
  resp=$(curl -sS -m 20 -X POST "$TOKEN" \
    -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
    -d "device_code=$DCODE_A" -d "client_id=$CID_A" \
    -w "\n%{http_code}")
  code=$(echo "$resp" | tail -1)
  body=$(echo "$resp" | sed '$d')
  if [ "$code" = "200" ]; then
    echo "$body" > "$OUT"
    echo "[A-public] APPROVED+TOKENS: keys=$(jq -r 'keys | join(",")' "$OUT")"
    echo "[A-public] token_type=$(jq -r '.token_type // empty' "$OUT") expires_in=$(jq -r '.expires_in // empty' "$OUT") refresh_token_present=$(jq -r 'has("refresh_token")' "$OUT") resource=$(jq -r '.resource // "(none)"' "$OUT")"
    exit 0
  fi
  err=$(echo "$body" | jq -r '.error // empty' 2>/dev/null || true)
  case "$err" in
    authorization_pending) sleep "$interval" ;;
    slow_down) interval=$((interval + 5)); sleep "$interval" ;;
    expired_token|access_denied)
      echo "$body" > "$OUT"
      echo "[A-public] ENDED: $err — $(echo "$body" | jq -r '.error_description // empty' 2>/dev/null)"
      exit 1
      ;;
    *) echo "[A-public] UNEXPECTED http=$code: $(echo "$body" | head -c 200)"; sleep 5 ;;
  esac
done
echo "[A-public] TIMEOUT waiting for approval"
exit 1