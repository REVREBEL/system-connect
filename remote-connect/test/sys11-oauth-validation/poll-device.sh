#!/usr/bin/env bash
# SYS-11: poll the token endpoint for two pending device-flow authorizations
# (public client A and confidential client B). On approval, the full token
# response is saved to $SECRETS_DIR/device-token-<label>.json — the raw
# response shows whether refresh_token is issued and in what shape.
set -u

SECRETS_DIR="${SECRETS_DIR:?Set SECRETS_DIR to a directory outside the repo}"
AS="https://revrebel.cloudflareaccess.com"
TOKEN="$AS/cdn-cgi/access/oauth/token"
CID_A="323bd04d-3881-408c-ac5f-e1d6d8f70bef"
CID_B="057e7718-92a1-4500-ae5a-f4e6cf7f5d1f"
SECRET_B=$(jq -r '.client_secret' "$SECRETS_DIR/dcr-B-confidential-basic-localhost.json")
DCODE_A=$(jq -r '.device_code' "$SECRETS_DIR/device-A.json")
DCODE_B=$(jq -r '.device_code' "$SECRETS_DIR/device-B2.json")

poll() {
  local label="$1" cid="$2" dcode="$3"; shift 3
  local auth=("$@")
  local out="$SECRETS_DIR/device-token-$label.json"
  local deadline=$(( $(date +%s) + 680 ))
  local interval=5
  while [ "$(date +%s)" -lt "$deadline" ]; do
    local resp code body err
    resp=$(curl -sS -m 20 -X POST "$TOKEN" ${auth[@]+"${auth[@]}"} \
      -d "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
      -d "device_code=$dcode" -d "client_id=$cid" \
      -w "\n%{http_code}")
    code=$(echo "$resp" | tail -1)
    body=$(echo "$resp" | sed '$d')
    if [ "$code" = "200" ]; then
      echo "$body" > "$out"
      echo "[$label] APPROVED+TOKENS: keys=$(jq -r 'keys | join(",")' "$out")"
      echo "[$label] token_type=$(jq -r '.token_type // empty' "$out") expires_in=$(jq -r '.expires_in // empty' "$out") scope=$(jq -r '.scope // "(none)"' "$out") refresh_token_present=$(jq -r 'has("refresh_token")' "$out")"
      return 0
    fi
    err=$(echo "$body" | jq -r '.error // empty' 2>/dev/null || true)
    case "$err" in
      authorization_pending)
        sleep "$interval"
        ;;
      slow_down)
        interval=$((interval + 5))
        sleep "$interval"
        ;;
      expired_token|access_denied)
        echo "$body" > "$out"
        echo "[$label] ENDED: $err — $(echo "$body" | jq -r '.error_description // empty' 2>/dev/null)"
        return 1
        ;;
      *)
        echo "[$label] UNEXPECTED http=$code: $(echo "$body" | head -c 200)"
        sleep 5
        ;;
    esac
  done
  echo "[$label] TIMEOUT waiting for approval"
  return 1
}

poll "A-public" "$CID_A" "$DCODE_A" &
poll "B-confidential" "$CID_B" "$DCODE_B" -u "$CID_B:$SECRET_B" &
wait
echo "=== polling complete ==="