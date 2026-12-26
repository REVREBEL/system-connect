#!/usr/bin/env bash
# SYS-11 refresh/audience probes using a real token from a completed device flow.
# Probes ordered so expected-failure probes run before the happy path (a
# successful refresh may rotate the refresh token and invalidate the original).
#
# Reads: $SECRETS_DIR/device-token-B-confidential.json (raw, secret-bearing)
# Writes redacted transcripts to ./traces/refresh-probes.log
set -u

SECRETS_DIR="${SECRETS_DIR:?Set SECRETS_DIR to a directory outside the repo}"
TRACE_DIR="$(cd "$(dirname "$0")" && pwd)/traces"
AS="https://revrebel.cloudflareaccess.com"
TOKEN="$AS/cdn-cgi/access/oauth/token"
APP="https://sys11-mcp-probe.revrebel.workers.dev"
OTHER_APP="https://be-admin.urbancowboy.com"
CID_B="057e7718-92a1-4500-ae5a-f4e6cf7f5d1f"
SECRET_B=$(jq -r '.client_secret' "$SECRETS_DIR/dcr-B-confidential-basic-localhost.json")

RT=$(jq -r '.refresh_token' "$SECRETS_DIR/device-token-B-confidential.json")
AT=$(jq -r '.access_token' "$SECRETS_DIR/device-token-B-confidential.json")

log() { echo "$@" | tee -a "$TRACE_DIR/refresh-probes.log"; }
# Redact to length only — never emit token material, not even prefixes.
redact() { echo "…(len=$(printf '%s' "$1" | wc -c | tr -d ' '))"; }

log "=== refresh probes started $(date -u +%FT%TZ) ==="
log "client: B (client_secret_basic), original resource: $APP"

refresh() { # refresh <label> <auth-args...> -- <form-args...>
  local label="$1"; shift
  local auth=()
  while [ "$1" != "--" ]; do auth+=("$1"); shift; done
  shift
  local resp code body
  resp=$(curl -sS -m 20 -X POST "$TOKEN" ${auth[@]+"${auth[@]}"} "$@" -w "\n%{http_code}")
  code=$(echo "$resp" | tail -1); body=$(echo "$resp" | sed '$d')
  echo "$body" > "$SECRETS_DIR/refresh-$label.json"
  LAST_CODE=$code; LAST_BODY=$body
  LAST_RT=$(echo "$body" | jq -r '.refresh_token // empty' 2>/dev/null || true)
  LAST_AT=$(echo "$body" | jq -r '.access_token // empty' 2>/dev/null || true)
}

summarize() { # summarize <label> <description>
  log ""
  log "$1 $2: HTTP $LAST_CODE"
  log "   error: $(echo "$LAST_BODY" | jq -r '.error // "-"' 2>/dev/null) $(echo "$LAST_BODY" | jq -r '.error_description // empty' 2>/dev/null)"
  log "   keys: $(echo "$LAST_BODY" | jq -r 'keys | join(",")' 2>/dev/null)"
  log "   resource_echo: $(echo "$LAST_BODY" | jq -r '.resource // "(none)"' 2>/dev/null)"
  log "   expires_in: $(echo "$LAST_BODY" | jq -r '.expires_in // "-"' 2>/dev/null)"
  if [ -n "$LAST_RT" ]; then
    if [ "$LAST_RT" = "$RT" ]; then log "   refresh_token: same-as-original"; else log "   refresh_token: NEW ($(redact "$LAST_RT"))"; fi
  fi
}

# P1: refresh with WRONG resource (different Access app) — audience binding test
refresh P1 -u "$CID_B:$SECRET_B" -- \
  -d "grant_type=refresh_token" -d "refresh_token=$RT" -d "client_id=$CID_B" -d "resource=$OTHER_APP"
summarize "P1" "refresh with WRONG resource ($OTHER_APP)"

# P2: refresh WITHOUT resource — is resource required at refresh?
refresh P2 -u "$CID_B:$SECRET_B" -- \
  -d "grant_type=refresh_token" -d "refresh_token=$RT" -d "client_id=$CID_B"
summarize "P2" "refresh WITHOUT resource"

# P3: refresh with client_secret_post auth (client registered as basic — enforcement test)
refresh P3 -- \
  -d "grant_type=refresh_token" -d "refresh_token=$RT" -d "client_id=$CID_B" \
  -d "client_secret=$SECRET_B" -d "resource=$APP"
summarize "P3" "refresh WITH resource via client_secret_post (client registered basic)"

# P4: happy path — refresh WITH resource, basic auth
refresh P4 -u "$CID_B:$SECRET_B" -- \
  -d "grant_type=refresh_token" -d "refresh_token=$RT" -d "client_id=$CID_B" -d "resource=$APP"
summarize "P4" "refresh WITH resource (basic auth, happy path)"

AT_FRESH="${LAST_AT:-$AT}"

# P5: use access token at the protected app origin
R5=$(curl -sS -m 20 -H "Authorization: Bearer $AT_FRESH" "$APP/whoami" -w "\n%{http_code}")
R5C=$(echo "$R5" | tail -1); R5B=$(echo "$R5" | sed '$d')
log ""
log "P5 GET /whoami with access token: HTTP $R5C"
log "   body: $(echo "$R5B" | head -c 200)"

# P6: audience isolation — same token at a DIFFERENT Access app
R6=$(curl -sS -m 20 -H "Authorization: Bearer $AT_FRESH" "$OTHER_APP/" -o /dev/null -w "%{http_code}")
log ""
log "P6 GET $OTHER_APP with token issued for probe app: HTTP $R6 (expect 401 — no cross-app reuse)"

# P7: MCP endpoint with the access token (full authorized path)
R7=$(curl -sS -m 20 -X POST "$APP/mcp" -H "Authorization: Bearer $AT_FRESH" -H "content-type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' -w "\n%{http_code}")
R7C=$(echo "$R7" | tail -1); R7B=$(echo "$R7" | sed '$d')
log ""
log "P7 POST /mcp tools/list with access token: HTTP $R7C"
log "   body: $(echo "$R7B" | head -c 250)"

# P8: revoke the rotated refresh token, then confirm it no longer refreshes
if [ -n "${LAST_RT:-}" ] && [ "$LAST_RT" != "$RT" ]; then
  P8=$(curl -sS -m 20 -u "$CID_B:$SECRET_B" -X POST "$AS/cdn-cgi/access/oauth/revoke" \
    -d "token=$LAST_RT" -d "client_id=$CID_B" -w "\n%{http_code}")
  log ""
  log "P8 revoke rotated refresh token: HTTP $(echo "$P8" | tail -1)"
  P9=$(curl -sS -m 20 -u "$CID_B:$SECRET_B" -X POST "$TOKEN" \
    -d "grant_type=refresh_token" -d "refresh_token=$LAST_RT" -d "client_id=$CID_B" -d "resource=$APP" -w "\n%{http_code}")
  P9C=$(echo "$P9" | tail -1); P9B=$(echo "$P9" | sed '$d')
  log "P9 refresh with revoked token: HTTP $P9C error=$(echo "$P9B" | jq -r '.error // "-"' 2>/dev/null) $(echo "$P9B" | jq -r '.error_description // empty' 2>/dev/null)"
fi

log ""
log "=== refresh probes complete $(date -u +%FT%TZ) ==="