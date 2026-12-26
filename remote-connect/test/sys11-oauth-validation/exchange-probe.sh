#!/usr/bin/env bash
# SYS-11: exchange a captured authorization code WITHOUT the RFC 8707 resource
# parameter first (the Gemini-critical question: Gemini does not send resource
# at the token endpoint), then WITH it if the first attempt did not consume
# the code. Reads the latest capture from $SECRETS_DIR/captured-codes.jsonl.
set -u

SECRETS_DIR="${SECRETS_DIR:?Set SECRETS_DIR to a directory outside the repo}"
TRACE_DIR="$(cd "$(dirname "$0")" && pwd)/traces"
AS="https://revrebel.cloudflareaccess.com"
TOKEN="$AS/cdn-cgi/access/oauth/token"
APP="https://sys11-mcp-probe.revrebel.workers.dev"
CID_A="323bd04d-3881-408c-ac5f-e1d6d8f70bef"
REDIRECT="http://localhost:33418/callback"
VERIFIER=$(cat "$SECRETS_DIR/pkce-verifier-A.txt")

log() { echo "$@" | tee -a "$TRACE_DIR/exchange-probes.log"; }

# Latest captured code (skip self-test/favicon lines without a code)
LINE=$(jq -c 'select(.query.code != null)' "$SECRETS_DIR/captured-codes.jsonl" | tail -1)
CODE=$(echo "$LINE" | jq -r '.query.code // empty')
STATE=$(echo "$LINE" | jq -r '.query.state // empty')
if [ -z "$CODE" ]; then log "ERROR: no code captured"; exit 1; fi
log "=== exchange probes $(date -u +%FT%TZ) ==="
# Log code length + state only — never emit authorization-code material.
log "captured code: (len=${#CODE}, redacted) state=$STATE"

# X1: exchange WITHOUT resource (Gemini-shaped request)
X1=$(curl -sS -m 20 -X POST "$TOKEN" \
  -d "grant_type=authorization_code" -d "code=$CODE" -d "redirect_uri=$REDIRECT" \
  -d "client_id=$CID_A" -d "code_verifier=$VERIFIER" -w "\n%{http_code}")
X1C=$(echo "$X1" | tail -1); X1B=$(echo "$X1" | sed '$d')
echo "$X1B" > "$SECRETS_DIR/exchange-X1-no-resource.json"
log ""
log "X1 exchange WITHOUT resource: HTTP $X1C"
log "   keys: $(echo "$X1B" | jq -r 'keys | join(",")' 2>/dev/null)"
log "   error: $(echo "$X1B" | jq -r '.error // "-"' 2>/dev/null) $(echo "$X1B" | jq -r '.error_description // empty' 2>/dev/null)"
log "   resource_echo: $(echo "$X1B" | jq -r '.resource // "(none)"' 2>/dev/null)"
log "   refresh_token_present: $(echo "$X1B" | jq -r 'has("refresh_token")' 2>/dev/null)"
log "   expires_in: $(echo "$X1B" | jq -r '.expires_in // "-"' 2>/dev/null)"

if [ "$X1C" = "200" ]; then
  log "   RESULT: resource NOT required at token exchange — Gemini-shaped exchange succeeds"
  AT=$(echo "$X1B" | jq -r '.access_token')
  # X2: use the token at the origin
  X2=$(curl -sS -m 20 -H "Authorization: Bearer $AT" "$APP/whoami" -w "\n%{http_code}")
  log "X2 GET /whoami with exchanged token: HTTP $(echo "$X2" | tail -1) body=$(echo "$X2" | sed '$d' | head -c 150)"
  # X3: reuse the same code (single-use check)
  X3=$(curl -sS -m 20 -X POST "$TOKEN" \
    -d "grant_type=authorization_code" -d "code=$CODE" -d "redirect_uri=$REDIRECT" \
    -d "client_id=$CID_A" -d "code_verifier=$VERIFIER" -w "\n%{http_code}")
  X3C=$(echo "$X3" | tail -1); X3B=$(echo "$X3" | sed '$d')
  log "X3 reuse same code: HTTP $X3C error=$(echo "$X3B" | jq -r '.error // "-"' 2>/dev/null) $(echo "$X3B" | jq -r '.error_description // empty' 2>/dev/null)"
else
  log "   RESULT: exchange without resource FAILED"
  # X1b: retry WITH resource (does the failed attempt consume the code?)
  X1B2=$(curl -sS -m 20 -X POST "$TOKEN" \
    -d "grant_type=authorization_code" -d "code=$CODE" -d "redirect_uri=$REDIRECT" \
    -d "client_id=$CID_A" -d "code_verifier=$VERIFIER" -d "resource=$APP" -w "\n%{http_code}")
  X1B2C=$(echo "$X1B2" | tail -1); X1B2B=$(echo "$X1B2" | sed '$d')
  echo "$X1B2B" > "$SECRETS_DIR/exchange-X1b-with-resource.json"
  log ""
  log "X1b retry WITH resource: HTTP $X1B2C"
  log "   error: $(echo "$X1B2B" | jq -r '.error // "-"' 2>/dev/null) $(echo "$X1B2B" | jq -r '.error_description // empty' 2>/dev/null)"
  log "   refresh_token_present: $(echo "$X1B2B" | jq -r 'has("refresh_token")' 2>/dev/null)"
  if [ "$X1B2C" = "200" ]; then
    log "   RESULT: resource REQUIRED at token exchange; failed attempt did not consume code"
    AT=$(echo "$X1B2B" | jq -r '.access_token')
    X2=$(curl -sS -m 20 -H "Authorization: Bearer $AT" "$APP/whoami" -w "\n%{http_code}")
    log "X2 GET /whoami with exchanged token: HTTP $(echo "$X2" | tail -1) body=$(echo "$X2" | sed '$d' | head -c 150)"
  else
    log "   RESULT: both attempts failed — code likely consumed by first attempt; need a second capture"
  fi
fi
log ""
log "=== exchange probes complete $(date -u +%FT%TZ) ==="