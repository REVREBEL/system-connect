#!/usr/bin/env bash
# SYS-11 resource-identifier variant probes: how the authorization endpoint and
# the 401 challenge treat different `resource` forms, and what an unauthenticated
# or bad-token MCP request receives.
#
# Reproduces P-R1..P-R4. P-R2/P-R3 need no client registration.
# Usage: APP_URL=https://<app> OTHER_APP_URL=https://<other-access-app> ./resource-variants-probes.sh
set -u

APP="${APP_URL:?Set APP_URL to the protected app URL}"
OTHER="${OTHER_APP_URL:-https://example.invalid}"
TRACE_DIR="$(cd "$(dirname "$0")" && pwd)/traces"
AS="https://revrebel.cloudflareaccess.com"
AUTHZ="$AS/cdn-cgi/access/oauth/authorization"
CID_D="${CID_D:?Set CID_D to a confidential client id (see dcr-probes.sh)}"
CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

enc() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }

echo "=== P-R1: path-scoped resource (<app>/mcp) ==="
curl -sS -m 20 -o /dev/null -w "HTTP %{http_code}\nLocation: %{redirect_url}\n" \
  "$AUTHZ?response_type=code&client_id=$CID_D&redirect_uri=https%3A%2F%2Fvertexaisearch.cloud.google.com%2Foauth-redirect&state=pr1&code_challenge=$CHALLENGE&code_challenge_method=S256&resource=$(enc "$APP/mcp")" | head -c 260; echo

echo "=== P-R2: POST <app>/mcp with NO token (challenge shape) ==="
curl -sS -m 20 -X POST "$APP/mcp" -H "content-type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' -D - -o /dev/null \
  | grep -i -E "^(HTTP|www-authenticate)"; echo

echo "=== P-R3: POST <app>/mcp with garbage bearer token ==="
curl -sS -m 20 -X POST "$APP/mcp" -H "authorization: Bearer oauth:garbage123" -H "content-type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' -D - -o /dev/null \
  | grep -i -E "^(HTTP|www-authenticate)"; echo

echo "=== P-R4: trailing-slash resource (<app>/) ==="
curl -sS -m 20 -o /dev/null -w "HTTP %{http_code}\nLocation: %{redirect_url}\n" \
  "$AUTHZ?response_type=code&client_id=$CID_D&redirect_uri=https%3A%2F%2Fvertexaisearch.cloud.google.com%2Foauth-redirect&state=pr4&code_challenge=$CHALLENGE&code_challenge_method=S256&resource=$(enc "$APP/")" | head -c 260; echo

echo "=== done ==="