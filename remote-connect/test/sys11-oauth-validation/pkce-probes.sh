#!/usr/bin/env bash
# SYS-11 PKCE requirement probes: is code_challenge required, and for whom?
# Reproduces P-K1/P-K2/P-K3 (and the literal-resource parse check P-L1).
#
# IMPORTANT: always inspect the redirect_url — a 302 alone is ambiguous.
# Access may 302 (a) to the IdP login page (request accepted so far) or
# (b) BACK to the client's redirect_uri carrying error=... (rejection).
#
# Reads client ids from $SECRETS_DIR/dcr-*.json (raw DCR responses).
# Usage: SECRETS_DIR=/path/outside/repo APP_URL=https://<app> ./pkce-probes.sh
set -u

SECRETS_DIR="${SECRETS_DIR:?Set SECRETS_DIR to a directory outside the repo}"
APP="${APP:?Set APP to the protected app URL}"
TRACE_DIR="$(cd "$(dirname "$0")" && pwd)/traces"
AS="https://revrebel.cloudflareaccess.com"
AUTHZ="$AS/cdn-cgi/access/oauth/authorization"

CID_A=$(jq -r '.client_id' "$SECRETS_DIR/dcr-A-public-localhost.json")          # public, localhost redirect
CID_D=$(jq -r '.client_id' "$SECRETS_DIR/dcr-D-confidential-gemini-redirect.json") # confidential, Gemini redirect
CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" # S256 of RFC 7636 App. B example verifier

ENC_APP=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$APP")

probe() { # probe <label> <url>
  local label="$1" url="$2" code location
  code=$(curl -sS -m 20 -o /dev/null -w "%{http_code}" "$url")
  location=$(curl -sS -m 20 -o /dev/null -w "%{redirect_url}" "$url")
  echo "[$label] HTTP $code"
  echo "  location: ${location:0:160}"
}

echo "=== P-K1: public client, NO code_challenge (expect error redirect back to client) ==="
probe "P-K1" "$AUTHZ?response_type=code&client_id=$CID_A&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2Fcallback&state=pk1&resource=$ENC_APP"

echo "=== P-K2: confidential client, NO code_challenge (expect IdP login redirect) ==="
probe "P-K2" "$AUTHZ?response_type=code&client_id=$CID_D&redirect_uri=https%3A%2F%2Fvertexaisearch.cloud.google.com%2Foauth-redirect&state=pk2&resource=$ENC_APP"

echo "=== P-K3: confidential client, WITH S256 challenge (expect IdP login redirect) ==="
probe "P-K3" "$AUTHZ?response_type=code&client_id=$CID_D&redirect_uri=https%3A%2F%2Fvertexaisearch.cloud.google.com%2Foauth-redirect&state=pk3&code_challenge=$CHALLENGE&code_challenge_method=S256&resource=$ENC_APP"

echo "=== P-L1: literal (unencoded) resource value parses (expect non-'No Access application' behavior) ==="
probe "P-L1" "$AUTHZ?response_type=code&client_id=$CID_D&redirect_uri=https%3A%2F%2Fvertexaisearch.cloud.google.com%2Foauth-redirect&state=pl1&resource=$APP"

echo "=== done ==="