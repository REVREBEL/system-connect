#!/usr/bin/env bash
# SYS-11 DCR probes: dynamic client registration behavior for Cloudflare Access
# Managed OAuth. Registers clients of each type and records redacted results.
#
# Raw (secret-bearing) responses go to $SECRETS_DIR (gitignored, outside repo).
# Redacted transcripts go to ./traces/.
#
# Usage: SECRETS_DIR=/path/to/scratch ./dcr-probes.sh
set -u

AS_METADATA_URL="https://revrebel.cloudflareaccess.com/.well-known/oauth-authorization-server"
TRACE_DIR="$(cd "$(dirname "$0")" && pwd)/traces"
SECRETS_DIR="${SECRETS_DIR:?Set SECRETS_DIR to a directory outside the repo}"
mkdir -p "$TRACE_DIR" "$SECRETS_DIR"

REGISTRATION_ENDPOINT=$(curl -sS -m 20 "$AS_METADATA_URL" | jq -r '.registration_endpoint')
echo "registration_endpoint: $REGISTRATION_ENDPOINT"

register() {
  local label="$1" payload="$2"
  local raw_file="$SECRETS_DIR/dcr-$label.json"
  local code
  code=$(curl -sS -m 20 -o "$raw_file" -w "%{http_code}" \
    -X POST "$REGISTRATION_ENDPOINT" \
    -H "Content-Type: application/json" \
    -d "$payload")
  echo "[$label] HTTP $code"
  # Redacted summary to trace dir
  jq --arg label "$label" --arg http "$code" '{
    probe: $label,
    http_status: ($http | tonumber),
    client_id: (.result.client_id // .client_id // null),
    client_id_issued_at: (.result.client_id_issued_at // .client_id_issued_at // null),
    token_endpoint_auth_method: (.result.token_endpoint_auth_method // .token_endpoint_auth_method // null),
    redirect_uris: (.result.redirect_uris // .redirect_uris // null),
    grant_types: (.result.grant_types // .grant_types // null),
    response_types: (.result.response_types // .response_types // null),
    client_secret_present: ((.result.client_secret // .client_secret // null) != null),
    client_secret_issued_at: (.result.client_secret_issued_at // .client_secret_issued_at // null),
    errors: (.errors // null),
    client_id_issued_at_note: null
  }' "$raw_file" > "$TRACE_DIR/dcr-$label.redacted.json" 2>/dev/null || {
    # fallback: never copy raw (it may contain client_secret); emit a fixed placeholder
    printf '{\n  "probe": "%s",\n  "http_status": %s,\n  "error": "unparseable response; raw output kept in SECRETS_DIR"\n}\n' "$label" "$code" > "$TRACE_DIR/dcr-$label.redacted.json"
  }
  cat "$TRACE_DIR/dcr-$label.redacted.json"
  echo
}

# A: public client (token_endpoint_auth_method=none), localhost redirect, PKCE-capable
register "A-public-localhost" '{
  "client_name": "SYS-11 probe public localhost",
  "redirect_uris": ["http://localhost:33418/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none",
  "application_type": "native"
}'

# B: confidential client_secret_basic, localhost redirect
register "B-confidential-basic-localhost" '{
  "client_name": "SYS-11 probe confidential basic",
  "redirect_uris": ["http://localhost:33419/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "client_secret_basic",
  "application_type": "native"
}'

# C: confidential client_secret_post, localhost redirect
register "C-confidential-post-localhost" '{
  "client_name": "SYS-11 probe confidential post",
  "redirect_uris": ["http://localhost:33420/callback"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "client_secret_post",
  "application_type": "native"
}'

# D: confidential client with Gemini Enterprise official redirect URI
register "D-confidential-gemini-redirect" '{
  "client_name": "SYS-11 probe Gemini Enterprise connector",
  "redirect_uris": ["https://vertexaisearch.cloud.google.com/oauth-redirect"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "client_secret_post",
  "application_type": "web"
}'

# E: disallowed redirect URI (expect rejection)
register "E-disallowed-redirect" '{
  "client_name": "SYS-11 probe disallowed",
  "redirect_uris": ["https://evil.example.com/callback"],
  "grant_types": ["authorization_code"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none"
}'

# F: ChatGPT stable platform redirect URI, public client
register "F-public-chatgpt-redirect" '{
  "client_name": "SYS-11 probe ChatGPT connector",
  "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
  "grant_types": ["authorization_code", "refresh_token"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none",
  "application_type": "web"
}'

# G: confidential with private_key_jwt (ChatGPT CIMD-style, expect unsupported)
register "G-confidential-private-key-jwt" '{
  "client_name": "SYS-11 probe private_key_jwt",
  "redirect_uris": ["http://localhost:33421/callback"],
  "grant_types": ["authorization_code"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "private_key_jwt",
  "application_type": "native"
}'

echo "=== done ==="