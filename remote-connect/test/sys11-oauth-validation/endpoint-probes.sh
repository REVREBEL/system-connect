#!/usr/bin/env bash
# SYS-11 endpoint probes: RFC 8707 resource handling at the authorization and
# token endpoints, plus client authentication semantics. No browser needed:
# the authorization endpoint redirects to IdP login before auth, and token
# endpoint error semantics reveal validation order.
#
# Reads client credentials from $SECRETS_DIR/dcr-*.json (raw DCR responses).
# Writes redacted transcripts to ./traces/.
set -u

SECRETS_DIR="${SECRETS_DIR:?Set SECRETS_DIR to a directory outside the repo}"
TRACE_DIR="$(cd "$(dirname "$0")" && pwd)/traces"
APP="https://sys11-mcp-probe.revrebel.workers.dev"
AS="https://revrebel.cloudflareaccess.com"
AUTHZ="$AS/cdn-cgi/access/oauth/authorization"
TOKEN="$AS/cdn-cgi/access/oauth/token"

cid() { jq -r '.client_id // .result.client_id' "$SECRETS_DIR/dcr-$1.json"; }
csecret() { jq -r '.client_secret // .result.client_secret // empty' "$SECRETS_DIR/dcr-$1.json"; }

CID_A=$(cid A-public-localhost)
CID_B=$(cid B-confidential-basic-localhost)
CID_C=$(cid C-confidential-post-localhost)
CID_D=$(cid D-confidential-gemini-redirect)
CID_F=$(cid F-public-chatgpt-redirect)
SECRET_B=$(csecret B-confidential-basic-localhost)
SECRET_C=$(csecret C-confidential-post-localhost)

# PKCE material: RFC 7636 Appendix B public example (43-char verifier; CHALLENGE = S256(verifier))
VERIFIER="dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CHALLENGE="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

q() { python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }

authz_get() { # authz_get <label> <url>
  local label="$1" url="$2"
  local hdr="$TRACE_DIR/authz-$label.headers" body="$TRACE_DIR/authz-$label.body"
  local code
  code=$(curl -sS -m 20 -o "$body" -D "$hdr" -w "%{http_code}" "$url")
  local location
  location=$(grep -i '^location:' "$hdr" | head -1 | tr -d '\r' | cut -c 11-)
  {
    echo "=== authz probe: $label ==="
    echo "url: $url"
    echo "http_status: $code"
    echo "location: ${location:0:220}"
    echo "body_head: $(head -c 200 "$body" | tr '\n' ' ')"
    echo
  } | tee -a "$TRACE_DIR/endpoint-probes.log"
}

token_post() { # token_post <label> <curl-extra-args...> -- <form-data...>
  local label="$1"; shift
  local extra=()
  while [ "$1" != "--" ]; do extra+=("$1"); shift; done
  shift
  local out="$SECRETS_DIR/token-$label.json" code
  code=$(curl -sS -m 20 -o "$out" -w "%{http_code}" -X POST "$TOKEN" ${extra[@]+"${extra[@]}"} "$@")
  {
    echo "=== token probe: $label ==="
    echo "http_status: $code"
    echo "response_keys: $(jq -r 'keys | join(",")' "$out" 2>/dev/null || echo '(non-json)')"
    echo "error: $(jq -r '.error // empty' "$out" 2>/dev/null)"
    echo "error_description: $(jq -r '.error_description // empty' "$out" 2>/dev/null)"
    echo "token_types_present: $(jq -r '[has("access_token"), has("refresh_token"), has("id_token"), has("token_type"), has("expires_in")] | map(tostring) | join(",")' "$out" 2>/dev/null)"
    echo
  } | tee -a "$TRACE_DIR/endpoint-probes.log"
}

echo "client ids: A=$CID_A B=$CID_B C=$CID_C D=$CID_D F=$CID_F" | tee "$TRACE_DIR/endpoint-probes.log"

# --- Authorization endpoint probes (expect 302 to IdP login when valid) ---
authz_get "H1-public-pkce-resource" \
  "$AUTHZ?response_type=code&client_id=$CID_A&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2Fcallback&state=st1&code_challenge=$CHALLENGE&code_challenge_method=S256&resource=$(q "$APP")"

authz_get "H2-public-pkce-no-resource" \
  "$AUTHZ?response_type=code&client_id=$CID_A&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2Fcallback&state=st2&code_challenge=$CHALLENGE&code_challenge_method=S256"

authz_get "H3-public-bad-resource" \
  "$AUTHZ?response_type=code&client_id=$CID_A&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2Fcallback&state=st3&code_challenge=$CHALLENGE&code_challenge_method=S256&resource=https%3A%2F%2Fevil.example.com"

authz_get "H4-confidential-gemini-resource" \
  "$AUTHZ?response_type=code&client_id=$CID_D&redirect_uri=https%3A%2F%2Fvertexaisearch.cloud.google.com%2Foauth-redirect&state=st4&resource=$(q "$APP")"

authz_get "H5-public-no-pkce" \
  "$AUTHZ?response_type=code&client_id=$CID_A&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2Fcallback&state=st5"

authz_get "H6-unknown-client" \
  "$AUTHZ?response_type=code&client_id=00000000-0000-0000-0000-000000000000&redirect_uri=http%3A%2F%2Flocalhost%3A33418%2Fcallback&state=st6"

# --- Token endpoint probes (invalid code; reveals auth + validation order) ---
token_post "T1-public-bad-code-resource" \
  -- -d "grant_type=authorization_code" -d "code=invalid-code-123" \
     -d "redirect_uri=http://localhost:33418/callback" -d "client_id=$CID_A" \
     -d "resource=$APP"

token_post "T2-public-bad-code-no-resource" \
  -- -d "grant_type=authorization_code" -d "code=invalid-code-123" \
     -d "redirect_uri=http://localhost:33418/callback" -d "client_id=$CID_A"

token_post "T3-basic-wrong-secret" \
  -u "$CID_B:wrong-secret" \
  -- -d "grant_type=authorization_code" -d "code=invalid-code-123" \
     -d "redirect_uri=http://localhost:33419/callback" -d "client_id=$CID_B"

token_post "T4-basic-correct-secret" \
  -u "$CID_B:$SECRET_B" \
  -- -d "grant_type=authorization_code" -d "code=invalid-code-123" \
     -d "redirect_uri=http://localhost:33419/callback" -d "client_id=$CID_B" \
     -d "resource=$APP"

token_post "T5-post-correct-secret" \
  -- -d "grant_type=authorization_code" -d "code=invalid-code-123" \
     -d "redirect_uri=http://localhost:33420/callback" -d "client_id=$CID_C" \
     -d "client_secret=$SECRET_C" -d "resource=$APP"

token_post "T6-post-no-secret" \
  -- -d "grant_type=authorization_code" -d "code=invalid-code-123" \
     -d "redirect_uri=http://localhost:33420/callback" -d "client_id=$CID_C" \
     -d "resource=$APP"

token_post "T7-refresh-garbage" \
  -- -d "grant_type=refresh_token" -d "refresh_token=garbage-token" -d "client_id=$CID_A"

token_post "T8-basic-refresh-garbage" \
  -u "$CID_B:$SECRET_B" \
  -- -d "grant_type=refresh_token" -d "refresh_token=garbage-token" -d "client_id=$CID_B"

token_post "T9-client-credentials" \
  -u "$CID_B:$SECRET_B" \
  -- -d "grant_type=client_credentials" -d "client_id=$CID_B" -d "resource=$APP"

echo "=== done ==="