# Cloudflare Access Managed OAuth validation for Gemini Enterprise / ChatGPT (SYS-11)

- **Date:** 2026-12-26
- **Issue:** [SYS-11](https://linear.app/revrebel/issue/SYS-11/validate-cloudflare-managed-oauth-compatibility-with-gemini-enterprise) / [REVREBEL/system-connect#11](https://github.com/REVREBEL/system-connect/issues/11)
- **Status:** Decision made — native Managed OAuth selected, with configuration contract (below). One Google-side anomaly under follow-up (tool-discovery loop, §8).
- **Method:** isolated throwaway Access MCP test application + live protocol probes + real completed authorizations (operator-approved). All probes reproducible from the scripts in `test/sys11-oauth-validation/`.

## 1. Decision

**Use Cloudflare Access Managed OAuth as the authorization server for the public Remote Connect MCP endpoint.** Do not build a custom authorization server.

Gemini Enterprise's manually-configured confidential client **can** be served directly by Managed OAuth, provided the provisioning contract in §6 is followed. ChatGPT's connector model is compatible out of the box. The fallback adapter (§7) is documented but not needed on current evidence.

Why not a custom adapter: Managed OAuth natively provides everything the clients require — discovery, confidential client auth (both methods), refresh tokens, RFC 8707 audience binding, PKCE, device grant, revocation — and it keeps user authentication, policy enforcement, and audit in Cloudflare Access. A Workers-based authorization server would duplicate all of that and add a secret-bearing component to maintain.

## 2. Test environment (exact configuration)

Temporary, isolated, removed after validation (§9). No production endpoint was exposed.

| Item | Value |
| --- | --- |
| Origin | Worker `sys11-mcp-probe` on `https://sys11-mcp-probe.revrebel.workers.dev` (minimal StreamableHTTP MCP: `initialize`, `tools/list`, `tools/call` echo, `ping`; `/whoami` echoes Access identity) |
| Access app | `SYS-11 Managed OAuth Probe (temporary)`, id `f06681ff-47d0-48d0-95d9-17145d24c1f0`, **type `mcp`** |
| Destination | public: `sys11-mcp-probe.revrebel.workers.dev` |
| Policy | allow `gary@revrebel.io` (email rule) — only identity that could ever obtain tokens |
| IdP | One-Time PIN (account's only IdP) |
| `oauth_configuration` | `enabled: true`; `dynamic_client_registration: { enabled: true, allow_any_on_localhost: true, allow_any_on_loopback: true, allowed_uris: ["https://vertexaisearch.cloud.google.com/oauth-redirect", "https://chatgpt.com/connector_platform_oauth_redirect", "https://chatgpt.com/connector/oauth/*"] }`; `grant: { access_token_lifetime: "5m", session_duration: "336h" }`; `device_authorization: { enabled: true }` |

Team domain: `revrebel.cloudflareaccess.com`. App `aud`: `5c870ab6…4a7`.

## 3. Discovery findings

All observed live (traces `p1`–`p6`):

1. **Unauthenticated request → `401`** with
   `WWW-Authenticate: Bearer realm="OAuth", error="invalid_token", error_description="Missing or invalid access token", resource_metadata="https://<app-domain>/.well-known/cloudflare-access-protected-resource/"`
   (Cloudflare-namespaced metadata URL; path-scoped variant `…/cloudflare-access-protected-resource/mcp` on `/mcp` requests).
2. **RFC 9728 protected resource metadata** served at the standard path:
   - `/.well-known/oauth-protected-resource` → `{"resource":"https://sys11-mcp-probe.revrebel.workers.dev","authorization_servers":["https://revrebel.cloudflareaccess.com"]}`
   - `/.well-known/oauth-protected-resource/mcp` (path-scoped) → `resource` includes the `/mcp` path.
3. **RFC 8414 authorization server metadata** served on both app domain and team domain (`/.well-known/oauth-authorization-server`):
   - `issuer: https://revrebel.cloudflareaccess.com`
   - `authorization_endpoint /cdn-cgi/access/oauth/authorization`, `token_endpoint /cdn-cgi/access/oauth/token`
   - `registration_endpoint /cdn-cgi/access/oauth/registration` (RFC 7591)
   - `device_authorization_endpoint /cdn-cgi/access/oauth/device_authorization`, `revocation_endpoint /cdn-cgi/access/oauth/revoke`
   - `grant_types_supported: [authorization_code, refresh_token, urn:ietf:params:oauth:grant-type:device_code]`
   - `token_endpoint_auth_methods_supported: [client_secret_basic, client_secret_post, none]`
   - `code_challenge_methods_supported: [S256]`
   - No `scopes_supported` (scopes are effectively ignored; see §5.4).

## 4. RFC 8707 (resource indicators) — answered

Evidence: traces `endpoint-probes.log` (H1–H6), `exchange-probes.log` (X1–X3), `refresh-probes.log` (P1–P4), `pkce-probes.log` (P-L1).

| Question | Answer (live evidence) |
| --- | --- |
| Is `resource` required at the **authorization** endpoint? | **Yes.** Missing → `400 invalid_target "No resource parameter found"` (H2). |
| Is `resource` validated? | **Yes, against Access apps.** Unknown value → `400 invalid_target "No Access application found for oauth resource"` (H3). Path-scoped (`…/mcp`) and trailing-slash variants both resolve to the app (P-R1/P-R4). Literal (unencoded) values parse fine (P-L1). |
| Is `resource` required at **token exchange** (authorization_code)? | **No.** Real captured code exchanged *without* `resource` → `200` with tokens bound to the authorization-time resource (X1). This is the Gemini-critical result: Gemini does not send `resource` at the token endpoint. |
| Is `resource` required/honored at **refresh**? | Parameter is **optional and ignored**; the grant's original audience is always used. Refresh with a *different* app's resource still returned tokens for the original resource (P1) — clients cannot escalate audience via refresh. Refresh without `resource` → `200` (P2). |
| Token response shape | `access_token` (opaque `oauth:…`), `token_type: bearer`, `expires_in: 300` (config-driven), `refresh_token`, `resource` (echoed, **normalized with trailing slash**), `scope: ""`. |
| Code single-use | Yes — reuse → `400 invalid_grant "Authorization code already used"` (X3). |

**Audience isolation holds end-to-end:** a token issued for the probe app is rejected at a different Access app in the same account (`be-admin.urbancowboy.com` → 302 to login, not authorized) (P6), and `/mcp` + `/whoami` accept the token with `Cf-Access-Jwt-Assertion` forwarded to the origin (P5/P7).

## 5. Confidential client registration — answered

Evidence: traces `dcr-*.redacted.json` (A–G), `endpoint-probes.log` (T1–T9), `refresh-probes.log` (P3).

### 5.1 What Managed OAuth supports

- **Dynamic client registration (RFC 7591) only.** There is **no API to create a static/manual client** for self-hosted or MCP-type Access apps, and **no RFC 7592 client management** (GET/PUT on `registration_client_uri` → 404). Credential rotation therefore means re-registering and re-configuring the client.
- DCR issues **confidential clients** with `token_endpoint_auth_method: client_secret_basic` **or** `client_secret_post` (probes B, C), plus public clients (`none`, probes A, F).
- `allowed_uris` is enforced: Gemini's official redirect `https://vertexaisearch.cloud.google.com/oauth-redirect` was accepted into `allowed_uris` and a confidential client bound to it was issued (probe D). Disallowed URI → `400 invalid_redirect_uri "redirect_uri is not allowed by the account configuration"` (E).
- `private_key_jwt` → `400 invalid_client_metadata` (only `client_secret_basic|client_secret_post|none` accepted) (G). URL-style (CIMD) `client_id` rejected at the authorization endpoint.
- Redirect URIs: HTTPS paths may wildcard (`/*`); custom schemes exact-match; localhost/loopback clients allowed when toggled on.

### 5.2 Client authentication is strictly enforced at the token endpoint

- `client_secret_basic`, wrong secret → `401 invalid_client "Client authentication failed: invalid client_secret"` (T3).
- `client_secret_basic`, correct secret → proceeds to grant validation (T4).
- `client_secret_post`, correct secret → proceeds (T5); missing secret → `401 "client requires POST body authentication"` (T6).
- **The registered method is mandatory**: a `client_secret_basic` client authenticating via POST body → `401 "client requires Basic authentication"` (P3). Gemini's "Use HTTP Basic Authentication" checkbox must match the registered method.

### 5.3 Grants and tokens

- `authorization_code` ✓ (X1), `refresh_token` ✓ (P1–P4), device grant ✓ (real tokens captured), `client_credentials` → `400 unsupported_grant_type` (T9) — consistent with Gemini's documented rejection of secretless/client-credentials-only flows.
- **Refresh tokens are issued on every grant** (device flow and authorization-code flow), lifetime = `grant.session_duration` (336h in test). Policies are re-evaluated at refresh (Cloudflare-documented).
- **Rotation semantics:** first refresh rotates the RT; the immediately-previous RT remains usable briefly and returns the *same* current token pair (idempotent within the window); revoking the current RT terminates the whole chain (`400 invalid_grant "Grant not found"` for both old and new) (P1/P2/P4 hash comparison, P8/P9).
- **Revocation endpoint works** (RFC 7009 shape; requires `client_id`; garbage → `invalid_grant "Invalid access token"`).

### 5.4 Scopes

`scope` is accepted and ignored: `scope=offline_access` passes at authorization and device endpoints; token responses carry `scope: ""`. Refresh-token issuance does not depend on scopes (issued with and without `offline_access`).

### 5.5 PKCE

- **Public clients: PKCE S256 required.** Without `code_challenge` → redirect back with `error=invalid_request&error_description=code_challenge is required for public clients` (P-K1). (Initial 302-only observations were corrected in `pkce-probes.log` — always inspect `Location`, not just status.)
- **Confidential clients: PKCE optional** — accepted with or without (P-K2/P-K3). Gemini's checkbox is therefore free to choose.
- AS advertises `code_challenge_methods_supported: ["S256"]` (what MCP-spec clients verify before proceeding).

## 6. Gemini Enterprise — requirements and compatibility

Google-documented requirements ([custom MCP server](https://docs.cloud.google.com/gemini-enterprise/client/team/admin/custom-mcp-server)) mapped to live evidence:

| # | Gemini requirement | Managed OAuth | Evidence |
| --- | --- | --- | --- |
| 1 | Manual confidential client (admin enters client_id + secret; no DCR on Google's side; secretless PKCE-only unsupported) | ⚠️→✓ No static-client API; **mitigation:** one-time DCR registration of a `client_secret_post` client bound to Gemini's redirect, credentials handed to the admin once (probe D). This is genuine credential issuance + enforcement, not a proxy workaround. | §5.1, §5.2 |
| 2 | Fixed redirect `https://vertexaisearch.cloud.google.com/oauth-redirect` | ✓ allowlisted; client bound to it issued; authorization endpoint accepts it | probes D, H4 |
| 3 | Authorization URL: `https://`, no query/fragment; Gemini appends standard params | ✓ endpoints are clean URLs | §3 |
| 4 | `resource` parameter (RFC 8707) — Gemini does **not** send it natively | ⚠️→✓ **mitigation:** inject via Google's documented "Authorization URL Parameters" field: `&resource=https://<mcp-endpoint>`. Token endpoint does not require it (X1), so injection at authorization is sufficient. Literal or encoded values both parse (P-L1). | §4, P-R1 |
| 5 | Token URL | ✓ | §3 |
| 6 | **IdP must return a refresh token** (Google's Verify gate) | ✓ refresh tokens issued on authorization-code flow | X1; Google Verify passed (§8.1) |
| 7 | PKCE optional checkbox | ✓ optional for confidential clients | P-K2/P-K3 |
| 8 | HTTP Basic checkbox (client_secret_basic) or body (post) | ✓ both; must match registered method | §5.2 |
| 9 | Scopes (e.g. `offline_access`) | ✓ accepted/ignored | §5.4 |
| 10 | Public HTTPS endpoint + public IdP | ✓ | environment |

**Verdict: compatible**, with the provisioning contract below. The two ⚠️ items are handled by documented vendor features (Google's URL-parameters field; Cloudflare's DCR), not by a parameter-injecting proxy — the issue's constraint is respected: the confidential client is really issued by and enforced against Managed OAuth (T3–T6/P3 prove real auth enforcement).

### Provisioning contract (for SYS-13)

1. `POST {team-domain}/cdn-cgi/access/oauth/registration` with `token_endpoint_auth_method: client_secret_post`, `redirect_uris: ["https://vertexaisearch.cloud.google.com/oauth-redirect"]`, `grant_types: ["authorization_code","refresh_token"]`, `application_type: "web"`. Store client_id/secret in the operator's secret manager (one-time; no rotation API — re-register to rotate).
2. App `allowed_uris` must include Gemini's redirect; `grant.session_duration` sets re-auth cadence (recommend 1–2 weeks); `access_token_lifetime` 5–15m.
3. Gemini console config: Server URL `https://<mcp-endpoint>/mcp`; Authorization URL `{team-domain}/cdn-cgi/access/oauth/authorization`; **Authorization URL Parameters `&resource=https://<mcp-endpoint>`** (match the app's protected-resource identifier; path-scoped values also resolve); Token URL `{team-domain}/cdn-cgi/access/oauth/token`; Scopes `offline_access`; PKCE checkbox: either (recommended on for production shape); **HTTP Basic: unchecked** (matches post-registered client).
4. Origin must accept `Cf-Access-Jwt-Assertion` (no OAuth parsing needed — tokens are opaque and resolved by Access).

## 7. ChatGPT — requirements and compatibility

OpenAI-documented requirements ([plugins/build/auth](https://developers.openai.com/plugins/build/auth)) mapped to evidence:

| # | ChatGPT requirement | Managed OAuth | Evidence |
| --- | --- | --- | --- |
| 1 | RFC 9728 PRM (root + path-scoped) and/or `WWW-Authenticate` on 401 | ✓ all three served | §3, P-R2 |
| 2 | PRM `resource` = canonical HTTPS identifier, sent back as OAuth `resource` param | ✓ AS requires it; ChatGPT sends it → compatible | §4 |
| 3 | AS metadata: `issuer`, endpoints, `code_challenge_methods_supported` S256 | ✓ | §3 |
| 4 | Client identification: CIMD preferred, **DCR fallback**, manual last | ⚠️ CIMD unsupported (URL client_id rejected); **DCR supported** → ChatGPT uses its DCR path | G, probe F |
| 5 | Redirects: `https://chatgpt.com/connector_platform_oauth_redirect` or `…/connector/oauth/{callback_id}` | ✓ both allowlisted (stable + wildcard) | probe F |
| 6 | `authorization_response_iss_parameter_supported` / issuer identification | Not advertised → ChatGPT uses callback-ID-specific redirect → allowed | §3, F |
| 7 | PKCE S256 (public client) | ✓ required and enforced for public clients | P-K1 |
| 8 | Registered client + secret kept valid while connection in use | n/a (public client, no secret); DCR clients persist; no expiry API | §5.3 |

**Verdict: compatible** via ChatGPT's DCR path. Protocol-level evidence is complete (discovery, DCR, authz with resource+PKCE, exchange, refresh). A live connector test through an actual ChatGPT account was not performed in this pass (operator-time permitting; optional).

**AGY (Antigravity, local stdio):** out of scope for this decision per the issue; noted that Managed OAuth's **device authorization grant (RFC 8628)** is enabled and works (real tokens captured), which is the natural fit for CLI-style clients in SYS-15's per-machine deployment.

## 8. Residual issues and follow-ups

### 8.1 Gemini tool-discovery sign-in loop (Google-side anomaly) — open

After the connector was created (Verify passed), the console's "Test MCP access → Sign in" looped. Browser-history evidence (operator-provided) shows:

1. A login-page URL carrying `state=otp_expired` with a fresh `oauth_session_nonce` meta JWT (iat 2026-12-26T16:55:39Z) — the modal's popup landed on an **expired OTP challenge** rather than reusing the operator's valid Access session.
2. A callback to `https://vertexaisearch.cloud.google.com/oauth-redirect?error=access_denied&error_description=no+eligible+Workfront+instance+for+this+user` — **an error generated by Google's own handler referencing an unrelated product (Workfront)**. Nothing in our stack can emit this.
3. The successful Verify callback's authorization code was **consumed by Google** (our replay attempt → `invalid_grant "Authorization code already used"`), proving Google completed the token exchange during Verify.

Every server-side behavior in the loop path was independently proven correct: 401 challenge shape, full MCP handshake with valid token (initialize → 200 + session; initialized → 202; tools/list → 200), refresh without `resource` (200), expired-token 401 (`invalid_token`). **Conclusion: the loop is a Google-side session/routing anomaly, not a Managed OAuth defect.**

Operator confirmed (2026-12-26) the Workspace has **no Workfront integration**, so the collision hypothesis is weakened; the anomaly remains Google-side regardless (only Google's handler can emit that error). Follow-up if it recurs in production validation: escalate to Google Cloud support with the `access_denied … Workfront` callback evidence and the `state=otp_expired` login entry; retry with a warmed Access session (visit the app URL, then immediately use the modal). This does not block the SYS-13 decision: the Verify gate — Google's own end-to-end check including refresh-token issuance — passed.

### 8.2 Beta status

Managed OAuth is an **open beta** feature (Cloudflare docs, 2026). Pin the `oauth_configuration` shape in code and re-verify on account/plan changes.

### 8.3 No client rotation API

DCR-issued credentials cannot be rotated or deleted via API (no RFC 7592). Rotation = re-register + reconfigure. Blast radius is limited (tokens are audience-bound to the single app; the client secret alone grants nothing without a matching Access-authorized flow), but document the re-registration runbook in SYS-13.

## 9. Cleanup record

Removed after validation (see commit/PR for SYS-11):

- Access app `f06681ff-47d0-48d0-95d9-17145d24c1f0` (and its policy)
- Worker `sys11-mcp-probe` (+ workers.dev subdomain enablement)
- DCR clients A–G (team-domain registrations; harmless once the app is gone — tokens are app-audience-bound — but listed for completeness)
- Gemini console connector created during validation (operator)
- Local capture listener (stopped); raw credentials/tokens were kept only in an untracked scratch dir outside the repo and are discarded

## 10. Reproduction / trace index

Scripts (this repo, `test/sys11-oauth-validation/`):

| Script | Purpose |
| --- | --- |
| `probe-worker.js` | Origin Worker source (⚠️ do-not-deploy test scaffolding) |
| `dcr-probes.sh` | DCR issuance battery (A–G) |
| `endpoint-probes.sh` | Authorization/token endpoint semantics (H1–H6, T1–T9) |
| `exchange-probe.sh` | Real-code exchange with/without `resource` (X1–X3) |
| `refresh-probes.sh` | Refresh + audience isolation + revocation (P1–P9) |
| `pkce-probes.sh` | PKCE requirement probes (P-K1–P-K3, P-L1) |
| `resource-variants-probes.sh` | Resource-identifier variants + 401 challenge shape (P-R1–P-R4) |
| `poll-device.sh` / `poll-device-a.sh` | Device-flow token capture |
| `capture-listener.mjs` | localhost authorization-code capture |

Redacted transcripts: `test/sys11-oauth-validation/traces/` — discovery metadata JSON (`p1`–`p6`; `p2-as-metadata-404.txt` is a negative capture from before app propagation), redacted DCR results (`dcr-*.redacted.json`), and probe logs (`endpoint-probes.log`, `exchange-probes.log`, `refresh-probes.log`, `pkce-probes.log`, `resource-variants-probes.log`, `mcp-handshake-probes.log`). Token/code material is never recorded, not even prefixes; signed login `meta` JWTs and NEL report tokens are redacted. Raw secret-bearing responses were only ever written to an untracked scratch directory outside the repo and are discarded.