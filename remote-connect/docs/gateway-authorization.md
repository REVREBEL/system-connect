# Gateway OAuth and per-route authorization (SYS-13)

- **Status:** implemented for the standalone MCP gateway (`src/worker/`).
- **Depends on:** [SYS-12](https://linear.app/revrebel/issue/SYS-12/build-standalone-configurable-cloudflare-mcp-gateway-with-http-and) (gateway skeleton) and the authorization contract selected in [SYS-11](https://linear.app/revrebel/issue/SYS-11/validate-cloudflare-oauth-for-a-reusable-multi-mcp-gateway-and-gemini) (`docs/managed-oauth-validation.md`).
- **Authorization server:** Cloudflare Access Managed OAuth. The gateway implements no OAuth server of its own; it validates at the trusted boundary and enforces per-route policy.

## 1. Model

Every registered route (`/linear-mcp`, `/figma`, `/remote-connect`, …) maps a public
path to an upstream MCP server or the gateway's builtin server. Upstreams never
implement OAuth: they inherit the gateway's authorization.

Request flow for a route request:

1. **Discovery (public).** RFC 9728 protected-resource metadata (root and
   per-route, standard and Cloudflare-namespaced paths) and RFC 8414
   authorization-server metadata are served without authentication. Metadata
   is only advertised for configured routes.
2. **Challenge.** A route request without a valid credential gets the
   Access-shaped `401` with `WWW-Authenticate: Bearer realm="OAuth",
   error="invalid_token", …, resource_metadata="…"` pointing at the route's
   protected-resource metadata.
3. **Assertion validation.** The request must carry `Cf-Access-Jwt-Assertion`
   — the signed JWT Cloudflare Access forwards to the origin. The gateway
   validates it itself (defense in depth, independent of any edge config):
   RS256 signature against the team JWKS (cached, refreshed on unknown `kid`
   so key rotation is picked up), `iss` = the configured team issuer, `aud`
   = **this route's** Access application audience, `exp`/`nbf` with bounded
   skew, and principal extraction (`email`, `sub`). Opaque external OAuth
   access tokens (`oauth:…`, what Managed OAuth issues to MCP clients) are
   never treated as JWTs and are rejected.
4. **Route policy.** The principal must match the route's
   `allowedPrincipals` (exact emails or `@domain`). Deny by default: an empty
   or missing allowlist denies everyone; a route that fails config validation
   denies everyone.
5. **Origin check.** A present `Origin` header is validated against the
   allowlist (`GATEWAY_ALLOWED_ORIGINS`, default: same origin) per the MCP
   Streamable HTTP DNS-rebinding protection; a mismatch is 403. This runs
   before any dispatch — builtin and proxy alike. Allowed Origins are
   forwarded so the upstream can enforce its own check too.
6. **Proxy / builtin.** Traffic is proxied to the route's upstream with an
   allowlisted header set (see §4), or served by the gateway's own MCP server
   when the route's upstream is `builtin`. Upstream sessions are bound to the
   verified principal, route and upstream (see §4.1).

Per-route audience binding is what makes cross-route reuse impossible: a token
issued for `/figma`'s Access application carries a different `aud` and is
rejected at `/linear-mcp` (and vice versa), even inside the same team.

## 2. Configuration

All configuration is environment variables (wrangler `[vars]` / secrets). No
OAuth code changes are needed to add a route.

| Variable | Required | Meaning |
| --- | --- | --- |
| `ACCESS_TEAM_DOMAIN` | yes* | Access team domain, e.g. `revrebel.cloudflareaccess.com`. Issuer becomes `https://<team>`, JWKS `https://<team>/cdn-cgi/access/certs`. |
| `ACCESS_ISSUER_URL` | *alt | Full issuer override. |
| `ACCESS_JWKS_URL` | no | JWKS endpoint override. Must be https, or http on a loopback host (local dev/tests); a plaintext remote endpoint would permit signing-key substitution and is rejected. |
| `GATEWAY_ROUTES_JSON` | yes | JSON array of route policies (below). Each route binds its own Access application `aud`; reused audiences are rejected. |
| `PUBLIC_BASE_URL` | no | Absolute base URL for metadata `resource` identifiers and 401 `resource_metadata` URLs; defaults to the request origin. |
| `GATEWAY_ALLOWED_ORIGINS` | no | Comma-separated origin allowlist for the Streamable HTTP Origin check (no paths). Unset means "same origin as the request". |
| `GATEWAY_ALLOW_MEMORY_SESSIONS` | no | Set `true` to explicitly opt into the single-isolate memory session store (dev/tests only). Without it and without the `SESSION_REGISTRY` Durable Object binding, session operations fail closed (503). |
| `GATEWAY_CLOCK_SKEW_SECONDS` | no | `exp`/`nbf` tolerance, 0–600, default 30. |
| `MAX_CONNECTIONS`, `DEFAULT_PROTOCOL_VERSION`, `ENABLE_SSE` | no | Builtin-server options carried over from SYS-12. |

\* one of `ACCESS_TEAM_DOMAIN` / `ACCESS_ISSUER_URL` is required.

### Route object

```jsonc
{
  // Public path; normalized (trailing slash ignored). Required, unique.
  "path": "/linear-mcp",

  // Access application audience this route is bound to. Required, and must
  // be unique across routes: config rejects a reused audience, because
  // sharing one Access application between two routes would make tokens
  // issued for one route valid on the other.
  "aud": "5c870ab6…4a7",

  // "builtin" (gateway's own MCP server) or an upstream endpoint.
  // Upstream must be https, except loopback hosts (local dev/tests).
  "upstream": "https://linear-mcp.example.workers.dev/mcp",

  // Principal allowlist: exact emails or "@domain" rules. Required,
  // non-empty — a route without any allowed principal denies everyone.
  "allowedPrincipals": ["gary@revrebel.io", "@revrebel.io"],

  // Optional tool policy, proxy routes only (rejected on builtin routes).
  // Patterns: "*", "prefix_*", exact name. deniedTools wins over
  // allowedTools; neither set = all tools allowed. tools/list responses are
  // filtered when either list is configured (plain-JSON upstream answers).
  "allowedTools": ["*"],
  "deniedTools": ["delete_*"],

  // Inject X-System-Connect-Principal / X-System-Connect-Route on the
  // upstream request. Default false; only for upstreams that are not
  // publicly reachable.
  "forwardIdentity": false,

  // Disabled routes answer 403 without evaluating credentials. Default true.
  "enabled": true
}
```

`upstream` may also be an object to inject an upstream bearer credential from
a provisioned secret:

```jsonc
{
  "path": "/remote-connect",
  "aud": "…",
  "upstream": { "url": "https://remote.example.com/mcp", "authEnv": "REMOTE_UPSTREAM_SECRET" },
  "allowedPrincipals": ["@revrebel.io"]
}
```

The secret is read from Worker env/secrets (`wrangler secret put
REMOTE_UPSTREAM_SECRET`). It is **only** ever taken from provisioning — never
from the client request. If the variable is missing the request is denied
(502) rather than forwarded unauthenticated.

### Per-route Access application

Each route needs its own Cloudflare Access application (type `mcp`) so
audiences are distinct and revocation is per-route:

1. Create the Access application for the route's public hostname/path.
2. Enable `oauth_configuration` with DCR and the client redirect URIs you
   need (§5), `access_token_lifetime` 5–15m, `session_duration` 1–2 weeks.
3. Add an allow policy for the identities permitted on the route (this is the
   first enforcement layer; `allowedPrincipals` in the gateway is the second).
4. Put the application's `aud` into the route's `GATEWAY_ROUTES_JSON` entry.

## 3. Metadata endpoints (public)

| Path | Content |
| --- | --- |
| `/.well-known/oauth-protected-resource` | base resource (`resource`, `authorization_servers: [<issuer>]`) |
| `/.well-known/oauth-protected-resource/<route>` | same, `resource` includes the route path |
| `/.well-known/cloudflare-access-protected-resource[/<route>]` | Cloudflare-namespaced equivalents (what Access itself serves; kept so clients following the 401 `resource_metadata` URL work unchanged) |
| `/.well-known/oauth-authorization-server` | RFC 8414 metadata for the Managed OAuth tenant (authorization/token/registration/device/revocation endpoints, grants, `client_secret_basic|client_secret_post|none`, PKCE `S256`) |

Route-scoped metadata is served only for configured routes; an unknown path
404s instead of advertising a resource the gateway will not honor.

## 4. Header forwarding policy

Forwarded to the upstream (the complete allowlist):
`content-type`, `accept`, `accept-language`, `mcp-protocol-version`,
`mcp-method`, `mcp-session-id` (enforced first, see §4.1), `last-event-id`,
`origin` (validated first, see §1 step 5).

Dropped unconditionally: `authorization`, `cookie`, `cf-access-*`,
`x-forwarded-*`, and everything not on the allowlist. The client's bearer
token and the Access assertion never reach any upstream — including
arbitrary local ones. Added only on explicit opt-in: the identity headers
(`forwardIdentity`) and the provisioned upstream secret (`authEnv`).

Response handling strips hop-by-hop headers; `tools/call` for tools outside
the route policy is rejected with an in-band JSON-RPC error (`-32001`) before
the upstream is touched, and `tools/list` responses are filtered to the route
policy in every response format Streamable HTTP allows (plain JSON and SSE);
a policy-bearing response in any other format fails closed (502) instead of
advertising denied tools.

### 4.1 Session binding

SYS-13 requires sessions bound to the verified principal, route and
machine/upstream — per-request JWT validation alone is not enough, because a
replayed `Mcp-Session-Id` against a shared upstream credential would otherwise
ride someone else's session. The gateway therefore:

- Captures every `Mcp-Session-Id` the upstream issues during an authenticated
  `initialize` and binds it to the principal's stable subject key (`sub`, or
  an `email:`-namespaced derivation for email-only assertions so distinct
  identities never collapse into a shared empty subject), the route path, and
  the route's upstream URL.
- Enforces the binding on POST, GET (SSE/resume via `Last-Event-ID`) and
  DELETE: an id bound to another principal or a different upstream is 403;
  an unknown id is 404 (fail closed in both cases). A `Last-Event-ID`
  without a bound session is refused outright (400) — resumable streams
  require an authenticated, bound session. A fresh `initialize` whose issued
  id collides with another principal's binding is refused (403).
- Releases the binding when the client successfully DELETEs the session.
- Strips `Mcp-Session-Id` from any non-`initialize` response, so only a
  fresh initialize can introduce a session.
- Applies the tool policy to resumed GET streams as well as original POSTs:
  discovery answers are filtered incrementally as they stream (valid
  streaming semantics, including MCP 2025-11-25 empty-data priming frames,
  are preserved), so a replayed `tools/list` cannot re-advertise denied
  tools.

**Storage authority.** Workers do not guarantee isolate continuity, so the
production binding authority is a Durable Object (`SessionRegistryDO`, bound
as `SESSION_REGISTRY`): shared across isolates, single-threaded (atomic
ownership), storage-backed with a 24h TTL that is applied inside both
`bind` and `lookup` (an abandoned expired binding never blocks a valid
re-initialization). The binding is declared per environment in
`wrangler.toml` — named environments do not inherit top-level bindings.

There is no silent fallback: without the `SESSION_REGISTRY` binding, session
operations fail closed (503) unless `GATEWAY_ALLOW_MEMORY_SESSIONS=true`
explicitly opts into the single-isolate memory store (local development and
tests only; a session created on one isolate is unknown to another and fails
closed, 404, rather than open). Any deployment expecting session/resume
traffic must bind the Durable Object.

**SSE handling.** The stream filter normalizes CRLF, CR and LF across chunk
boundaries (a `\r` at a chunk edge is held until the next chunk resolves
whether it began a CRLF pair), filters JSON-RPC tool lists incrementally,
and fails closed (terminates the stream) on malformed non-empty `data:`
payloads. Empty-data priming frames, comment lines and `id:` lines pass
through untouched in both the buffered POST path and the streamed GET path.

## 5. Client registration runbook

### Gemini Enterprise (manual confidential client)

Managed OAuth has no static-client API (SYS-11 §5.1); the documented
mitigation is a one-time DCR registration whose credentials are handed to the
admin once:

1. Register:
   `POST https://<team-domain>/cdn-cgi/access/oauth/registration` with
   `token_endpoint_auth_method: "client_secret_post"`,
   `redirect_uris: ["https://vertexaisearch.cloud.google.com/oauth-redirect"]`,
   `grant_types: ["authorization_code", "refresh_token"]`,
   `application_type: "web"`.
2. Store `client_id`/`client_secret` in the operator's secret manager (one
   time; no rotation API — re-register to rotate, §6).
3. Gemini console, per route: Server URL `https://<gateway>/mcp` (the route
   path); Authorization URL `https://<team-domain>/cdn-cgi/access/oauth/authorization`;
   **Authorization URL Parameters `&resource=https://<gateway><route-path>`**
   (Gemini does not send RFC 8707 `resource` natively; the token endpoint
   does not require it, so injection at authorization is sufficient and binds
   the grant to this route's audience); Token URL
   `https://<team-domain>/cdn-cgi/access/oauth/token`; Scopes `offline_access`;
   PKCE: either (optional for confidential clients); **HTTP Basic: unchecked**
   (matches the `client_secret_post` registration — the registered method is
   mandatory).

### ChatGPT (discovery / DCR)

No manual registration. ChatGPT follows the standard path: 401 challenge →
`resource_metadata` → protected-resource metadata → authorization-server
metadata → dynamic client registration against the team's registration
endpoint → authorization with `resource` + PKCE S256 (public client). The
Access application's `allowed_uris` must include
`https://chatgpt.com/connector_platform_oauth_redirect` and/or
`https://chatgpt.com/connector/oauth/*`. CIMD is not supported by Managed
OAuth; ChatGPT falls back to DCR.

### Callback/redirect registration

All client redirect URIs must appear in the Access application's
`oauth_configuration.dynamic_client_registration.allowed_uris` (HTTPS paths
may wildcard with `/*`; custom schemes exact-match). A disallowed URI fails
at registration with `invalid_redirect_uri`.

## 6. Rotation, revocation, policy changes

- **JWKS rotation:** automatic. The gateway caches JWKS for 5 minutes and
  refreshes on an unknown `kid`, so Cloudflare key rollover is picked up
  without redeployment. Forced refreshes are deduplicated, rate-limited
  (30 s) and time-boxed (5 s) so random `kid`s cannot trigger a fetch storm.
  Tokens signed by retired keys stop validating as soon as their `exp` passes.
- **Client credential rotation:** Managed OAuth has no RFC 7592 client
  management. Rotation = re-register a client (§5), update the secret store,
  reconfigure the client console, then abandon the old registration (tokens
  are audience-bound to the single Access application, so the blast radius of
  an old secret is one route).
- **Revocation:** per route, two layers. (a) Remove/revoke the user's access
  in the Access application policy — refresh is re-evaluated against policy,
  so sessions end at the next refresh; (b) RFC 7009 revocation at
  `https://<team-domain>/cdn-cgi/access/oauth/revoke` for a specific token.
  Revoking the Access application rejects every token issued for that route
  immediately (unknown `aud` at the edge; the gateway's `aud` check is the
  second layer).
- **Policy changes:** edit `GATEWAY_ROUTES_JSON` (principals, tool policy,
  `enabled: false` for an immediate route kill) and redeploy the Worker.
  Changes take effect on the next request; there is no session state to
  migrate (the gateway is stateless per route).

## 7. Adding a new MCP (checklist)

1. Stand up the upstream MCP (any Streamable HTTP server; it must not
   implement OAuth — the gateway does that).
2. Create its Access application, enable Managed OAuth with the needed
   client redirects, add its allow policies, note its `aud`.
3. Add a `GATEWAY_ROUTES_JSON` entry (path, `aud`, upstream, principals,
   optional tool policy).
4. Redeploy. No OAuth code changes.

## 8. Tests

- `test/test-gateway-config.js` — env contract, deny-by-default validation,
  duplicate-audience rejection, origin allowlist parsing, path normalization,
  route matching.
- `test/test-gateway-jwt.js` — real RS256 assertions: valid, missing, opaque
  external tokens, `alg` confusion, forged signatures, wrong issuer/audience,
  expired/not-yet-valid, JWKS rotation and cache expiry, fail-closed fetch,
  expired-cache-never-served-after-failed-refresh, refresh throttling during
  an outage.
- `test/test-gateway-policy.js` — principal and tool policy semantics.
- `test/test-gateway-metadata.js` — metadata endpoints (pinned field-for-field
  against the live Cloudflare captures in
  `test/sys11-oauth-validation/traces/`), 401 challenge shape,
  unconfigured/disabled/unknown-route behavior (real Worker fetch).
- `test/test-gateway-proxy.js` — end-to-end against a real local upstream:
  header allowlist (no credential leaks), Origin validation (including
  before builtin dispatch), wrong-route/expired/foreign principal rejection,
  tool allowlist enforcement, tools/list filtering over JSON and SSE with
  fail-closed garbage handling and preserved priming frames, filtered
  resumed-GET replays, unbound-resume refusal, session binding across
  principals/routes/methods including replay, resume and termination,
  sessions surviving across Worker instances through the durable store,
  identity and secret injection, upstream failure denial (real Worker fetch).
- `test/test-gateway-sessions.js` — the Durable Object authority and remote
  store: bind/lookup/conflict/release contract, TTL expiry, and separate
  instance semantics (shared DO resolves cross-instance; independent memory
  stores fail closed — the dev fallback contract).

Controlled Gemini Enterprise / ChatGPT validation against live tenants is
operator work; the protocol-level behavior those clients depend on is proven
in SYS-11 (`docs/managed-oauth-validation.md` §6–§7) and pinned here.

## 9. Known gaps / follow-ups

- The session-binding Durable Object is a single named instance
  (`gateway-sessions`); at very large scale, shard by team/account if DO
  hot-partition limits ever appear. The in-memory fallback remains
  single-isolate by contract (fail-closed across isolates) — dev/tests only.
- Managed OAuth is an open beta (SYS-11 §8.2): re-verify the
  `oauth_configuration` shape on account/plan changes.
- The Gemini tool-discovery sign-in loop (SYS-11 §8.1) is a Google-side
  anomaly; retry with a warmed Access session if it recurs.
- `src/remote-device/system-connect-integration.ts` is a recovery shim
  re-exporting `desktop-commander-integration.ts` after the original module
  was lost from the repository; replace it if the owner recovers the
  original source.