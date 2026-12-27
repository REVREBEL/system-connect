/**
 * Shared types for the System Connect MCP gateway authorization layer (SYS-13).
 *
 * The gateway implements the authorization contract selected in SYS-11
 * (docs/managed-oauth-validation.md): Cloudflare Access Managed OAuth is the
 * authorization server, and the gateway validates the signed
 * `Cf-Access-Jwt-Assertion` at the trusted boundary. Opaque external OAuth
 * access tokens are never treated as JWTs.
 */

/** Where a route sends authenticated MCP traffic. */
export interface RouteUpstream {
  /**
   * `builtin` serves the gateway's own MCP server (no upstream);
   * `proxy` forwards to `url`, an upstream MCP server that does not
   * implement OAuth itself.
   */
  kind: 'builtin' | 'proxy';
  /** Full upstream endpoint URL (required for `proxy`). */
  url?: string;
  /**
   * Name of a Worker secret/env variable holding an upstream bearer
   * credential. Injected as `Authorization: Bearer <secret>` only when the
   * route opts in and the variable is provisioned; the request is denied
   * (502) when it is missing. Never derived from the client request.
   */
  authEnv?: string;
}

/** Per-route authorization policy. Deny by default: an invalid route denies. */
export interface RoutePolicy {
  /** Normalized route path, e.g. `/linear-mcp` (no trailing slash). */
  path: string;
  /**
   * Cloudflare Access application audience (`aud`) this route is bound to.
   * Tokens issued for a different Access application are rejected, so a
   * token scoped to another route cannot be reused here.
   */
  aud: string;
  upstream: RouteUpstream;
  /**
   * Allowlist of principals: exact emails (`gary@revrebel.io`) or domain
   * rules (`@revrebel.io`). Required and non-empty; a route without any
   * allowed principal denies everyone.
   */
  allowedPrincipals: string[];
  /** Optional tool allowlist (patterns: `*`, `prefix_*`, exact name). */
  allowedTools?: string[];
  /** Optional tool denylist; takes precedence over `allowedTools`. */
  deniedTools?: string[];
  /**
   * Inject the verified principal as `X-System-Connect-Principal` /
   * `X-System-Connect-Route` headers on the upstream request. Off by
   * default; only enable for upstreams that are not publicly reachable.
   */
  forwardIdentity?: boolean;
  /** Disabled routes answer 403 without evaluating credentials. Default true. */
  enabled: boolean;
}

/** Fully parsed gateway configuration. */
export interface GatewayAuthConfig {
  /** Authorization server issuer, e.g. `https://revrebel.cloudflareaccess.com`. */
  issuer: string;
  /** JWKS endpoint for the team's Access signing keys. */
  jwksUrl: string;
  /** Tolerance for clock skew on exp/nbf checks, in seconds. */
  clockSkewSeconds: number;
  /** Configured routes, in declaration order. */
  routes: RoutePolicy[];
  /**
   * Absolute public base URL used for metadata `resource` identifiers and
   * 401 `resource_metadata` URLs. Defaults to the request's origin.
   */
  publicBaseUrl?: string;
  /**
   * Origins allowed on proxied requests (MCP Streamable HTTP DNS-rebinding
   * protection). A present `Origin` header that is not in this list is
   * rejected with 403. Empty means "same origin as the request".
   */
  allowedOrigins: string[];
}

/** Verified caller identity extracted from an Access assertion. */
export interface Principal {
  /** Email claim when present; the identity shown in policies and logs. */
  email?: string;
  /** Stable subject claim (`sub`). */
  subject: string;
  /** Access identity nonce, when present. */
  identityNonce?: string;
  /** Full claim set, for future policy use; never echoed to clients. */
  claims: Record<string, unknown>;
}

/** Why an assertion was rejected. */
export type AssertionFailure =
  /** No `Cf-Access-Jwt-Assertion` header at all. */
  | 'missing'
  /** Not a JWT: external OAuth access tokens (`oauth:…`) are opaque. */
  | 'opaque_token'
  /** JWT shape but undecodable (bad base64url, invalid JSON). */
  | 'malformed'
  /** Header alg is not RS256 (blocks `alg: none` and HMAC confusion). */
  | 'bad_algorithm'
  /** No JWKS entry for the token's `kid` (after one refresh attempt). */
  | 'unknown_key'
  /** Signature does not verify against the claimed key. */
  | 'bad_signature'
  /** `iss` is not the configured issuer. */
  | 'bad_issuer'
  /** `aud` does not include this route's Access application audience. */
  | 'bad_audience'
  /** `exp` is in the past beyond the configured skew. */
  | 'expired'
  /** `nbf` is in the future beyond the configured skew. */
  | 'not_yet_valid';

/** Outcome of assertion validation. */
export interface AssertionResult {
  ok: boolean;
  failure?: AssertionFailure;
  /** Short, non-sensitive reason for logs and the 401 challenge. */
  detail?: string;
  principal?: Principal;
}