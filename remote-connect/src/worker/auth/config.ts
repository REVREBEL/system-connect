/**
 * Gateway configuration parsing (SYS-13).
 *
 * The whole authorization layer is configuration-driven: adding a new MCP
 * route never requires OAuth code changes, only a new entry in
 * `GATEWAY_ROUTES_JSON` plus a matching Cloudflare Access application.
 *
 * Environment contract:
 * - `ACCESS_TEAM_DOMAIN`  Access team domain, e.g. `revrebel.cloudflareaccess.com`
 *                         (issuer `https://<team>`, JWKS `https://<team>/cdn-cgi/access/certs`)
 * - `ACCESS_ISSUER_URL`   optional full issuer override
 * - `ACCESS_JWKS_URL`     optional JWKS endpoint override
 * - `GATEWAY_ROUTES_JSON` JSON array of route policies (see below). Each
 *                        route binds its own Access application `aud`;
 *                        duplicate audiences across routes are rejected.
 * - `PUBLIC_BASE_URL`     optional absolute base URL for metadata identifiers
 * - `GATEWAY_ALLOWED_ORIGINS` optional comma-separated origin allowlist for
 *                        the Streamable HTTP Origin check (default: same origin)
 * - `GATEWAY_CLOCK_SKEW_SECONDS` exp/nbf tolerance (default 30)
 *
 * Route object:
 *   {
 *     "path": "/linear-mcp",                     required, normalized
 *     "aud": "<access-app-aud>",                 required
 *     "upstream": "builtin" | "https://host/mcp" | { "url": "...", "authEnv": "SECRET_NAME" },
 *     "allowedPrincipals": ["gary@revrebel.io", "@revrebel.io"],  required, non-empty
 *     "allowedTools": ["*"],                     optional allowlist
 *     "deniedTools": ["delete_*"],               optional denylist (wins)
 *     "forwardIdentity": false,                  default false
 *     "enabled": true                            default true
 *   }
 */
import type { GatewayAuthConfig, RoutePolicy, RouteUpstream } from './types.js';

export interface GatewayConfigResult {
  ok: boolean;
  errors: string[];
  config?: GatewayAuthConfig;
}

const DEFAULT_CLOCK_SKEW_SECONDS = 30;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function normalizePath(path: string): string | null {
  if (!path.startsWith('/')) return null;
  const trimmed = path.length > 1 ? path.replace(/\/+$/, '') : path;
  if (trimmed.includes('//')) return null;
  return trimmed;
}

/**
 * Upstream URLs must use https, except loopback hosts, which are allowed over
 * http for local development and tests (the machine running the gateway is
 * the trust boundary there).
 */
function isLoopbackHost(hostname: string): boolean {
  const bare = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return bare === '127.0.0.1' || bare === '::1' || bare === 'localhost';
}

function upstreamSchemeOk(parsed: URL): boolean {
  return parsed.protocol === 'https:' || (parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname));
}

function parseUpstream(raw: unknown, routeLabel: string): { upstream?: RouteUpstream; error?: string } {
  if (raw === 'builtin') {
    return { upstream: { kind: 'builtin' } };
  }
  if (typeof raw === 'string') {
    let parsed: URL;
    try {
      parsed = new URL(raw);
    } catch {
      return { error: `${routeLabel}: upstream must be "builtin" or an absolute URL` };
    }
    if (!upstreamSchemeOk(parsed)) {
      return { error: `${routeLabel}: upstream URL must use https (or http for loopback hosts)` };
    }
    return { upstream: { kind: 'proxy', url: parsed.toString() } };
  }
  if (isRecord(raw)) {
    const url = typeof raw.url === 'string' ? raw.url : undefined;
    if (!url) return { error: `${routeLabel}: upstream.url is required` };
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      return { error: `${routeLabel}: upstream.url must be an absolute URL` };
    }
    if (!upstreamSchemeOk(parsed)) {
      return { error: `${routeLabel}: upstream.url must use https (or http for loopback hosts)` };
    }
    const authEnv = typeof raw.authEnv === 'string' && raw.authEnv.length > 0 ? raw.authEnv : undefined;
    return { upstream: { kind: 'proxy', url: parsed.toString(), authEnv } };
  }
  return { error: `${routeLabel}: upstream must be "builtin", an https URL, or an object with url` };
}

function parsePrincipalList(raw: unknown, routeLabel: string): { principals?: string[]; error?: string } {
  if (!Array.isArray(raw) || raw.length === 0) {
    return { error: `${routeLabel}: allowedPrincipals must be a non-empty array (deny by default)` };
  }
  const principals: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== 'string' || entry.trim().length === 0) {
      return { error: `${routeLabel}: allowedPrincipals entries must be non-empty strings` };
    }
    const value = entry.trim();
    const valid = value.startsWith('@')
      ? /^@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i.test(value)
      : /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value);
    if (!valid) {
      return { error: `${routeLabel}: invalid principal "${value}" (use email or @domain)` };
    }
    principals.push(value.toLowerCase());
  }
  return { principals };
}

function parseToolList(raw: unknown, routeLabel: string, field: string): { tools?: string[]; error?: string } {
  if (raw === undefined) return {};
  if (!Array.isArray(raw)) {
    return { error: `${routeLabel}: ${field} must be an array of tool name patterns` };
  }
  const tools: string[] = [];
  for (const entry of raw) {
    if (typeof entry !== 'string' || entry.trim().length === 0) {
      return { error: `${routeLabel}: ${field} entries must be non-empty strings` };
    }
    tools.push(entry.trim());
  }
  return { tools };
}

function parseRoute(raw: unknown, index: number): { route?: RoutePolicy; error?: string } {
  const label = `route[${index}]`;
  if (!isRecord(raw)) return { error: `${label}: must be an object` };

  if (typeof raw.path !== 'string') return { error: `${label}: path is required` };
  const path = normalizePath(raw.path);
  if (!path) return { error: `${label}: path must start with "/"` };

  if (typeof raw.aud !== 'string' || raw.aud.trim().length === 0) {
    return { error: `${label}: aud (Access application audience) is required` };
  }

  const upstreamResult = parseUpstream(raw.upstream, label);
  if (upstreamResult.error || !upstreamResult.upstream) {
    return { error: upstreamResult.error ?? `${label}: upstream is required` };
  }

  const principalsResult = parsePrincipalList(raw.allowedPrincipals, label);
  if (principalsResult.error || !principalsResult.principals) {
    return { error: principalsResult.error ?? `${label}: allowedPrincipals is required` };
  }

  const allowedTools = parseToolList(raw.allowedTools, label, 'allowedTools');
  if (allowedTools.error) return { error: allowedTools.error };
  const deniedTools = parseToolList(raw.deniedTools, label, 'deniedTools');
  if (deniedTools.error) return { error: deniedTools.error };

  // The proxy enforces tool policy on proxied traffic; the builtin server
  // serves the gateway's own MCP surface, so a tool policy there would be
  // silently ignored. Reject the combination instead of pretending.
  if (upstreamResult.upstream!.kind === 'builtin' && (allowedTools.tools || deniedTools.tools)) {
    return { error: `${label}: allowedTools/deniedTools are not supported on builtin routes` };
  }

  if (raw.enabled !== undefined && typeof raw.enabled !== 'boolean') {
    return { error: `${label}: enabled must be a boolean` };
  }
  if (raw.forwardIdentity !== undefined && typeof raw.forwardIdentity !== 'boolean') {
    return { error: `${label}: forwardIdentity must be a boolean` };
  }

  const route: RoutePolicy = {
    path,
    aud: raw.aud.trim(),
    upstream: upstreamResult.upstream,
    allowedPrincipals: principalsResult.principals,
    enabled: raw.enabled !== false,
    forwardIdentity: raw.forwardIdentity === true,
  };
  if (allowedTools.tools) route.allowedTools = allowedTools.tools;
  if (deniedTools.tools) route.deniedTools = deniedTools.tools;
  return { route };
}

/** Parse and validate the full gateway configuration from env. */
export function parseGatewayConfig(env: Record<string, string | undefined>): GatewayConfigResult {
  const errors: string[] = [];

  const teamDomain = (env.ACCESS_TEAM_DOMAIN ?? '').trim();
  const issuerOverride = (env.ACCESS_ISSUER_URL ?? '').trim();
  let issuer = issuerOverride;
  if (!issuer) {
    if (!teamDomain) {
      errors.push('ACCESS_TEAM_DOMAIN (or ACCESS_ISSUER_URL) is required');
    } else {
      const bare = teamDomain.replace(/^https?:\/\//, '').replace(/\/+$/, '');
      issuer = `https://${bare}`;
    }
  }
  if (issuer) {
    // Normalize like the team-domain path: Cloudflare's `iss` carries no
    // trailing slash, and an override with one would never match.
    issuer = issuer.replace(/\/+$/, '');
    let parsed: URL;
    try {
      parsed = new URL(issuer);
    } catch {
      errors.push('issuer must be an absolute URL');
      parsed = null as unknown as URL;
    }
    if (parsed && parsed.protocol !== 'https:') {
      errors.push('issuer must use https');
    }
  }

  // A plaintext remote JWKS endpoint would permit signing-key substitution;
  // only https (or loopback http, mirroring upstream rules) is accepted.
  const jwksOverride = (env.ACCESS_JWKS_URL ?? '').trim();
  let jwksUrl = jwksOverride;
  if (jwksOverride) {
    try {
      const parsedJwks = new URL(jwksOverride);
      const schemeOk = parsedJwks.protocol === 'https:'
        || (parsedJwks.protocol === 'http:' && isLoopbackHost(parsedJwks.hostname));
      if (!schemeOk) {
        errors.push('ACCESS_JWKS_URL must use https (or http for loopback hosts)');
      }
    } catch {
      errors.push('ACCESS_JWKS_URL must be an absolute URL');
    }
  }
  if (!jwksOverride) {
    jwksUrl = issuer ? `${issuer}/cdn-cgi/access/certs` : '';
  }

  const skewRaw = (env.GATEWAY_CLOCK_SKEW_SECONDS ?? '').trim();
  let clockSkewSeconds = DEFAULT_CLOCK_SKEW_SECONDS;
  if (skewRaw) {
    const parsedSkew = Number.parseInt(skewRaw, 10);
    if (!Number.isFinite(parsedSkew) || parsedSkew < 0 || parsedSkew > 600) {
      errors.push('GATEWAY_CLOCK_SKEW_SECONDS must be an integer between 0 and 600');
    } else {
      clockSkewSeconds = parsedSkew;
    }
  }

  let publicBaseUrl: string | undefined;
  const baseRaw = (env.PUBLIC_BASE_URL ?? '').trim();
  if (baseRaw) {
    try {
      const parsedBase = new URL(baseRaw);
      if (parsedBase.protocol !== 'https:' && parsedBase.protocol !== 'http:') {
        errors.push('PUBLIC_BASE_URL must be an http(s) URL');
      } else {
        publicBaseUrl = parsedBase.toString().replace(/\/+$/, '');
      }
    } catch {
      errors.push('PUBLIC_BASE_URL must be an absolute URL');
    }
  }

  // Origin allowlist for the MCP Streamable HTTP transport's DNS-rebinding
  // protection: a present Origin outside this list is rejected with 403.
  // Empty (unset) means "same origin as the request".
  const allowedOrigins: string[] = [];
  const originsRaw = (env.GATEWAY_ALLOWED_ORIGINS ?? '').trim();
  if (originsRaw) {
    for (const entry of originsRaw.split(',')) {
      const candidate = entry.trim();
      if (!candidate) continue;
      try {
        const parsedOrigin = new URL(candidate);
        if (parsedOrigin.protocol !== 'https:' && parsedOrigin.protocol !== 'http:') {
          errors.push(`GATEWAY_ALLOWED_ORIGINS entry "${candidate}" must be an http(s) origin`);
          continue;
        }
        if (parsedOrigin.pathname !== '/' && parsedOrigin.pathname !== '') {
          errors.push(`GATEWAY_ALLOWED_ORIGINS entry "${candidate}" must be an origin (no path)`);
          continue;
        }
        // Normalize: scheme://host[:port], no trailing slash.
        allowedOrigins.push(parsedOrigin.origin);
      } catch {
        errors.push(`GATEWAY_ALLOWED_ORIGINS entry "${candidate}" is not an absolute URL`);
      }
    }
  }

  const routesRaw = (env.GATEWAY_ROUTES_JSON ?? '').trim();
  let routes: RoutePolicy[] = [];
  if (!routesRaw) {
    errors.push('GATEWAY_ROUTES_JSON is required');
  } else {
    let parsedRoutes: unknown;
    let parseFailed = false;
    try {
      parsedRoutes = JSON.parse(routesRaw);
    } catch {
      parseFailed = true;
    }
    if (parseFailed) {
      errors.push('GATEWAY_ROUTES_JSON is not valid JSON');
    } else if (!Array.isArray(parsedRoutes)) {
      // Covers `{}`, `"string"`, and literal `null`, which JSON.parse accepts.
      errors.push('GATEWAY_ROUTES_JSON must be a JSON array');
    }
    if (Array.isArray(parsedRoutes)) {
      if (parsedRoutes.length === 0) {
        errors.push('GATEWAY_ROUTES_JSON must declare at least one route');
      }
      const seen = new Set<string>();
      const seenAudiences = new Set<string>();
      parsedRoutes.forEach((entry, index) => {
        const result = parseRoute(entry, index);
        if (result.error) {
          errors.push(result.error);
          return;
        }
        const route = result.route!;
        if (seen.has(route.path)) {
          errors.push(`route[${index}]: duplicate path "${route.path}"`);
          return;
        }
        // Audience uniqueness is what makes route-token isolation real: if
        // two routes shared an Access application audience, a token issued
        // for one route would validate on the other. Each protected route
        // must bind its own Access application.
        if (seenAudiences.has(route.aud)) {
          errors.push(
            `route[${index}]: aud "${route.aud}" is already bound to another route; `
            + 'each route must use its own Access application audience',
          );
          return;
        }
        seen.add(route.path);
        seenAudiences.add(route.aud);
        routes.push(route);
      });
    }
  }

  if (errors.length > 0 || !issuer || routes.length === 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    errors: [],
    config: { issuer, jwksUrl, clockSkewSeconds, routes, publicBaseUrl, allowedOrigins },
  };
}

/** Find the route for a request path, ignoring trailing slashes. */
export function matchRoute(config: GatewayAuthConfig, pathname: string): RoutePolicy | null {
  const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  return config.routes.find((route) => route.path === normalized) ?? null;
}