/**
 * OAuth discovery metadata (SYS-13).
 *
 * Publishes, per route, standards-compliant protected-resource metadata
 * (RFC 9728) and the authorization-server metadata (RFC 8414) of the
 * Cloudflare Access Managed OAuth tenant selected in SYS-11. These endpoints
 * are public by design — clients need them before they can authenticate.
 *
 * Served paths (all unauthenticated):
 * - `/.well-known/oauth-protected-resource`            base resource
 * - `/.well-known/oauth-protected-resource/<route>`    route-scoped resource
 * - `/.well-known/cloudflare-access-protected-resource[/<route>]`
 *      Cloudflare-namespaced equivalents (what Access itself serves; kept so
 *      clients that follow the 401 `resource_metadata` URL work unchanged)
 * - `/.well-known/oauth-authorization-server`          AS metadata
 *
 * Route-scoped variants are only served for configured routes: metadata for
 * an unregistered path would advertise a resource the gateway will never
 * honor.
 */
import type { GatewayAuthConfig } from './types.js';

const PRM_PATH = '/.well-known/oauth-protected-resource';
const CF_PRM_PATH = '/.well-known/cloudflare-access-protected-resource';
const AS_METADATA_PATH = '/.well-known/oauth-authorization-server';

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'public, max-age=300',
    },
  });
}

function protectedResourceDocument(resource: string, issuer: string): Record<string, unknown> {
  return {
    resource,
    authorization_servers: [issuer],
    scopes_supported: [],
    bearer_methods_supported: ['header'],
    resource_documentation: 'https://github.com/REVREBEL/system-connect',
  };
}

/** RFC 8414 metadata for the Managed OAuth authorization server. */
export function authorizationServerMetadata(config: GatewayAuthConfig): Record<string, unknown> {
  const issuer = config.issuer.replace(/\/+$/, '');
  return {
    issuer,
    authorization_endpoint: `${issuer}/cdn-cgi/access/oauth/authorization`,
    token_endpoint: `${issuer}/cdn-cgi/access/oauth/token`,
    registration_endpoint: `${issuer}/cdn-cgi/access/oauth/registration`,
    device_authorization_endpoint: `${issuer}/cdn-cgi/access/oauth/device_authorization`,
    revocation_endpoint: `${issuer}/cdn-cgi/access/oauth/revoke`,
    response_types_supported: ['code'],
    // Matches the live tenant capture (test/sys11-oauth-validation/traces/
    // p4-team-as-metadata.json).
    response_modes_supported: ['query'],
    grant_types_supported: [
      'authorization_code',
      'refresh_token',
      'urn:ietf:params:oauth:grant-type:device_code',
    ],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: [],
  };
}

/** Resolve a base URL: configured override, else the request's origin. */
export function resolveBaseUrl(config: GatewayAuthConfig, requestUrl: URL): string {
  return (config.publicBaseUrl || `${requestUrl.origin}`).replace(/\/+$/, '');
}

/**
 * Handle a public metadata request. Returns null when the path is not a
 * metadata path, so the caller can continue with route dispatch.
 */
export function handleMetadataRequest(
  config: GatewayAuthConfig,
  requestUrl: URL,
): Response | null {
  const pathname = requestUrl.pathname;
  const baseUrl = resolveBaseUrl(config, requestUrl);

  if (pathname === AS_METADATA_PATH) {
    return json(authorizationServerMetadata(config));
  }

  let routePath: string | null = null;
  if (pathname === PRM_PATH || pathname === `${PRM_PATH}/` || pathname === CF_PRM_PATH || pathname === `${CF_PRM_PATH}/`) {
    routePath = '';
  } else if (pathname.startsWith(`${PRM_PATH}/`) || pathname.startsWith(`${CF_PRM_PATH}/`)) {
    const suffix = pathname.startsWith(PRM_PATH)
      ? pathname.slice(PRM_PATH.length)
      : pathname.slice(CF_PRM_PATH.length);
    const candidate = suffix.length > 1 ? `/${suffix.replace(/^\/+/, '').replace(/\/+$/, '')}` : '/';
    const route = config.routes.find((entry) => entry.path === candidate);
    if (!route) {
      // Unknown route: do not advertise a resource the gateway will not honor.
      return json({ error: 'unknown_route' }, 404);
    }
    routePath = route.path;
  } else {
    return null;
  }

  const resource = routePath ? `${baseUrl}${routePath}` : baseUrl;
  return json(protectedResourceDocument(resource, config.issuer));
}