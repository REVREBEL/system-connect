/**
 * 401 challenge construction (SYS-13).
 *
 * Mirrors the shape Cloudflare Access issues (SYS-11 §3.1) so MCP clients —
 * including ChatGPT's connector discovery — follow the standard path:
 * `WWW-Authenticate` with `error="invalid_token"` and a
 * `resource_metadata` URL pointing at the route's protected-resource
 * metadata.
 */

export interface ChallengeOptions {
  /** Absolute public base URL of the gateway. */
  publicBaseUrl: string;
  /** Route path the challenge is for, e.g. `/linear-mcp` ("" for the base). */
  routePath?: string;
  /** Short human-readable reason; never includes claim or token material. */
  description: string;
}

/** Build the protected-resource metadata URL for a route. */
export function resourceMetadataUrl(options: {
  publicBaseUrl: string;
  routePath?: string;
}): string {
  const base = options.publicBaseUrl.replace(/\/+$/, '');
  const path = options.routePath && options.routePath !== '/' ? options.routePath : '';
  return `${base}/.well-known/cloudflare-access-protected-resource${path}`;
}

/** Build a 401 response carrying the OAuth challenge headers. */
export function buildChallenge(options: ChallengeOptions): Response {
  const metadata = resourceMetadataUrl({
    publicBaseUrl: options.publicBaseUrl,
    routePath: options.routePath,
  });
  // Defensive: strip quotes, backslashes and CR/LF so a description can
  // never break out of the header value.
  const description = options.description.replace(/["\\\r\n]/g, "'");
  const challenge =
    `Bearer realm="OAuth", error="invalid_token", ` +
    `error_description="${description}", ` +
    `resource_metadata="${metadata}"`;
  return new Response(null, {
    status: 401,
    headers: {
      'WWW-Authenticate': challenge,
      'Content-Length': '0',
    },
  });
}