/**
 * Origin validation for the MCP Streamable HTTP transport (SYS-13).
 *
 * DNS-rebinding protection: a present `Origin` header must match the
 * configured allowlist (default: same origin as the request) or the request
 * is rejected with 403 before any other handling — including before builtin
 * and proxy dispatch. Validated Origins are then forwarded to upstreams so
 * they can enforce their own Origin check too.
 */

/**
 * Validate a present Origin against the allowlist. Absent Origin is fine
 * (non-browser clients). Returns null when allowed, or the 403 response.
 */
export function validateOrigin(request: Request, allowedOrigins: string[]): Response | null {
  const raw = request.headers.get('origin');
  if (raw === null) return null;

  let normalized: string;
  try {
    normalized = new URL(raw).origin;
  } catch {
    normalized = raw.trim().replace(/\/+$/, '');
  }

  // With no configured allowlist, same-origin requests are allowed.
  const effective = allowedOrigins.length > 0
    ? allowedOrigins
    : [new URL(request.url).origin];
  if (effective.includes(normalized)) return null;

  return new Response(
    JSON.stringify({
      error: 'origin_not_allowed',
      error_description: 'Origin is not in the gateway allowlist',
    }),
    { status: 403, headers: { 'Content-Type': 'application/json' } },
  );
}