/**
 * `Cf-Access-Jwt-Assertion` validation (SYS-13).
 *
 * Validates the signed Access assertion at the trusted gateway boundary:
 * RS256 signature against the team JWKS, issuer, the route's configured
 * Access application audience (`aud`), expiration/not-before, and principal
 * extraction. Opaque external OAuth access tokens (`oauth:…`, issued by
 * Managed OAuth to MCP clients) are never treated as JWTs — they are opaque
 * at the origin by design (SYS-11 §4) and are rejected here.
 *
 * Uses WebCrypto only, so the same code runs in Workers and Node.
 */
import type { AssertionFailure, AssertionResult, Principal } from './types.js';
import type { Jwk, JwksClient } from './jwks.js';

export interface JwtHeader {
  alg?: string;
  kid?: string;
  typ?: string;
}

export interface DecodedJwt {
  header: JwtHeader;
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array;
}

const encoder = new TextEncoder();

function base64UrlDecode(segment: string): Uint8Array {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/');
  const pad = padded.length % 4 === 0 ? '' : '='.repeat(4 - (padded.length % 4));
  const binary = atob(padded + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function decodeJsonSegment(segment: string): Record<string, unknown> | null {
  try {
    const decoded = new TextDecoder().decode(base64UrlDecode(segment));
    const parsed: unknown = JSON.parse(decoded);
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

/** Split and decode a JWT without verifying. Returns null for non-JWTs. */
export function decodeJwt(token: string): DecodedJwt | null {
  if (typeof token !== 'string') return null;
  const parts = token.trim().split('.');
  if (parts.length !== 3) return null;
  const [headerPart, payloadPart, signaturePart] = parts;
  if (!headerPart || !payloadPart || !signaturePart) return null;
  const header = decodeJsonSegment(headerPart);
  const payload = decodeJsonSegment(payloadPart);
  if (!header || !payload) return null;
  let signature: Uint8Array;
  try {
    signature = base64UrlDecode(signaturePart);
  } catch {
    return null;
  }
  if (signature.length === 0) return null;
  return {
    header,
    payload,
    signingInput: `${headerPart}.${payloadPart}`,
    signature,
  };
}

function fail(failure: AssertionFailure, detail: string): AssertionResult {
  return { ok: false, failure, detail };
}

function audContains(aud: unknown, expected: string): boolean {
  if (typeof aud === 'string') return aud === expected;
  if (Array.isArray(aud)) return aud.some((entry) => entry === expected);
  return false;
}

async function verifySignature(
  signingInput: string,
  signature: Uint8Array,
  jwk: Jwk,
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      'jwk',
      jwk as JsonWebKey,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify'],
    );
    return await crypto.subtle.verify(
      'RSASSA-PKCS1-v1_5',
      key,
      signature as BufferSource,
      encoder.encode(signingInput) as BufferSource,
    );
  } catch {
    return false;
  }
}

export interface VerifyAssertionOptions {
  /** Expected issuer, e.g. `https://revrebel.cloudflareaccess.com`. */
  issuer: string;
  /** This route's Access application audience. */
  aud: string;
  jwks: JwksClient;
  /** exp/nbf tolerance in seconds. */
  clockSkewSeconds: number;
  /** Time source, injectable for tests. Defaults to Date.now. */
  now?: () => number;
}

/**
 * Validate an Access assertion for one route. Every failure is fail-closed;
 * `detail` is kept short and free of claim values for logs and the 401
 * challenge.
 */
export async function verifyAccessAssertion(
  token: string | null,
  options: VerifyAssertionOptions,
): Promise<AssertionResult> {
  if (!token || token.trim().length === 0) {
    return fail('missing', 'Missing or invalid access token');
  }

  const decoded = decodeJwt(token);
  if (!decoded) {
    // External OAuth access tokens are opaque (`oauth:…`); only the signed
    // Access assertion JWT is accepted at this boundary.
    return fail('opaque_token', 'Access token is not a signed JWT assertion');
  }

  const { header, payload, signingInput, signature } = decoded;

  if (header.alg !== 'RS256') {
    return fail('bad_algorithm', `Unsupported JWT algorithm "${String(header.alg ?? 'none')}"`);
  }
  if (typeof header.kid !== 'string' || !header.kid) {
    return fail('unknown_key', 'Assertion header has no kid');
  }

  const jwk = await options.jwks.getKey(header.kid);
  if (!jwk) {
    return fail('unknown_key', 'No JWKS key for assertion kid');
  }

  const signatureValid = await verifySignature(signingInput, signature, jwk);
  if (!signatureValid) {
    return fail('bad_signature', 'Assertion signature verification failed');
  }

  if (payload.iss !== options.issuer) {
    return fail('bad_issuer', 'Assertion issuer does not match the configured team');
  }
  if (!audContains(payload.aud, options.aud)) {
    return fail('bad_audience', 'Assertion audience does not match this route');
  }

  const nowSeconds = Math.floor((options.now ?? Date.now)() / 1000);
  const skew = options.clockSkewSeconds;

  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    return fail('malformed', 'Assertion has no valid exp claim');
  }
  if (nowSeconds > payload.exp + skew) {
    return fail('expired', 'Assertion has expired');
  }
  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
      return fail('malformed', 'Assertion has an invalid nbf claim');
    }
    if (nowSeconds + skew < payload.nbf) {
      return fail('not_yet_valid', 'Assertion is not yet valid');
    }
  }

  const email = typeof payload.email === 'string' && payload.email.length > 0
    ? payload.email.toLowerCase()
    : undefined;

  // Stable, nonempty, unique-per-identity principal key for session binding.
  // `sub` when the assertion carries it; otherwise a namespaced derivation
  // from the verified email, so email-only assertions never collapse into a
  // shared empty subject (two different email-only principals would
  // otherwise own the same sessions).
  const rawSubject = payload.sub !== undefined && payload.sub !== null ? String(payload.sub) : '';
  const subject = rawSubject.length > 0
    ? rawSubject
    : (email ? `email:${email}` : '');
  if (!subject) {
    return fail('malformed', 'Assertion carries no principal');
  }

  const principal: Principal = {
    email,
    subject,
    identityNonce: typeof payload.identity_nonce === 'string' ? payload.identity_nonce : undefined,
    claims: payload,
  };
  return { ok: true, principal };
}