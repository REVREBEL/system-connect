#!/usr/bin/env node

/**
 * Shared helpers for the gateway authorization tests (SYS-13): RSA test keys,
 * Access-assertion signing, and JWKS document building. Keys are generated
 * per call; nothing here is a secret and nothing leaves the test process.
 */
import crypto from 'node:crypto';

export function base64UrlEncodeBytes(bytes) {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlEncodeJson(value) {
  return base64UrlEncodeBytes(Buffer.from(JSON.stringify(value), 'utf8'));
}

/**
 * Generate an RSA keypair and its public JWK.
 * Returns { privateKey, jwk, keyId }.
 */
export function generateTestKey(kid = `test-key-${crypto.randomBytes(4).toString('hex')}`) {
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const publicKey = crypto.createPublicKey(privateKey);
  const jwk = publicKey.export({ format: 'jwk' });
  return {
    privateKey,
    keyId: kid,
    jwk: { kty: jwk.kty, kid, n: jwk.n, e: jwk.e, use: 'sig', alg: 'RS256' },
  };
}

/**
 * Sign an Access-style assertion JWT.
 * options: { privateKey, kid, header?, payload }
 * The payload is used as-is; callers set iss/aud/exp/etc.
 */
export function signAssertion({ privateKey, kid, header = {}, payload }) {
  const fullHeader = { alg: 'RS256', typ: 'JWT', kid, ...header };
  const headerPart = base64UrlEncodeJson(fullHeader);
  const payloadPart = base64UrlEncodeJson(payload);
  const signingInput = `${headerPart}.${payloadPart}`;
  const signature = crypto.sign('sha256', Buffer.from(signingInput, 'utf8'), privateKey);
  return `${signingInput}.${base64UrlEncodeBytes(signature)}`;
}

/**
 * A realistic Access assertion payload (claim shape per SYS-11 evidence).
 * Overrides merge over the defaults.
 */
export function assertionPayload(overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: 'https://team.example.cloudflareaccess.com',
    aud: 'app-aud-123',
    iat: now,
    exp: now + 300,
    sub: 'user-subject-1',
    email: 'gary@revrebel.io',
    typ: 'app',
    identity_nonce: 'nonce-1',
    ...overrides,
  };
}

/** Build a JWKS document from public JWKs. */
export function jwksDocument(keys) {
  return { keys };
}