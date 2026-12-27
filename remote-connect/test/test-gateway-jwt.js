#!/usr/bin/env node

/**
 * `Cf-Access-Jwt-Assertion` validation (SYS-13).
 *
 * Real RS256 signatures against real JWKS documents: valid assertions pass;
 * missing, opaque (external OAuth tokens), forged, wrong-issuer,
 * wrong-audience, expired, not-yet-valid and algorithm-confused tokens are
 * all rejected fail-closed; JWKS rotation is picked up on an unknown kid.
 *
 * Runs as part of `npm test`, or standalone:
 *   node test/run-all-tests.js test/test-gateway-jwt.js
 */
import assert from 'node:assert';
import { JwksClient } from '../dist/worker/auth/jwks.js';
import { verifyAccessAssertion, decodeJwt } from '../dist/worker/auth/jwt.js';
import {
  generateTestKey,
  signAssertion,
  assertionPayload,
  jwksDocument,
  base64UrlEncodeJson,
} from './helpers/gateway-test-keys.js';
import { runIfMain } from './helpers/run-if-main.js';

const ISSUER = 'https://revrebel.cloudflareaccess.com';
const AUD = 'aud-linear';

/** JwksClient fed by an in-memory document (no network). */
function staticJwks(keys, options = {}) {
  const document = jwksDocument(keys);
  const client = new JwksClient({
    url: 'https://team.example/cdn-cgi/access/certs',
    fetchImpl: async () => new Response(JSON.stringify(document), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    }),
    ...options,
  });
  return client;
}

async function runTests() {
  let passed = 0;
  const check = async (name, fn) => {
    try {
      await fn();
      passed += 1;
    } catch (error) {
      console.error(`❌ ${name}:`, error.message);
      throw error;
    }
  };

  const key = generateTestKey('key-a');
  const otherKey = generateTestKey('key-b');

  const verify = (token, overrides = {}) => verifyAccessAssertion(token, {
    issuer: ISSUER,
    aud: AUD,
    jwks: staticJwks([key.jwk]),
    clockSkewSeconds: 30,
    ...overrides,
  });

  await check('accepts a valid assertion and extracts the principal', async () => {
    const token = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD }),
    });
    const result = await verify(token);
    assert.equal(result.ok, true, result.detail);
    assert.equal(result.principal.email, 'gary@revrebel.io');
    assert.equal(result.principal.subject, 'user-subject-1');
    assert.equal(result.principal.identityNonce, 'nonce-1');
  });

  await check('email-only assertions get a stable namespaced subject; distinct emails never collide', async () => {
    // Session binding keys identity by subject. An email-only assertion
    // (no `sub`) must not yield a shared empty subject: it derives a stable
    // `email:`-namespaced key from the verified email.
    const gary = await verify(signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD, sub: undefined, email: 'gary@revrebel.io' }),
    }));
    assert.equal(gary.ok, true, gary.detail);
    assert.equal(gary.principal.subject, 'email:gary@revrebel.io');

    const bob = await verify(signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD, sub: undefined, email: 'bob@revrebel.io' }),
    }));
    assert.equal(bob.ok, true);
    assert.equal(bob.principal.subject, 'email:bob@revrebel.io');
    assert.notEqual(gary.principal.subject, bob.principal.subject, 'distinct email-only principals must not share a subject');

    // The derived subject is stable across assertions for the same identity.
    const garyAgain = await verify(signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD, sub: undefined, email: 'GARY@revrebel.io' }),
    }));
    assert.equal(garyAgain.principal.subject, 'email:gary@revrebel.io');
  });

  await check('accepts aud as an array', async () => {
    const token = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: ['other-aud', AUD] }),
    });
    assert.equal((await verify(token)).ok, true);
  });

  await check('rejects a missing assertion', async () => {
    for (const token of [null, '', '   ']) {
      const result = await verify(token);
      assert.equal(result.ok, false);
      assert.equal(result.failure, 'missing');
    }
  });

  await check('rejects opaque external OAuth access tokens (never JWTs)', async () => {
    // Managed OAuth access tokens are opaque `oauth:…` strings (SYS-11 §4).
    const opaque = await verify('oauth:opaque-external-access-token-not-a-jwt');
    assert.equal(opaque.ok, false);
    assert.equal(opaque.failure, 'opaque_token');
    // A three-segment string that is not decodable JSON is also rejected.
    const fake = await verify('aaa.bbb.ccc');
    assert.equal(fake.ok, false);
    assert.equal(fake.failure, 'opaque_token');
  });

  await check('rejects alg=none and HMAC-confused headers', async () => {
    const noneToken = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      header: { alg: 'none' },
      payload: assertionPayload({ iss: ISSUER, aud: AUD }),
    });
    assert.equal((await verify(noneToken)).failure, 'bad_algorithm');
    const hs256 = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      header: { alg: 'HS256' },
      payload: assertionPayload({ iss: ISSUER, aud: AUD }),
    });
    assert.equal((await verify(hs256)).failure, 'bad_algorithm');
  });

  await check('rejects a forged signature (payload tampered after signing)', async () => {
    const token = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD }),
    });
    const [headerPart, , signaturePart] = token.split('.');
    // Swap in a payload claiming a different email, keeping the old signature.
    const forgedPayload = base64UrlEncodeJson(
      assertionPayload({ iss: ISSUER, aud: AUD, email: 'attacker@evil.example' }),
    );
    const forged = `${headerPart}.${forgedPayload}.${signaturePart}`;
    const result = await verify(forged);
    assert.equal(result.ok, false);
    assert.equal(result.failure, 'bad_signature');
  });

  await check('rejects a token signed by a different key', async () => {
    const token = signAssertion({
      privateKey: otherKey.privateKey,
      kid: otherKey.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD }),
    });
    // JWKS only knows key-a; key-b's kid is unknown → fail closed.
    const result = await verify(token);
    assert.equal(result.ok, false);
    assert.equal(result.failure, 'unknown_key');
  });

  await check('rejects a wrong issuer', async () => {
    const token = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: 'https://evil.cloudflareaccess.com', aud: AUD }),
    });
    const result = await verify(token);
    assert.equal(result.failure, 'bad_issuer');
  });

  await check('rejects a wrong-route audience (another app\'s token)', async () => {
    // This is the per-route isolation the issue requires: a token issued for
    // /figma's Access application must not open /linear-mcp.
    const token = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: 'aud-figma' }),
    });
    const result = await verify(token);
    assert.equal(result.ok, false);
    assert.equal(result.failure, 'bad_audience');
  });

  await check('rejects expired assertions (beyond skew)', async () => {
    // exp/nbf are epoch seconds; 700s stale is beyond the 30s skew.
    const nowSeconds = Math.floor(Date.now() / 1000);
    const stale = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD, iat: nowSeconds - 1000, exp: nowSeconds - 700 }),
    });
    const result = await verify(stale);
    assert.equal(result.failure, 'expired');
    // Within skew is tolerated.
    const barely = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD, exp: nowSeconds - 10 }),
    });
    assert.equal((await verify(barely)).ok, true);
  });

  await check('rejects not-yet-valid assertions', async () => {
    const token = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD, nbf: Math.floor(Date.now() / 1000) + 600 }),
    });
    assert.equal((await verify(token)).failure, 'not_yet_valid');
  });

  await check('rejects assertions without exp or without a principal', async () => {
    const noExp = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD, exp: undefined }),
    });
    // JSON.stringify drops undefined claims entirely.
    assert.equal((await verify(noExp)).failure, 'malformed');
    const noPrincipal = signAssertion({
      privateKey: key.privateKey,
      kid: key.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD, sub: undefined, email: undefined }),
    });
    assert.equal((await verify(noPrincipal)).failure, 'malformed');
  });

  await check('JWKS rotation: unknown kid triggers one refresh, then resolves', async () => {
    let generation = 0;
    const documents = [
      jwksDocument([key.jwk]), // generation 0: only key-a
      jwksDocument([key.jwk, otherKey.jwk]), // generation 1: rotation adds key-b
    ];
    let fetches = 0;
    const client = new JwksClient({
      url: 'https://team.example/certs',
      fetchImpl: async () => {
        fetches += 1;
        const document = documents[Math.min(generation, documents.length - 1)];
        return new Response(JSON.stringify(document), { status: 200 });
      },
    });

    // Token signed with key-b: unknown at first…
    const token = signAssertion({
      privateKey: otherKey.privateKey,
      kid: otherKey.keyId,
      payload: assertionPayload({ iss: ISSUER, aud: AUD }),
    });
    let result = await verifyAccessAssertion(token, {
      issuer: ISSUER, aud: AUD, jwks: client, clockSkewSeconds: 30,
    });
    assert.equal(result.failure, 'unknown_key');
    assert.equal(fetches, 1);

    // …then the JWKS rotates and the same token validates (kid now known).
    generation = 1;
    client.invalidate();
    result = await verifyAccessAssertion(token, {
      issuer: ISSUER, aud: AUD, jwks: client, clockSkewSeconds: 30,
    });
    assert.equal(result.ok, true, result.detail);
  });

  await check('JWKS cache expiry refetches after TTL', async () => {
    let nowMs = 1_000_000;
    let fetches = 0;
    const client = new JwksClient({
      url: 'https://team.example/certs',
      ttlMs: 1000,
      refreshMinIntervalMs: 0,
      now: () => nowMs,
      fetchImpl: async () => {
        fetches += 1;
        return new Response(JSON.stringify(jwksDocument([key.jwk])), { status: 200 });
      },
    });
    await client.getKey(key.keyId);
    assert.equal(fetches, 1);
    await client.getKey(key.keyId); // still fresh
    assert.equal(fetches, 1);
    nowMs += 1500; // past TTL
    const renewed = await client.getKey(key.keyId);
    assert.equal(fetches, 2);
    assert.equal(renewed?.kid, key.keyId);
  });

  await check('JWKS fetch failure fails closed', async () => {
    const client = new JwksClient({
      url: 'https://team.example/certs',
      fetchImpl: async () => {
        throw new Error('network down');
      },
    });
    assert.equal(await client.getKey(key.keyId), null);
  });

  await check('expired cache is never served when the refresh fails', async () => {
    // Fail-closed contract: once the TTL passes, a failed refresh must not
    // keep serving the stale document — assertions signed by removed keys
    // have to stop validating during a JWKS outage.
    let nowMs = 0;
    let fetches = 0;
    let healthy = true;
    const client = new JwksClient({
      url: 'https://team.example/certs',
      ttlMs: 1000,
      refreshMinIntervalMs: 0,
      now: () => nowMs,
      fetchImpl: async () => {
        fetches += 1;
        if (!healthy) throw new Error('JWKS endpoint down');
        return new Response(JSON.stringify(jwksDocument([key.jwk])), { status: 200 });
      },
    });
    assert.equal((await client.getKey(key.keyId))?.kid, key.keyId);
    assert.equal(fetches, 1);

    nowMs = 1500; // cache expired
    healthy = false; // and the refresh fails
    assert.equal(await client.getKey(key.keyId), null, 'expired keys must not be served');
    assert.equal(fetches, 2);

    // Recovery: once the endpoint is healthy again, keys serve again.
    healthy = true;
    assert.equal((await client.getKey(key.keyId))?.kid, key.keyId);
    assert.equal(fetches, 3);
  });

  await check('JWKS outage does not trigger a fetch per request (throttled)', async () => {
    let nowMs = 0;
    let fetches = 0;
    const client = new JwksClient({
      url: 'https://team.example/certs',
      ttlMs: 1000,
      now: () => nowMs, // default 30s refresh throttle
      fetchImpl: async () => {
        fetches += 1;
        return new Response(JSON.stringify(jwksDocument([key.jwk])), { status: 200 });
      },
    });
    await client.getKey(key.keyId);
    nowMs = 1500; // expired, but within the 30s throttle of the last attempt
    for (let i = 0; i < 5; i += 1) {
      assert.equal(await client.getKey(key.keyId), null);
    }
    assert.equal(fetches, 1, 'throttled outage must not refetch per request');
    nowMs = 31_000; // throttle window passed
    await client.getKey(key.keyId);
    assert.equal(fetches, 2);
    assert.equal((await client.getKey(key.keyId))?.kid, key.keyId);
  });

  await check('decodeJwt rejects malformed structure', () => {
    assert.equal(decodeJwt('nope'), null);
    assert.equal(decodeJwt('a.b'), null);
    assert.equal(decodeJwt('a.b.c.d'), null);
  });

  console.log(`✅ test-gateway-jwt: ${passed} checks passed`);
  return true;
}

runIfMain(import.meta.url, runTests);