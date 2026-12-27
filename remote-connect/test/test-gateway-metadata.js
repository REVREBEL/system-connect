#!/usr/bin/env node

/**
 * OAuth discovery metadata and 401 challenges (SYS-13).
 *
 * Exercises the real Worker fetch handler: RFC 9728 protected-resource
 * metadata (root and per-route, both the standard and Cloudflare-namespaced
 * paths), RFC 8414 authorization-server metadata, the Access-shaped 401
 * challenge on unauthenticated route requests, and deny-by-default behavior
 * for unconfigured gateways, unknown routes and disabled routes.
 *
 * Runs as part of `npm test`, or standalone:
 *   node test/run-all-tests.js test/test-gateway-metadata.js
 */
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import gateway from '../dist/worker/index.js';
import { runIfMain } from './helpers/run-if-main.js';

const TRACES_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  'sys11-oauth-validation/traces',
);

function readTrace(name) {
  return JSON.parse(fs.readFileSync(path.join(TRACES_DIR, name), 'utf8'));
}

const BASE = 'https://mcp.example.com';

const ENV = {
  ACCESS_TEAM_DOMAIN: 'revrebel.cloudflareaccess.com',
  GATEWAY_ROUTES_JSON: JSON.stringify([
    {
      path: '/linear-mcp',
      aud: 'aud-linear',
      upstream: 'builtin',
      allowedPrincipals: ['@revrebel.io'],
    },
    {
      path: '/figma',
      aud: 'aud-figma',
      upstream: 'builtin',
      allowedPrincipals: ['@revrebel.io'],
      enabled: false,
    },
  ]),
};

function fetchGateway(pathname, options = {}) {
  return gateway.fetch(
    new Request(`${BASE}${pathname}`, options),
    { ...ENV, ...(options.env ?? {}) },
    {},
  );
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

  await check('unconfigured gateway answers 503 without leaking details', async () => {
    const response = await gateway.fetch(new Request(`${BASE}/linear-mcp`, { method: 'POST' }), {}, {});
    assert.equal(response.status, 503);
    const body = await response.json();
    assert.equal(body.error, 'gateway_not_configured');
    assert.ok(!JSON.stringify(body).includes('GATEWAY_ROUTES_JSON'), 'config detail leaked to client');
  });

  await check('serves root protected-resource metadata', async () => {
    const response = await fetchGateway('/.well-known/oauth-protected-resource');
    assert.equal(response.status, 200);
    const document = await response.json();
    assert.equal(document.resource, BASE);
    assert.deepEqual(document.authorization_servers, ['https://revrebel.cloudflareaccess.com']);
    assert.deepEqual(document.bearer_methods_supported, ['header']);
  });

  await check('serves per-route protected-resource metadata', async () => {
    const response = await fetchGateway('/.well-known/oauth-protected-resource/linear-mcp');
    assert.equal(response.status, 200);
    const document = await response.json();
    assert.equal(document.resource, `${BASE}/linear-mcp`);
    assert.deepEqual(document.authorization_servers, ['https://revrebel.cloudflareaccess.com']);
  });

  await check('serves Cloudflare-namespaced metadata equivalents', async () => {
    const root = await fetchGateway('/.well-known/cloudflare-access-protected-resource');
    assert.equal(root.status, 200);
    assert.equal((await root.json()).resource, BASE);
    const scoped = await fetchGateway('/.well-known/cloudflare-access-protected-resource/figma');
    assert.equal(scoped.status, 200);
    assert.equal((await scoped.json()).resource, `${BASE}/figma`);
  });

  await check('does not advertise metadata for unregistered routes', async () => {
    const response = await fetchGateway('/.well-known/oauth-protected-resource/not-a-route');
    assert.equal(response.status, 404);
  });

  await check('serves authorization-server metadata', async () => {
    const response = await fetchGateway('/.well-known/oauth-authorization-server');
    assert.equal(response.status, 200);
    const metadata = await response.json();
    const issuer = 'https://revrebel.cloudflareaccess.com';
    assert.equal(metadata.issuer, issuer);
    assert.equal(metadata.authorization_endpoint, `${issuer}/cdn-cgi/access/oauth/authorization`);
    assert.equal(metadata.token_endpoint, `${issuer}/cdn-cgi/access/oauth/token`);
    assert.equal(metadata.registration_endpoint, `${issuer}/cdn-cgi/access/oauth/registration`);
    assert.equal(metadata.revocation_endpoint, `${issuer}/cdn-cgi/access/oauth/revoke`);
    assert.ok(metadata.grant_types_supported.includes('authorization_code'));
    assert.ok(metadata.grant_types_supported.includes('refresh_token'));
    assert.ok(metadata.token_endpoint_auth_methods_supported.includes('client_secret_post'));
    assert.deepEqual(metadata.code_challenge_methods_supported, ['S256']);
  });

  await check('AS metadata matches the live Cloudflare tenant capture (SYS-11 p4)', async () => {
    const response = await fetchGateway('/.well-known/oauth-authorization-server');
    const metadata = await response.json();
    const captured = readTrace('p4-team-as-metadata.json');
    for (const [field, value] of Object.entries(captured)) {
      assert.deepEqual(metadata[field], value, `AS metadata field "${field}" diverges from the live capture`);
    }
  });

  await check('PRM core fields match the live protected-resource captures (SYS-11 p3/p5/p6)', async () => {
    const response = await fetchGateway('/.well-known/oauth-protected-resource');
    const document = await response.json();
    for (const name of ['p3-prm.json', 'p5-cf-prm.json', 'p6-prm-mcp.json']) {
      const captured = readTrace(name);
      assert.equal(typeof document.resource, 'string');
      assert.ok(document.resource.length > 0, name);
      assert.deepEqual(document.authorization_servers, captured.authorization_servers, name);
    }
  });

  await check('PUBLIC_BASE_URL overrides resource identifiers', async () => {
    const response = await fetchGateway('/.well-known/oauth-protected-resource/linear-mcp', {
      env: { PUBLIC_BASE_URL: 'https://public.mcp.example' },
    });
    assert.equal((await response.json()).resource, 'https://public.mcp.example/linear-mcp');
  });

  await check('unauthenticated route request gets the Access-shaped 401 challenge', async () => {
    const response = await fetchGateway('/linear-mcp', { method: 'POST' });
    assert.equal(response.status, 401);
    const challenge = response.headers.get('WWW-Authenticate');
    assert.ok(challenge, 'missing WWW-Authenticate');
    assert.ok(challenge.startsWith('Bearer realm="OAuth"'), challenge);
    assert.ok(challenge.includes('error="invalid_token"'), challenge);
    assert.ok(
      challenge.includes(`resource_metadata="${BASE}/.well-known/cloudflare-access-protected-resource/linear-mcp"`),
      challenge,
    );
  });

  await check('disabled route answers 403 without evaluating credentials', async () => {
    const response = await fetchGateway('/figma', { method: 'POST' });
    assert.equal(response.status, 403);
    assert.equal((await response.json()).error, 'route_disabled');
  });

  await check('unknown paths 404', async () => {
    const response = await fetchGateway('/nope', { method: 'POST' });
    assert.equal(response.status, 404);
  });

  console.log(`✅ test-gateway-metadata: ${passed} checks passed`);
  return true;
}

runIfMain(import.meta.url, runTests);