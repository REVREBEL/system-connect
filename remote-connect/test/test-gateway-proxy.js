#!/usr/bin/env node

/**
 * End-to-end gateway authorization and proxying (SYS-13).
 *
 * Runs the real Worker fetch handler against a real local HTTP upstream — an
 * unrelated MCP server that implements no OAuth — plus a local JWKS endpoint.
 * Pins the issue's core guarantees:
 *
 * - registered upstreams inherit the gateway's authorization untouched;
 * - client bearer tokens, cookies and Access headers never reach upstreams;
 * - only allowlisted MCP protocol headers are forwarded;
 * - wrong-route, expired and foreign-principal credentials are rejected;
 * - tool policy is enforced on tools/call and tools/list;
 * - identity and upstream-secret injection follow explicit route opt-ins;
 * - missing upstream credentials or an unreachable upstream deny (502).
 *
 * Runs as part of `npm test`, or standalone:
 *   node test/run-all-tests.js test/test-gateway-proxy.js
 */
import assert from 'node:assert';
import http from 'node:http';
import gateway from '../dist/worker/index.js';
import {
  generateTestKey,
  signAssertion,
  assertionPayload,
  jwksDocument,
} from './helpers/gateway-test-keys.js';
import { runIfMain } from './helpers/run-if-main.js';

const ISSUER = 'https://team.example.cloudflareaccess.com';
const BASE = 'https://mcp.example.com';

const key = generateTestKey('proxy-test-key');

/** Start the unrelated local MCP upstream + JWKS endpoint. */
function startUpstream() {
  const received = [];
  const tools = [
    { name: 'echo_alpha', description: 'alpha' },
    { name: 'echo_beta', description: 'beta' },
    { name: 'linear_delete', description: 'destructive' },
  ];
  let down = false;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const record = {
        url: req.url,
        method: req.method,
        headers: { ...req.headers },
        body,
      };
      received.push(record);

      if (req.url === '/certs') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(jwksDocument([key.jwk])));
        return;
      }

      if (down) {
        res.writeHead(503).end('upstream down');
        return;
      }

      let message = null;
      try {
        message = JSON.parse(body);
      } catch {
        message = null;
      }
      const method = message?.method;
      let result;
      if (method === 'initialize') {
        result = {
          protocolVersion: '2025-06-18',
          capabilities: { tools: {} },
          serverInfo: { name: 'unrelated-local-mcp', version: '9.9.9' },
        };
      } else if (method === 'tools/list') {
        result = { tools };
      } else if (method === 'tools/call') {
        result = {
          content: [{ type: 'text', text: `called ${message.params?.name}` }],
        };
      } else {
        result = { echo: true };
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: message?.id ?? null, result }));
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        port,
        received,
        setUpstreamDown: () => { down = true; },
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

function makeEnv(upstreamPort, routeOverrides = {}) {
  const upstream = `http://127.0.0.1:${upstreamPort}/mcp`;
  const routes = [
    {
      path: '/open-mcp',
      aud: 'aud-open',
      upstream,
      allowedPrincipals: ['gary@revrebel.io', '@revrebel.io'],
    },
    {
      path: '/tool-limited',
      aud: 'aud-open',
      upstream,
      allowedPrincipals: ['@revrebel.io'],
      allowedTools: ['echo_*'],
    },
    {
      path: '/other-org',
      aud: 'aud-other-org',
      upstream,
      allowedPrincipals: ['@revrebel.io'],
    },
    {
      path: '/identity',
      aud: 'aud-open',
      upstream,
      allowedPrincipals: ['@revrebel.io'],
      forwardIdentity: true,
    },
    {
      path: '/secret',
      aud: 'aud-open',
      upstream: { url: upstream, authEnv: 'UPSTREAM_SECRET' },
      allowedPrincipals: ['@revrebel.io'],
    },
    {
      path: '/denied-principal',
      aud: 'aud-open',
      upstream,
      allowedPrincipals: ['someone.else@other.example'],
    },
    {
      path: '/deny-only',
      aud: 'aud-open',
      upstream,
      allowedPrincipals: ['@revrebel.io'],
      deniedTools: ['linear_delete'],
    },
    ...Object.values(routeOverrides),
  ];
  return {
    ACCESS_ISSUER_URL: ISSUER,
    ACCESS_JWKS_URL: `http://127.0.0.1:${upstreamPort}/certs`,
    GATEWAY_ROUTES_JSON: JSON.stringify(routes),
  };
}

function token(overrides = {}) {
  return signAssertion({
    privateKey: key.privateKey,
    kid: key.keyId,
    payload: assertionPayload({ iss: ISSUER, aud: 'aud-open', ...overrides }),
  });
}

function post(pathname, body, headers, env) {
  return gateway.fetch(
    new Request(`${BASE}${pathname}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    }),
    env,
    {},
  );
}

async function runTests() {
  let passed = 0;
  const upstream = await startUpstream();
  const env = makeEnv(upstream.port);

  const check = async (name, fn) => {
    try {
      await fn();
      passed += 1;
    } catch (error) {
      console.error(`❌ ${name}:`, error.message);
      throw error;
    } finally {
      upstream.received.length = 0;
    }
  };

  await check('proxies initialize to an unrelated upstream with no OAuth code there', async () => {
    const response = await post(
      '/open-mcp',
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } },
      { 'MCP-Protocol-Version': '2025-06-18', 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    assert.equal(response.status, 200);
    const body = await response.json();
    assert.equal(body.result.serverInfo.name, 'unrelated-local-mcp');
    const seen = upstream.received.at(-1);
    assert.equal(seen.headers['mcp-protocol-version'], '2025-06-18');
  });

  await check('never forwards client credentials or Access headers upstream', async () => {
    await post(
      '/open-mcp',
      { jsonrpc: '2.0', id: 2, method: 'ping' },
      {
        Authorization: 'Bearer client-secret-token',
        Cookie: 'session=should-not-leak',
        'X-Forwarded-For': '1.2.3.4',
        'Cf-Access-Jwt-Assertion': token(),
      },
      env,
    );
    const seen = upstream.received.at(-1);
    assert.equal(seen.headers.authorization, undefined, 'client bearer token leaked upstream');
    assert.equal(seen.headers.cookie, undefined, 'cookie leaked upstream');
    assert.equal(seen.headers['cf-access-jwt-assertion'], undefined, 'access assertion leaked upstream');
    assert.equal(seen.headers['x-forwarded-for'], undefined);
  });

  await check('rejects an opaque bearer token presented as the credential', async () => {
    const response = await post(
      '/open-mcp',
      { jsonrpc: '2.0', id: 3, method: 'ping' },
      { Authorization: 'Bearer oauth:opaque-external-access-token' },
      env,
    );
    assert.equal(response.status, 401);
    assert.ok(response.headers.get('WWW-Authenticate')?.includes('invalid_token'));
    assert.equal(upstream.received.length, 0, 'rejected request must not reach upstream');
  });

  await check('rejects a wrong-route token (audience of another Access app)', async () => {
    const response = await post(
      '/open-mcp',
      { jsonrpc: '2.0', id: 4, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token({ aud: 'aud-figma' }) },
      env,
    );
    assert.equal(response.status, 401);
    assert.equal(upstream.received.length, 0);
  });

  await check('accepts a token whose audience matches a different route only there', async () => {
    const wrongRoute = await post(
      '/open-mcp',
      { jsonrpc: '2.0', id: 5, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token({ aud: 'aud-other-org' }) },
      env,
    );
    assert.equal(wrongRoute.status, 401);
    const rightRoute = await post(
      '/other-org',
      { jsonrpc: '2.0', id: 6, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token({ aud: 'aud-other-org' }) },
      env,
    );
    assert.equal(rightRoute.status, 200);
  });

  await check('rejects expired assertions', async () => {
    const now = Math.floor(Date.now() / 1000);
    const response = await post(
      '/open-mcp',
      { jsonrpc: '2.0', id: 7, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token({ iat: now - 1000, exp: now - 700 }) },
      env,
    );
    assert.equal(response.status, 401);
  });

  await check('rejects principals outside the route allowlist', async () => {
    const response = await post(
      '/denied-principal',
      { jsonrpc: '2.0', id: 8, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token({ email: 'gary@revrebel.io' }) },
      env,
    );
    assert.equal(response.status, 403);
    assert.equal((await response.json()).error, 'forbidden');
    assert.equal(upstream.received.length, 0);
  });

  await check('enforces the tool allowlist on tools/call before the upstream', async () => {
    const allowed = await post(
      '/tool-limited',
      { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'echo_alpha', arguments: {} } },
      { 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    assert.equal(allowed.status, 200);
    assert.match((await allowed.json()).result.content[0].text, /echo_alpha/);

    const denied = await post(
      '/tool-limited',
      { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'linear_delete', arguments: {} } },
      { 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    assert.equal(denied.status, 200); // JSON-RPC errors travel in-band
    const deniedBody = await denied.json();
    assert.equal(deniedBody.error.code, -32001);
    assert.match(deniedBody.error.message, /linear_delete/);
    // Only the allowed call reached the upstream.
    assert.equal(upstream.received.length, 1);
    assert.match(upstream.received[0].body, /echo_alpha/);
  });

  await check('filters tools/list responses to the route allowlist', async () => {
    const response = await post(
      '/tool-limited',
      { jsonrpc: '2.0', id: 11, method: 'tools/list' },
      { 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    assert.equal(response.status, 200);
    const text = await response.text();
    const body = JSON.parse(text);
    const names = body.result.tools.map((tool) => tool.name);
    assert.deepEqual(names, ['echo_alpha', 'echo_beta']);
    // The filtered body must not carry the upstream's stale content-length.
    const declaredLength = Number(response.headers.get('content-length'));
    assert.equal(declaredLength, Buffer.byteLength(text, 'utf8'));
  });

  await check('a denylist-only route also filters tools/list', async () => {
    const response = await post(
      '/deny-only',
      { jsonrpc: '2.0', id: 18, method: 'tools/list' },
      { 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    assert.equal(response.status, 200);
    const body = await response.json();
    const names = body.result.tools.map((tool) => tool.name);
    assert.deepEqual(names, ['echo_alpha', 'echo_beta']);
  });

  await check('injects identity headers only when the route opts in', async () => {
    await post(
      '/open-mcp',
      { jsonrpc: '2.0', id: 12, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    const plain = upstream.received.at(-1);
    assert.equal(plain.headers['x-system-connect-principal'], undefined);

    await post(
      '/identity',
      { jsonrpc: '2.0', id: 13, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token({ email: 'GARY@revrebel.io' }) },
      env,
    );
    const withIdentity = upstream.received.at(-1);
    assert.equal(withIdentity.headers['x-system-connect-principal'], 'gary@revrebel.io');
    assert.equal(withIdentity.headers['x-system-connect-route'], '/identity');
  });

  await check('injects the upstream secret only from provisioned env, else denies', async () => {
    const withSecret = await post(
      '/secret',
      { jsonrpc: '2.0', id: 14, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token() },
      { ...env, UPSTREAM_SECRET: 'provisioned-secret' },
    );
    assert.equal(withSecret.status, 200);
    assert.equal(upstream.received.at(-1).headers.authorization, 'Bearer provisioned-secret');

    const withoutSecret = await post(
      '/secret',
      { jsonrpc: '2.0', id: 15, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    assert.equal(withoutSecret.status, 502);
    assert.equal((await withoutSecret.json()).error, 'upstream_credential_missing');
  });

  await check('denies when the upstream is unreachable', async () => {
    const deadEnv = makeEnv(upstream.port, {
      dead: {
        path: '/dead',
        aud: 'aud-open',
        upstream: 'http://127.0.0.1:1/mcp',
        allowedPrincipals: ['@revrebel.io'],
      },
    });
    const response = await post(
      '/dead',
      { jsonrpc: '2.0', id: 16, method: 'ping' },
      { 'Cf-Access-Jwt-Assertion': token() },
      deadEnv,
    );
    assert.equal(response.status, 502);
    assert.equal((await response.json()).error, 'upstream_unavailable');
  });

  await check('rejects oversized bodies before proxying', async () => {
    const big = 'x'.repeat(1024 * 1024 + 16);
    const response = await gateway.fetch(
      new Request(`${BASE}/open-mcp`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Cf-Access-Jwt-Assertion': token(),
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: 17, method: 'ping', padding: big }),
      }),
      env,
      {},
    );
    assert.equal(response.status, 413);
  });

  await upstream.close();
  console.log(`✅ test-gateway-proxy: ${passed} checks passed`);
  return true;
}

runIfMain(import.meta.url, runTests);