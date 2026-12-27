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
 * - tool policy is enforced on tools/call and tools/list (JSON and SSE),
 *   failing closed when the policy cannot be enforced;
 * - Origin is validated against the allowlist (MCP Streamable HTTP);
 * - upstream sessions are bound to principal + route + upstream and enforced
 *   on POST/GET/DELETE/resume, including multi-principal replay attempts;
 * - identity and upstream-secret injection follow explicit route opt-ins;
 * - missing upstream credentials or an unreachable upstream deny (502).
 *
 * Runs as part of `npm test`, or standalone:
 *   node test/run-all-tests.js test/test-gateway-proxy.js
 */
import assert from 'node:assert';
import http from 'node:http';
import gateway from '../dist/worker/index.js';
import { sessionRegistry, memorySessionStore } from '../dist/worker/sessions.js';
import { SessionRegistryDO } from '../dist/worker/sessions-do.js';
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

// Every route binds its own Access application audience: config now rejects
// reused audiences, because reuse would silently break route-token isolation.
const ROUTE_AUD = {
  '/open-mcp': 'aud-open',
  '/tool-limited': 'aud-tool-limited',
  '/other-org': 'aud-other-org',
  '/identity': 'aud-identity',
  '/secret': 'aud-secret',
  '/denied-principal': 'aud-denied-principal',
  '/deny-only': 'aud-deny-only',
  '/sse-route': 'aud-sse',
  '/sse-bad-route': 'aud-sse-bad',
  '/sse-priming': 'aud-sse-priming',
  '/builtin-origin': 'aud-builtin-origin',
  '/split-route': 'aud-split',
  '/cr-route': 'aud-cr',
};

/** Start the unrelated local MCP upstream + JWKS endpoint. */
function startUpstream() {
  const received = [];
  const tools = [
    { name: 'echo_alpha', description: 'alpha' },
    { name: 'echo_beta', description: 'beta' },
    { name: 'linear_delete', description: 'destructive' },
  ];
  let down = false;
  let sessionCounter = 0;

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

      if (req.url === '/sse-mcp' || req.url === '/sse-bad') {
        // tools/list discovery delivered as Server-Sent Events.
        let payload;
        if (req.url === '/sse-bad') {
          payload = 'not-json{{{';
        } else {
          let message = null;
          try {
            message = JSON.parse(body);
          } catch {
            message = null;
          }
          payload = JSON.stringify({
            jsonrpc: '2.0',
            id: message?.id ?? null,
            result: { tools },
          });
        }
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        res.end(`event: message\r\ndata: ${payload}\r\n\r\n`);
        return;
      }

      if (req.url === '/sse-split' || req.url === '/sse-cr') {
        // A fresh initialize gets a session id so the GET-resume leg of the
        // test can bind; everything else streams multi-event SSE.
        let initMessage = null;
        try {
          initMessage = JSON.parse(body);
        } catch {
          initMessage = null;
        }
        if (req.method === 'POST' && initMessage?.method === 'initialize' && !req.headers['mcp-session-id']) {
          sessionCounter += 1;
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'mcp-session-id': `sess-split-${sessionCounter}`,
          });
          res.end(JSON.stringify({
            jsonrpc: '2.0',
            id: initMessage.id ?? null,
            result: {
              protocolVersion: '2025-06-18',
              capabilities: { tools: {} },
              serverInfo: { name: 'unrelated-local-mcp', version: '9.9.9' },
            },
          }));
          return;
        }
        // Multi-event SSE written byte-by-byte so chunks split at every
        // byte boundary: /sse-split uses CRLF, /sse-cr uses lone CR endings.
        const term = req.url === '/sse-split' ? '\r\n' : '\r';
        const events = [
          `event: message${term}data: ${JSON.stringify({
            jsonrpc: '2.0',
            method: 'notifications/progress',
            params: { progress: 1 },
          })}${term}${term}`,
          `event: message${term}data: ${JSON.stringify({
            jsonrpc: '2.0',
            id: 7,
            result: { tools },
          })}${term}${term}`,
        ].join('');
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        const bytes = [...Buffer.from(events, 'utf8')];
        let index = 0;
        const step = () => {
          if (index >= bytes.length) {
            res.end();
            return;
          }
          res.write(Buffer.from([bytes[index]]));
          index += 1;
          setTimeout(step, 0);
        };
        step();
        return;
      }

      if (req.url === '/sse-priming') {
        // MCP 2025-11-25 recommends an empty-data priming frame (id, no
        // payload) before the discovery answer.
        let message = null;
        try {
          message = JSON.parse(body);
        } catch {
          message = null;
        }
        const payload = JSON.stringify({
          jsonrpc: '2.0',
          id: message?.id ?? null,
          result: { tools },
        });
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        res.end(`id: 1\r\ndata:\r\n\r\nevent: message\r\ndata: ${payload}\r\n\r\n`);
        return;
      }

      if (down) {
        res.writeHead(503).end('upstream down');
        return;
      }

      // Session-issuing behavior: a fresh initialize gets an id; the same id
      // is never reissued, so principals always get distinct sessions.
      let message = null;
      try {
        message = JSON.parse(body);
      } catch {
        message = null;
      }
      const method = message?.method;

      if (req.method === 'GET') {
        // Simulate a resumed stream: replay an earlier tools/list result
        // (with the denied tool included) followed by a keep-alive comment.
        const replay = JSON.stringify({
          jsonrpc: '2.0',
          id: 5,
          result: { tools },
        });
        res.writeHead(200, { 'Content-Type': 'text/event-stream' });
        res.end(`event: message\r\ndata: ${replay}\r\n\r\n: keep-alive\r\n\r\n`);
        return;
      }
      if (req.method === 'DELETE') {
        res.writeHead(204).end();
        return;
      }

      const headers = { 'Content-Type': 'application/json' };
      if (method === 'initialize' && !req.headers['mcp-session-id']) {
        sessionCounter += 1;
        headers['mcp-session-id'] = `sess-${sessionCounter}`;
      }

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
      res.writeHead(200, headers);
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
  const mcp = `http://127.0.0.1:${upstreamPort}/mcp`;
  const routes = [
    {
      path: '/open-mcp',
      aud: ROUTE_AUD['/open-mcp'],
      upstream: mcp,
      allowedPrincipals: ['gary@revrebel.io', '@revrebel.io'],
    },
    {
      path: '/tool-limited',
      aud: ROUTE_AUD['/tool-limited'],
      upstream: mcp,
      allowedPrincipals: ['@revrebel.io'],
      allowedTools: ['echo_*'],
    },
    {
      path: '/other-org',
      aud: ROUTE_AUD['/other-org'],
      upstream: mcp,
      allowedPrincipals: ['@revrebel.io'],
    },
    {
      path: '/identity',
      aud: ROUTE_AUD['/identity'],
      upstream: mcp,
      allowedPrincipals: ['@revrebel.io'],
      forwardIdentity: true,
    },
    {
      path: '/secret',
      aud: ROUTE_AUD['/secret'],
      upstream: { url: mcp, authEnv: 'UPSTREAM_SECRET' },
      allowedPrincipals: ['@revrebel.io'],
    },
    {
      path: '/denied-principal',
      aud: ROUTE_AUD['/denied-principal'],
      upstream: mcp,
      allowedPrincipals: ['someone.else@other.example'],
    },
    {
      path: '/deny-only',
      aud: ROUTE_AUD['/deny-only'],
      upstream: mcp,
      allowedPrincipals: ['@revrebel.io'],
      deniedTools: ['linear_delete'],
    },
    {
      path: '/sse-route',
      aud: ROUTE_AUD['/sse-route'],
      upstream: `http://127.0.0.1:${upstreamPort}/sse-mcp`,
      allowedPrincipals: ['@revrebel.io'],
      allowedTools: ['echo_*'],
    },
    {
      path: '/sse-bad-route',
      aud: ROUTE_AUD['/sse-bad-route'],
      upstream: `http://127.0.0.1:${upstreamPort}/sse-bad`,
      allowedPrincipals: ['@revrebel.io'],
      deniedTools: ['linear_delete'],
    },
    {
      path: '/sse-priming',
      aud: ROUTE_AUD['/sse-priming'],
      upstream: `http://127.0.0.1:${upstreamPort}/sse-priming`,
      allowedPrincipals: ['@revrebel.io'],
      allowedTools: ['echo_*'],
    },
    {
      path: '/builtin-origin',
      aud: ROUTE_AUD['/builtin-origin'],
      upstream: 'builtin',
      allowedPrincipals: ['@revrebel.io'],
    },
    {
      path: '/split-route',
      aud: ROUTE_AUD['/split-route'],
      upstream: `http://127.0.0.1:${upstreamPort}/sse-split`,
      allowedPrincipals: ['@revrebel.io'],
      allowedTools: ['echo_*'],
    },
    {
      path: '/cr-route',
      aud: ROUTE_AUD['/cr-route'],
      upstream: `http://127.0.0.1:${upstreamPort}/sse-cr`,
      allowedPrincipals: ['@revrebel.io'],
      allowedTools: ['echo_*'],
    },
    ...Object.values(routeOverrides),
  ];
  return {
    ACCESS_ISSUER_URL: ISSUER,
    ACCESS_JWKS_URL: `http://127.0.0.1:${upstreamPort}/certs`,
    GATEWAY_ROUTES_JSON: JSON.stringify(routes),
    // Explicit opt-in for the single-isolate memory fallback (production
    // binds the SESSION_REGISTRY Durable Object instead).
    GATEWAY_ALLOW_MEMORY_SESSIONS: 'true',
  };
}

/** A valid assertion for `routePath` (defaults to /open-mcp). */
function token(routePath = '/open-mcp', overrides = {}) {
  return signAssertion({
    privateKey: key.privateKey,
    kid: key.keyId,
    payload: assertionPayload({
      iss: ISSUER,
      aud: ROUTE_AUD[routePath] ?? 'aud-unconfigured',
      ...overrides,
    }),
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

function get(pathname, headers, env) {
  return gateway.fetch(new Request(`${BASE}${pathname}`, { method: 'GET', headers }), env, {});
}

function remove(pathname, headers, env) {
  return gateway.fetch(new Request(`${BASE}${pathname}`, { method: 'DELETE', headers }), env, {});
}

const PING = { jsonrpc: '2.0', id: 99, method: 'ping' };
const INITIALIZE = {
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: { protocolVersion: '2025-06-18' },
};

async function runTests() {
  let passed = 0;
  const upstream = await startUpstream();
  const env = makeEnv(upstream.port);

  const check = async (name, fn) => {
    try {
      upstream.received.length = 0;
      sessionRegistry.clear();
      await fn();
      passed += 1;
    } catch (error) {
      console.error(`❌ ${name}:`, error.message);
      throw error;
    }
  };

  await check('proxies initialize to an unrelated upstream with no OAuth code there', async () => {
    const response = await post(
      '/open-mcp',
      INITIALIZE,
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
      PING,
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

  await check('validates Origin and forwards it only when allowed', async () => {
    const evil = await post(
      '/open-mcp',
      PING,
      { Origin: 'https://evil.example', 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    assert.equal(evil.status, 403);
    assert.equal((await evil.json()).error, 'origin_not_allowed');
    assert.equal(upstream.received.length, 0, 'rejected Origin must not reach upstream');

    const same = await post(
      '/open-mcp',
      PING,
      { Origin: BASE, 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    assert.equal(same.status, 200);
    assert.equal(upstream.received.at(-1).headers.origin, BASE, 'allowed Origin must be forwarded');

    const partnerEnv = { ...env, GATEWAY_ALLOWED_ORIGINS: 'https://partner.example' };
    const partner = await post(
      '/open-mcp',
      PING,
      { Origin: 'https://partner.example', 'Cf-Access-Jwt-Assertion': token() },
      partnerEnv,
    );
    assert.equal(partner.status, 200);
    const sameOriginDenied = await post(
      '/open-mcp',
      PING,
      { Origin: BASE, 'Cf-Access-Jwt-Assertion': token() },
      partnerEnv,
    );
    assert.equal(sameOriginDenied.status, 403, 'explicit allowlist replaces the same-origin default');
  });

  await check('rejects an opaque bearer token presented as the credential', async () => {
    const response = await post(
      '/open-mcp',
      PING,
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
      PING,
      { 'Cf-Access-Jwt-Assertion': token('/open-mcp', { aud: 'aud-figma' }) },
      env,
    );
    assert.equal(response.status, 401);
    assert.equal(upstream.received.length, 0);
  });

  await check('accepts a token whose audience matches a different route only there', async () => {
    const wrongRoute = await post(
      '/open-mcp',
      PING,
      { 'Cf-Access-Jwt-Assertion': token('/open-mcp', { aud: ROUTE_AUD['/other-org'] }) },
      env,
    );
    assert.equal(wrongRoute.status, 401);
    const rightRoute = await post(
      '/other-org',
      PING,
      { 'Cf-Access-Jwt-Assertion': token('/other-org') },
      env,
    );
    assert.equal(rightRoute.status, 200);
  });

  await check('rejects expired assertions', async () => {
    const now = Math.floor(Date.now() / 1000);
    const response = await post(
      '/open-mcp',
      PING,
      { 'Cf-Access-Jwt-Assertion': token('/open-mcp', { iat: now - 1000, exp: now - 700 }) },
      env,
    );
    assert.equal(response.status, 401);
  });

  await check('rejects principals outside the route allowlist', async () => {
    const response = await post(
      '/denied-principal',
      PING,
      { 'Cf-Access-Jwt-Assertion': token('/denied-principal', { email: 'gary@revrebel.io' }) },
      env,
    );
    assert.equal(response.status, 403);
    assert.equal((await response.json()).error, 'forbidden');
    assert.equal(upstream.received.length, 0);
  });

  await check('binds upstream sessions to principal+route+upstream and enforces every method', async () => {
    const alice = token('/open-mcp', { email: 'gary@revrebel.io', sub: 'subject-alice' });
    const bob = token('/open-mcp', { email: 'bob@revrebel.io', sub: 'subject-bob' });

    const initA = await post('/open-mcp', INITIALIZE, { 'Cf-Access-Jwt-Assertion': alice }, env);
    const sessionA = initA.headers.get('mcp-session-id');
    assert.ok(sessionA, 'upstream session id must be surfaced to the client');

    const initB = await post('/open-mcp', INITIALIZE, { 'Cf-Access-Jwt-Assertion': bob }, env);
    const sessionB = initB.headers.get('mcp-session-id');
    assert.ok(sessionB && sessionB !== sessionA, 'principals get distinct sessions');

    // Bob replays Alice's session id: refused, upstream untouched.
    const before = upstream.received.length;
    const stolen = await post(
      '/open-mcp',
      { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'echo_alpha', arguments: {} } },
      { 'Cf-Access-Jwt-Assertion': bob, 'Mcp-Session-Id': sessionA },
      env,
    );
    assert.equal(stolen.status, 403);
    assert.equal((await stolen.json()).error, 'session_forbidden');
    assert.equal(upstream.received.length, before, 'stolen session must not reach upstream');

    // Each principal works with their own session.
    const ownB = await post(
      '/open-mcp',
      PING,
      { 'Cf-Access-Jwt-Assertion': bob, 'Mcp-Session-Id': sessionB },
      env,
    );
    assert.equal(ownB.status, 200);

    // Unknown session id fails closed on POST and on GET resume.
    const unknownPost = await post(
      '/open-mcp',
      PING,
      { 'Cf-Access-Jwt-Assertion': alice, 'Mcp-Session-Id': 'sess-424242' },
      env,
    );
    assert.equal(unknownPost.status, 404);
    assert.equal((await unknownPost.json()).error, 'unknown_session');

    const stolenGet = await get(
      '/open-mcp',
      { 'Cf-Access-Jwt-Assertion': bob, 'Mcp-Session-Id': sessionA, 'Last-Event-ID': '42' },
      env,
    );
    assert.equal(stolenGet.status, 403);
    const unknownGet = await get(
      '/open-mcp',
      { 'Cf-Access-Jwt-Assertion': alice, 'Mcp-Session-Id': 'sess-424242' },
      env,
    );
    assert.equal(unknownGet.status, 404);

    // DELETE terminates Alice's session; it no longer resolves afterwards.
    const deleted = await remove(
      '/open-mcp',
      { 'Cf-Access-Jwt-Assertion': alice, 'Mcp-Session-Id': sessionA },
      env,
    );
    assert.equal(deleted.status, 204);
    const afterDelete = await post(
      '/open-mcp',
      PING,
      { 'Cf-Access-Jwt-Assertion': alice, 'Mcp-Session-Id': sessionA },
      env,
    );
    assert.equal(afterDelete.status, 404);
    // Bob's session is untouched by Alice's termination.
    const bobAfter = await post(
      '/open-mcp',
      PING,
      { 'Cf-Access-Jwt-Assertion': bob, 'Mcp-Session-Id': sessionB },
      env,
    );
    assert.equal(bobAfter.status, 200);
  });

  await check('a session cannot cross routes even for the same principal', async () => {
    const assertion = token('/open-mcp');
    const init = await post('/open-mcp', INITIALIZE, { 'Cf-Access-Jwt-Assertion': assertion }, env);
    const session = init.headers.get('mcp-session-id');
    assert.ok(session);
    // Same principal, different route (different upstream session namespace):
    // the id is unknown there, so it fails closed rather than resolving.
    const crossRoute = await post(
      '/other-org',
      PING,
      { 'Cf-Access-Jwt-Assertion': token('/other-org'), 'Mcp-Session-Id': session },
      env,
    );
    assert.equal(crossRoute.status, 404);
  });

  await check('enforces the tool allowlist on tools/call before the upstream', async () => {
    const allowed = await post(
      '/tool-limited',
      { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'echo_alpha', arguments: {} } },
      { 'Cf-Access-Jwt-Assertion': token('/tool-limited') },
      env,
    );
    assert.equal(allowed.status, 200);
    assert.match((await allowed.json()).result.content[0].text, /echo_alpha/);

    const denied = await post(
      '/tool-limited',
      { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'linear_delete', arguments: {} } },
      { 'Cf-Access-Jwt-Assertion': token('/tool-limited') },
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
      { 'Cf-Access-Jwt-Assertion': token('/tool-limited') },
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

  await check('filters tools/list delivered as SSE and fails closed on garbage', async () => {
    const filtered = await post(
      '/sse-route',
      { jsonrpc: '2.0', id: 20, method: 'tools/list' },
      { 'Cf-Access-Jwt-Assertion': token('/sse-route') },
      env,
    );
    assert.equal(filtered.status, 200);
    assert.match(filtered.headers.get('content-type') ?? '', /text\/event-stream/);
    const sseText = await filtered.text();
    // The shared incremental parser normalizes line endings to LF.
    const dataLine = sseText.split(/\r?\n/).find((line) => line.startsWith('data: '));
    assert.ok(dataLine, 'SSE data line missing');
    const parsed = JSON.parse(dataLine.slice('data: '.length));
    const names = parsed.result.tools.map((tool) => tool.name);
    assert.deepEqual(names, ['echo_alpha', 'echo_beta'], 'denied tools must not be advertised over SSE');

    const bad = await post(
      '/sse-bad-route',
      { jsonrpc: '2.0', id: 21, method: 'tools/list' },
      { 'Cf-Access-Jwt-Assertion': token('/sse-bad-route') },
      env,
    );
    assert.equal(bad.status, 502);
    assert.equal((await bad.json()).error, 'tools_policy_unenforceable');
  });

  await check('preserves SSE priming frames on tools/list', async () => {
    const response = await post(
      '/sse-priming',
      { jsonrpc: '2.0', id: 30, method: 'tools/list' },
      { 'Cf-Access-Jwt-Assertion': token('/sse-priming') },
      env,
    );
    assert.equal(response.status, 200, 'empty-data priming frames must not fail closed');
    const text = await response.text();
    assert.match(text, /id: 1/, 'priming frame id preserved');
    assert.match(text, /data:\r?\n/, 'empty-data priming line preserved');
    const dataLines = text.split(/\r?\n/).filter((line) => line.startsWith('data: ') && line.slice(6).trim().length > 0);
    assert.equal(dataLines.length, 1);
    const parsed = JSON.parse(dataLines[0].slice(6));
    assert.deepEqual(parsed.result.tools.map((tool) => tool.name), ['echo_alpha', 'echo_beta']);
  });

  await check('filters split-chunk SSE streams (CRLF across chunk boundaries)', async () => {
    const toolsList = { jsonrpc: '2.0', id: 40, method: 'tools/list' };

    // Buffered leg: POST tools/list over the byte-split CRLF stream.
    const posted = await post(
      '/split-route',
      toolsList,
      { 'Cf-Access-Jwt-Assertion': token('/split-route') },
      env,
    );
    assert.equal(posted.status, 200);
    const postedText = await posted.text();
    assert.ok(!postedText.includes('linear_delete'), 'denied tool leaked through split CRLF chunks');
    assert.ok(postedText.includes('echo_alpha') && postedText.includes('echo_beta'));
    assert.ok(postedText.includes('notifications/progress'), 'non-tool events must survive filtering');

    // Streaming leg: GET resume over the same byte-split stream.
    const init = await post(
      '/split-route',
      INITIALIZE,
      { 'Cf-Access-Jwt-Assertion': token('/split-route') },
      env,
    );
    const session = init.headers.get('mcp-session-id');
    assert.ok(session);
    const resumed = await get(
      '/split-route',
      {
        'Cf-Access-Jwt-Assertion': token('/split-route'),
        'Mcp-Session-Id': session,
        'Last-Event-ID': '7',
      },
      env,
    );
    assert.equal(resumed.status, 200);
    const resumedText = await resumed.text();
    assert.ok(!resumedText.includes('linear_delete'), 'denied tool leaked through the streamed split');
    assert.ok(resumedText.includes('echo_alpha') && resumedText.includes('echo_beta'));
    assert.ok(resumedText.includes('notifications/progress'), 'non-tool events must survive streamed filtering');
  });

  await check('filters CR-only line endings', async () => {
    const posted = await post(
      '/cr-route',
      { jsonrpc: '2.0', id: 41, method: 'tools/list' },
      { 'Cf-Access-Jwt-Assertion': token('/cr-route') },
      env,
    );
    assert.equal(posted.status, 200);
    const postedText = await posted.text();
    assert.ok(!postedText.includes('linear_delete'), 'denied tool leaked through CR-only endings');
    assert.ok(postedText.includes('echo_alpha') && postedText.includes('echo_beta'));
    assert.ok(postedText.includes('notifications/progress'));

    const init = await post(
      '/cr-route',
      INITIALIZE,
      { 'Cf-Access-Jwt-Assertion': token('/cr-route') },
      env,
    );
    const session = init.headers.get('mcp-session-id');
    assert.ok(session);
    const resumed = await get(
      '/cr-route',
      {
        'Cf-Access-Jwt-Assertion': token('/cr-route'),
        'Mcp-Session-Id': session,
        'Last-Event-ID': '7',
      },
      env,
    );
    assert.equal(resumed.status, 200);
    const resumedText = await resumed.text();
    assert.ok(!resumedText.includes('linear_delete'), 'denied tool leaked through streamed CR-only endings');
    assert.ok(resumedText.includes('echo_alpha'));
  });

  await check('filters resumed GET replays by route policy', async () => {
    const init = await post(
      '/tool-limited',
      INITIALIZE,
      { 'Cf-Access-Jwt-Assertion': token('/tool-limited') },
      env,
    );
    const session = init.headers.get('mcp-session-id');
    assert.ok(session);

    // The upstream replays an earlier tools/list result containing the
    // denied tool; the resumed stream must come back filtered.
    const resume = await get(
      '/tool-limited',
      {
        'Cf-Access-Jwt-Assertion': token('/tool-limited'),
        'Mcp-Session-Id': session,
        'Last-Event-ID': '42',
      },
      env,
    );
    assert.equal(resume.status, 200);
    const text = await resume.text();
    assert.ok(!text.includes('linear_delete'), 'denied tool leaked in the resumed replay');
    const dataLines = text.split('\n').filter((line) => line.startsWith('data: ') && line.slice(6).trim().length > 0);
    assert.equal(dataLines.length, 1);
    const parsed = JSON.parse(dataLines[0].slice(6));
    assert.deepEqual(parsed.result.tools.map((tool) => tool.name), ['echo_alpha', 'echo_beta']);
    assert.ok(text.includes(': keep-alive'), 'stream framing preserved');
  });

  await check('refuses Last-Event-ID without a bound session', async () => {
    const unbound = await get(
      '/tool-limited',
      { 'Cf-Access-Jwt-Assertion': token('/tool-limited'), 'Last-Event-ID': '42' },
      env,
    );
    assert.equal(unbound.status, 400);
    assert.equal((await unbound.json()).error, 'unbound_resume');
    assert.equal(upstream.received.length, 0, 'unbound resume must not reach upstream');
  });

  await check('rejects disallowed Origin before builtin dispatch', async () => {
    const response = await post(
      '/builtin-origin',
      INITIALIZE,
      { Origin: 'https://evil.example', 'Cf-Access-Jwt-Assertion': token('/builtin-origin') },
      env,
    );
    assert.equal(response.status, 403);
    assert.equal((await response.json()).error, 'origin_not_allowed');
    assert.equal(upstream.received.length, 0);
  });

  await check('sessions survive across Worker instances through the durable store', async () => {
    // A Durable-Object-backed store is shared across isolates: a session
    // captured by one Worker invocation resolves on another.
    const store = new Map();
    const doState = {
      storage: {
        async get(key) { return store.has(key) ? structuredClone(store.get(key)) : undefined; },
        async put(key, value) { store.set(key, structuredClone(value)); },
        async delete(key) { return store.delete(key); },
      },
    };
    const doInstance = new SessionRegistryDO(doState, {});
    const durableEnv = {
      ...env,
      SESSION_REGISTRY: {
        idFromName: () => 'shared-sessions',
        get: () => ({
          fetch: (input, init) => doInstance.fetch(new Request(typeof input === 'string' ? input : input.url, init)),
        }),
      },
    };

    const init = await post('/open-mcp', INITIALIZE, { 'Cf-Access-Jwt-Assertion': token() }, durableEnv);
    const session = init.headers.get('mcp-session-id');
    assert.ok(session);
    assert.equal(store.size, 1, 'binding must live in the durable store, not isolate memory');
    assert.equal(memorySessionStore.size, 0);

    // A second Worker invocation (simulated separate isolate) resolves it.
    const resumed = await post(
      '/open-mcp',
      PING,
      { 'Cf-Access-Jwt-Assertion': token(), 'Mcp-Session-Id': session },
      durableEnv,
    );
    assert.equal(resumed.status, 200);
  });

  await check('a denylist-only route also filters tools/list', async () => {
    const response = await post(
      '/deny-only',
      { jsonrpc: '2.0', id: 18, method: 'tools/list' },
      { 'Cf-Access-Jwt-Assertion': token('/deny-only') },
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
      PING,
      { 'Cf-Access-Jwt-Assertion': token() },
      env,
    );
    const plain = upstream.received.at(-1);
    assert.equal(plain.headers['x-system-connect-principal'], undefined);

    await post(
      '/identity',
      PING,
      { 'Cf-Access-Jwt-Assertion': token('/identity', { email: 'GARY@revrebel.io' }) },
      env,
    );
    const withIdentity = upstream.received.at(-1);
    assert.equal(withIdentity.headers['x-system-connect-principal'], 'gary@revrebel.io');
    assert.equal(withIdentity.headers['x-system-connect-route'], '/identity');
  });

  await check('injects the upstream secret only from provisioned env, else denies', async () => {
    const withSecret = await post(
      '/secret',
      PING,
      { 'Cf-Access-Jwt-Assertion': token('/secret') },
      { ...env, UPSTREAM_SECRET: 'provisioned-secret' },
    );
    assert.equal(withSecret.status, 200);
    assert.equal(upstream.received.at(-1).headers.authorization, 'Bearer provisioned-secret');

    const withoutSecret = await post(
      '/secret',
      PING,
      { 'Cf-Access-Jwt-Assertion': token('/secret') },
      env,
    );
    assert.equal(withoutSecret.status, 502);
    assert.equal((await withoutSecret.json()).error, 'upstream_credential_missing');
  });

  await check('denies when the upstream is unreachable', async () => {
    const deadEnv = makeEnv(upstream.port, {
      dead: {
        path: '/dead',
        aud: 'aud-dead',
        upstream: 'http://127.0.0.1:1/mcp',
        allowedPrincipals: ['@revrebel.io'],
      },
    });
    const response = await post(
      '/dead',
      PING,
      { 'Cf-Access-Jwt-Assertion': signAssertion({
        privateKey: key.privateKey,
        kid: key.keyId,
        payload: assertionPayload({ iss: ISSUER, aud: 'aud-dead' }),
      }) },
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