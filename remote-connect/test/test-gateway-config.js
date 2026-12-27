#!/usr/bin/env node

/**
 * Gateway route configuration parsing (SYS-13).
 *
 * The authorization layer is configuration-driven: these tests pin the env
 * contract (ACCESS_TEAM_DOMAIN, GATEWAY_ROUTES_JSON, overrides), the
 * deny-by-default validation rules, and route matching.
 *
 * Runs as part of `npm test`, or standalone:
 *   node test/run-all-tests.js test/test-gateway-config.js
 */
import assert from 'node:assert';
import { parseGatewayConfig, matchRoute } from '../dist/worker/auth/config.js';
import { runIfMain } from './helpers/run-if-main.js';

const BASE_ENV = {
  ACCESS_TEAM_DOMAIN: 'revrebel.cloudflareaccess.com',
  GATEWAY_ROUTES_JSON: JSON.stringify([
    {
      path: '/linear-mcp',
      aud: 'aud-linear',
      upstream: 'https://linear.example.com/mcp',
      allowedPrincipals: ['gary@revrebel.io', '@revrebel.io'],
    },
    {
      path: '/remote-connect',
      aud: 'aud-remote',
      upstream: { url: 'https://remote.example.com/mcp', authEnv: 'REMOTE_UPSTREAM_SECRET' },
      allowedPrincipals: ['@revrebel.io'],
      allowedTools: ['*'],
      deniedTools: ['delete_*'],
      forwardIdentity: true,
    },
    {
      path: '/builtin',
      aud: 'aud-builtin',
      upstream: 'builtin',
      allowedPrincipals: ['ops@revrebel.io'],
      enabled: false,
    },
  ]),
};

async function runTests() {
  let passed = 0;
  const check = (name, fn) => {
    try {
      fn();
      passed += 1;
    } catch (error) {
      console.error(`❌ ${name}:`, error.message);
      throw error;
    }
  };

  check('parses a valid configuration', () => {
    const result = parseGatewayConfig(BASE_ENV);
    assert.equal(result.ok, true, result.errors.join('; '));
    const config = result.config;
    assert.equal(config.issuer, 'https://revrebel.cloudflareaccess.com');
    assert.equal(config.jwksUrl, 'https://revrebel.cloudflareaccess.com/cdn-cgi/access/certs');
    assert.equal(config.clockSkewSeconds, 30);
    assert.equal(config.routes.length, 3);
    const linear = config.routes[0];
    assert.equal(linear.path, '/linear-mcp');
    assert.equal(linear.aud, 'aud-linear');
    assert.deepEqual(linear.upstream, { kind: 'proxy', url: 'https://linear.example.com/mcp' });
    assert.deepEqual(linear.allowedPrincipals, ['gary@revrebel.io', '@revrebel.io']);
    assert.equal(linear.enabled, true);
    assert.equal(linear.forwardIdentity, false);
    const remote = config.routes[1];
    assert.deepEqual(remote.upstream, {
      kind: 'proxy',
      url: 'https://remote.example.com/mcp',
      authEnv: 'REMOTE_UPSTREAM_SECRET',
    });
    assert.deepEqual(remote.deniedTools, ['delete_*']);
    assert.equal(remote.forwardIdentity, true);
    const builtin = config.routes[2];
    assert.deepEqual(builtin.upstream, { kind: 'builtin' });
    assert.equal(builtin.enabled, false);
  });

  check('normalizes route paths (trailing slash, case of team domain)', () => {
    const env = {
      ...BASE_ENV,
      ACCESS_TEAM_DOMAIN: 'https://Team.Example.cloudflareaccess.com/',
      GATEWAY_ROUTES_JSON: JSON.stringify([{
        path: '/figma/',
        aud: 'a',
        upstream: 'builtin',
        allowedPrincipals: ['@example.com'],
      }]),
    };
    const result = parseGatewayConfig(env);
    assert.equal(result.ok, true);
    assert.equal(result.config.issuer, 'https://Team.Example.cloudflareaccess.com');
    assert.equal(result.config.routes[0].path, '/figma');
  });

  check('honors issuer/JWKS/base-URL/skew overrides', () => {
    const env = {
      ...BASE_ENV,
      ACCESS_ISSUER_URL: 'https://custom.issuer.example',
      ACCESS_JWKS_URL: 'https://keys.example/jwks',
      PUBLIC_BASE_URL: 'https://mcp.example.com/',
      GATEWAY_CLOCK_SKEW_SECONDS: '5',
    };
    const result = parseGatewayConfig(env);
    assert.equal(result.ok, true);
    assert.equal(result.config.issuer, 'https://custom.issuer.example');
    assert.equal(result.config.jwksUrl, 'https://keys.example/jwks');
    assert.equal(result.config.publicBaseUrl, 'https://mcp.example.com');
    assert.equal(result.config.clockSkewSeconds, 5);
  });

  check('rejects missing team domain and issuer', () => {
    const result = parseGatewayConfig({ GATEWAY_ROUTES_JSON: '[]' });
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes('ACCESS_TEAM_DOMAIN')));
  });

  check('rejects non-https issuer', () => {
    const result = parseGatewayConfig({ ...BASE_ENV, ACCESS_ISSUER_URL: 'http://team.example' });
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes('https')));
  });

  check('rejects missing or empty routes', () => {
    assert.equal(parseGatewayConfig({ ACCESS_TEAM_DOMAIN: 't.example' }).ok, false);
    const empty = parseGatewayConfig({ ...BASE_ENV, GATEWAY_ROUTES_JSON: '[]' });
    assert.equal(empty.ok, false);
    const badJson = parseGatewayConfig({ ...BASE_ENV, GATEWAY_ROUTES_JSON: '{not json' });
    assert.equal(badJson.ok, false);
    const notArray = parseGatewayConfig({ ...BASE_ENV, GATEWAY_ROUTES_JSON: '{}' });
    assert.equal(notArray.ok, false);
  });

  check('deny by default: route without principals is invalid', () => {
    const env = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/x', aud: 'a', upstream: 'builtin', allowedPrincipals: [] },
      ]),
    };
    const result = parseGatewayConfig(env);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes('allowedPrincipals')));
  });

  check('rejects malformed principals', () => {
    const env = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/x', aud: 'a', upstream: 'builtin', allowedPrincipals: ['not-an-email'] },
      ]),
    };
    assert.equal(parseGatewayConfig(env).ok, false);
    const badDomain = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/x', aud: 'a', upstream: 'builtin', allowedPrincipals: ['@bad domain!'] },
      ]),
    };
    assert.equal(parseGatewayConfig(badDomain).ok, false);
  });

  check('requires aud on every route', () => {
    const env = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/x', upstream: 'builtin', allowedPrincipals: ['@example.com'] },
      ]),
    };
    const result = parseGatewayConfig(env);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes('aud')));
  });

  check('rejects non-https non-loopback upstreams', () => {
    const env = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/x', aud: 'a', upstream: 'http://linear.example.com/mcp', allowedPrincipals: ['@e.com'] },
      ]),
    };
    assert.equal(parseGatewayConfig(env).ok, false);
    const relative = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/x', aud: 'a', upstream: '/mcp', allowedPrincipals: ['@e.com'] },
      ]),
    };
    assert.equal(parseGatewayConfig(relative).ok, false);
  });

  check('allows loopback http upstreams for local development', () => {
    for (const url of ['http://127.0.0.1:8787/mcp', 'http://localhost:8787/mcp', 'http://[::1]:8787/mcp']) {
      const env = {
        ...BASE_ENV,
        GATEWAY_ROUTES_JSON: JSON.stringify([
          { path: '/x', aud: 'a', upstream: url, allowedPrincipals: ['@e.com'] },
        ]),
      };
      const result = parseGatewayConfig(env);
      assert.equal(result.ok, true, `${url}: ${result.errors.join('; ')}`);
      assert.equal(result.config.routes[0].upstream.url, url.endsWith('/') ? url : url);
    }
  });

  check('rejects tool policy on builtin routes (proxy-only enforcement)', () => {
    const withAllow = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/x', aud: 'a', upstream: 'builtin', allowedPrincipals: ['@e.com'], allowedTools: ['*'] },
      ]),
    };
    const result = parseGatewayConfig(withAllow);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes('not supported on builtin')));
    const withDeny = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/x', aud: 'a', upstream: 'builtin', allowedPrincipals: ['@e.com'], deniedTools: ['y'] },
      ]),
    };
    assert.equal(parseGatewayConfig(withDeny).ok, false);
  });

  check('validates ACCESS_JWKS_URL scheme (https, or loopback http)', () => {
    const remoteHttp = { ...BASE_ENV, ACCESS_JWKS_URL: 'http://keys.example.com/certs' };
    assert.equal(parseGatewayConfig(remoteHttp).ok, false);
    const https = { ...BASE_ENV, ACCESS_JWKS_URL: 'https://keys.example.com/certs' };
    assert.equal(parseGatewayConfig(https).ok, true);
    const loopback = { ...BASE_ENV, ACCESS_JWKS_URL: 'http://127.0.0.1:9/certs' };
    assert.equal(parseGatewayConfig(loopback).ok, true);
    const garbage = { ...BASE_ENV, ACCESS_JWKS_URL: 'not-a-url' };
    assert.equal(parseGatewayConfig(garbage).ok, false);
  });

  check('literal null routes JSON is reported as invalid', () => {
    const result = parseGatewayConfig({ ...BASE_ENV, GATEWAY_ROUTES_JSON: 'null' });
    assert.equal(result.ok, false);
    assert.ok(result.errors.length > 0, 'null JSON must carry an error message');
    assert.ok(result.errors.some((e) => e.includes('JSON array')));
  });

  check('normalizes trailing slash on ACCESS_ISSUER_URL override', () => {
    const result = parseGatewayConfig({
      ...BASE_ENV,
      ACCESS_ISSUER_URL: 'https://team.example.cloudflareaccess.com/',
    });
    assert.equal(result.ok, true);
    assert.equal(result.config.issuer, 'https://team.example.cloudflareaccess.com');
  });

  check('rejects audiences reused across routes (route-token isolation)', () => {
    // If two routes shared an Access application audience, a token issued
    // for one route would validate on the other — the isolation SYS-13
    // promises would silently disappear. Config must reject it.
    const env = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/a', aud: 'shared-aud', upstream: 'builtin', allowedPrincipals: ['@e.com'] },
        { path: '/b', aud: 'shared-aud', upstream: 'builtin', allowedPrincipals: ['@e.com'] },
      ]),
    };
    const result = parseGatewayConfig(env);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes('shared-aud') && e.includes('another route')), result.errors.join('; '));
  });

  check('parses GATEWAY_ALLOWED_ORIGINS and rejects malformed entries', () => {
    const ok = parseGatewayConfig({
      ...BASE_ENV,
      GATEWAY_ALLOWED_ORIGINS: 'https://app.example.com, https://admin.example.com:8443/',
    });
    assert.equal(ok.ok, true);
    assert.deepEqual(ok.config.allowedOrigins, ['https://app.example.com', 'https://admin.example.com:8443']);

    const unset = parseGatewayConfig(BASE_ENV);
    assert.deepEqual(unset.config.allowedOrigins, []);

    const withPath = parseGatewayConfig({ ...BASE_ENV, GATEWAY_ALLOWED_ORIGINS: 'https://app.example.com/some/path' });
    assert.equal(withPath.ok, false);
    const garbage = parseGatewayConfig({ ...BASE_ENV, GATEWAY_ALLOWED_ORIGINS: 'not a url' });
    assert.equal(garbage.ok, false);
  });

  check('rejects duplicate route paths', () => {
    const env = {
      ...BASE_ENV,
      GATEWAY_ROUTES_JSON: JSON.stringify([
        { path: '/dup', aud: 'a', upstream: 'builtin', allowedPrincipals: ['@e.com'] },
        { path: '/dup/', aud: 'b', upstream: 'builtin', allowedPrincipals: ['@e.com'] },
      ]),
    };
    const result = parseGatewayConfig(env);
    assert.equal(result.ok, false);
    assert.ok(result.errors.some((e) => e.includes('duplicate')));
  });

  check('rejects invalid skew bounds', () => {
    assert.equal(parseGatewayConfig({ ...BASE_ENV, GATEWAY_CLOCK_SKEW_SECONDS: 'abc' }).ok, false);
    assert.equal(parseGatewayConfig({ ...BASE_ENV, GATEWAY_CLOCK_SKEW_SECONDS: '9999' }).ok, false);
  });

  check('matchRoute finds routes and ignores trailing slashes', () => {
    const { config } = parseGatewayConfig(BASE_ENV);
    assert.equal(matchRoute(config, '/linear-mcp')?.path, '/linear-mcp');
    assert.equal(matchRoute(config, '/linear-mcp/')?.path, '/linear-mcp');
    assert.equal(matchRoute(config, '/nope'), null);
    assert.equal(matchRoute(config, '/'), null);
  });

  console.log(`✅ test-gateway-config: ${passed} checks passed`);
  return true;
}

runIfMain(import.meta.url, runTests);