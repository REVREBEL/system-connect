#!/usr/bin/env node

/**
 * Route principal and tool policy (SYS-13).
 *
 * Pins the deny-by-default semantics: empty allowlists deny everyone, exact
 * emails and `@domain` rules match case-insensitively, tool denylists beat
 * allowlists, and patterns support `*` and `prefix_*`.
 *
 * Runs as part of `npm test`, or standalone:
 *   node test/run-all-tests.js test/test-gateway-policy.js
 */
import assert from 'node:assert';
import { principalAllowed, toolPatternMatches, toolAllowed } from '../dist/worker/auth/policy.js';
import { runIfMain } from './helpers/run-if-main.js';

const PRINCIPAL = { email: 'gary@revrebel.io', subject: 'sub-1', claims: {} };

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

  check('deny by default: empty or missing allowlist denies everyone', () => {
    assert.equal(principalAllowed(PRINCIPAL, []), false);
    assert.equal(principalAllowed(PRINCIPAL, undefined), false);
    assert.equal(principalAllowed(null, ['@revrebel.io']), false);
  });

  check('exact email match is case-insensitive', () => {
    assert.equal(principalAllowed(PRINCIPAL, ['gary@revrebel.io']), true);
    assert.equal(principalAllowed(PRINCIPAL, ['Gary@RevRebel.io']), true);
    assert.equal(principalAllowed(PRINCIPAL, ['other@revrebel.io']), false);
  });

  check('domain rules match email suffixes', () => {
    assert.equal(principalAllowed(PRINCIPAL, ['@revrebel.io']), true);
    assert.equal(principalAllowed(PRINCIPAL, ['@REVREBEL.IO']), true);
    assert.equal(principalAllowed(PRINCIPAL, ['@evil.example']), false);
    // A different local part of the same domain still matches the domain rule.
    assert.equal(
      principalAllowed({ email: 'someone.else@revrebel.io', subject: 'x', claims: {} }, ['@revrebel.io']),
      true,
    );
  });

  check('principal without email falls through to subject-only denial', () => {
    const subjectOnly = { subject: 'sub-2', claims: {} };
    assert.equal(principalAllowed(subjectOnly, ['@revrebel.io']), false);
    assert.equal(principalAllowed(subjectOnly, ['sub-2']), false);
  });

  check('tool patterns: exact, prefix, wildcard', () => {
    assert.equal(toolPatternMatches('*', 'anything'), true);
    assert.equal(toolPatternMatches('linear_*', 'linear_search'), true);
    assert.equal(toolPatternMatches('linear_*', 'figma_get'), false);
    assert.equal(toolPatternMatches('linear_search', 'linear_search'), true);
    assert.equal(toolPatternMatches('linear_search', 'linear_search_v2'), false);
  });

  check('toolAllowed: no lists means every tool is allowed on the route', () => {
    const route = { path: '/x', aud: 'a', upstream: { kind: 'builtin' }, allowedPrincipals: ['@e.com'], enabled: true };
    assert.equal(toolAllowed(route, 'whatever'), true);
    assert.equal(toolAllowed(route, ''), false);
    assert.equal(toolAllowed(route, undefined), false);
  });

  check('toolAllowed: allowlist restricts, denylist wins', () => {
    const base = { path: '/x', aud: 'a', upstream: { kind: 'builtin' }, allowedPrincipals: ['@e.com'], enabled: true };
    const allowOnly = { ...base, allowedTools: ['echo_*', 'linear_search'] };
    assert.equal(toolAllowed(allowOnly, 'echo_hello'), true);
    assert.equal(toolAllowed(allowOnly, 'linear_search'), true);
    assert.equal(toolAllowed(allowOnly, 'linear_delete'), false);

    const withDeny = { ...base, allowedTools: ['*'], deniedTools: ['linear_delete', 'shutdown'] };
    assert.equal(toolAllowed(withDeny, 'linear_search'), true);
    assert.equal(toolAllowed(withDeny, 'linear_delete'), false);
    assert.equal(toolAllowed(withDeny, 'shutdown'), false);

    // Denylist alone (no allowlist) still denies its entries.
    const denyOnly = { ...base, deniedTools: ['secret_*'] };
    assert.equal(toolAllowed(denyOnly, 'public_tool'), true);
    assert.equal(toolAllowed(denyOnly, 'secret_key'), false);
  });

  console.log(`✅ test-gateway-policy: ${passed} checks passed`);
  return true;
}

runIfMain(import.meta.url, runTests);