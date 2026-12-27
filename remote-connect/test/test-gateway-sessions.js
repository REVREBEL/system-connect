#!/usr/bin/env node

/**
 * Session binding authority (SYS-13).
 *
 * The Durable Object authority (`SessionRegistryDO`) and its remote store
 * are the production session binding: shared across Worker instances with
 * atomic ownership. These tests exercise the DO HTTP contract, the remote
 * store client, expiry, conflict refusal, and — critically — the separate
 * instance semantics: two stores sharing one DO see each other's bindings,
 * while two independent memory stores do not (the explicit fail-closed
 * contract of the single-isolate dev fallback).
 *
 * Runs as part of `npm test`, or standalone:
 *   node test/run-all-tests.js test/test-gateway-sessions.js
 */
import assert from 'node:assert';
import { SessionRegistryDO } from '../dist/worker/sessions-do.js';
import {
  RemoteSessionStore,
  DeniedSessionStore,
  resolveSessionStore,
} from '../dist/worker/session-store-remote.js';
import {
  MemorySessionStore,
  memorySessionStore,
  SESSION_TTL_MS,
  bindingMatches,
} from '../dist/worker/sessions.js';
import { runIfMain } from './helpers/run-if-main.js';

/** Map-backed fake of the Durable Object storage API. */
function createFakeDoState() {
  const store = new Map();
  return {
    storage: {
      async get(key) { return store.has(key) ? structuredClone(store.get(key)) : undefined; },
      async put(key, value) { store.set(key, structuredClone(value)); },
      async delete(key) { return store.delete(key); },
    },
    _store: store,
  };
}

const ALICE = { subject: 'subject-alice', email: 'alice@revrebel.io' };
const BOB = { subject: 'subject-bob', email: 'bob@revrebel.io' };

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

  await check('DO contract: bind, lookup, conflict, release', async () => {
    const state = createFakeDoState();
    const doInstance = new SessionRegistryDO(state, {});

    const bind = (subject, sessionId, routePath = '/linear-mcp', upstreamUrl = 'https://up.example/mcp') => doInstance.fetch(
      new Request('https://do.local/bind', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ routePath, upstreamUrl, sessionId, subject: subject.subject, email: subject.email }),
      }),
    );
    const lookup = (sessionId, routePath = '/linear-mcp') => doInstance.fetch(
      new Request(`https://do.local/lookup?routePath=${encodeURIComponent(routePath)}&sessionId=${encodeURIComponent(sessionId)}`),
    );

    assert.equal((await bind(ALICE, 'sess-1')).status, 200);
    const found = await (await lookup('sess-1')).json();
    assert.equal(found.binding.subject, 'subject-alice');
    assert.equal(found.binding.routePath, '/linear-mcp');

    // Another principal cannot rebind the same id.
    assert.equal((await bind(BOB, 'sess-1')).status, 409);
    // The same principal re-binding idempotently is fine.
    assert.equal((await bind(ALICE, 'sess-1')).status, 200);

    // Unknown ids 404.
    assert.equal((await lookup('sess-unknown')).status, 404);

    // Release removes the binding.
    assert.equal((await doInstance.fetch(new Request('https://do.local/release', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ routePath: '/linear-mcp', sessionId: 'sess-1' }),
    }))).status, 200);
    assert.equal((await lookup('sess-1')).status, 404);
  });

  await check('DO lookup expires bindings past the TTL', async () => {
    const state = createFakeDoState();
    const doInstance = new SessionRegistryDO(state, {});
    // Plant an already-expired binding directly in storage.
    state._store.set('session:/r\u0000sess-old', {
      subject: 'subject-old',
      routePath: '/r',
      upstreamUrl: 'https://up.example/mcp',
      createdAt: Date.now() - SESSION_TTL_MS - 1000,
    });
    const response = await doInstance.fetch(
      new Request('https://do.local/lookup?routePath=%2Fr&sessionId=sess-old'),
    );
    assert.equal(response.status, 404);
    assert.equal(state._store.has('session:/r\u0000sess-old'), false, 'expired binding is dropped');
  });

  await check('RemoteSessionStore speaks the DO contract', async () => {
    const state = createFakeDoState();
    const doInstance = new SessionRegistryDO(state, {});
    const stub = {
      fetch: (input, init) => doInstance.fetch(new Request(typeof input === 'string' ? input : input.url, init)),
    };
    const store = new RemoteSessionStore(stub);

    const bound = await store.bind('/figma', 'https://up.example/mcp', 'sess-r', ALICE);
    assert.equal(bound.ok, true);
    const found = await store.lookup('/figma', 'sess-r');
    assert.ok(found);
    assert.equal(found.subject, 'subject-alice');
    assert.equal(bindingMatches(found, 'subject-alice', 'https://up.example/mcp'), true);
    assert.equal(bindingMatches(found, 'subject-bob', 'https://up.example/mcp'), false);
    assert.equal(bindingMatches(found, 'subject-alice', 'https://other.example/mcp'), false);

    const conflict = await store.bind('/figma', 'https://up.example/mcp', 'sess-r', BOB);
    assert.equal(conflict.ok, false);
    assert.equal(conflict.reason, 'conflict');

    await store.release('/figma', 'sess-r');
    assert.equal(await store.lookup('/figma', 'sess-r'), null);
  });

  await check('separate instances sharing one DO see each other\'s bindings', async () => {
    // The production topology: two Worker isolates, one durable authority.
    const state = createFakeDoState();
    const doInstance = new SessionRegistryDO(state, {});
    const stub = {
      fetch: (input, init) => doInstance.fetch(new Request(typeof input === 'string' ? input : input.url, init)),
    };
    const isolateA = new RemoteSessionStore(stub);
    const isolateB = new RemoteSessionStore(stub);

    assert.equal((await isolateA.bind('/open', 'https://up/mcp', 'sess-x', ALICE)).ok, true);
    const viaB = await isolateB.lookup('/open', 'sess-x');
    assert.ok(viaB, 'isolate B must resolve isolate A\'s session through the shared authority');
    assert.equal(viaB.subject, 'subject-alice');
  });

  await check('separate memory stores fail closed across instances (dev fallback contract)', async () => {
    // The in-memory fallback is explicitly single-isolate: an independent
    // store does not see the other's bindings, and callers fail closed
    // (404/unknown) rather than open. This is why deployments with
    // session/resume traffic bind the Durable Object.
    const storeA = new MemorySessionStore();
    const storeB = new MemorySessionStore();
    assert.equal((await storeA.bind('/open', 'https://up/mcp', 'sess-y', ALICE)).ok, true);
    assert.equal(await storeB.lookup('/open', 'sess-y'), null);
    // Each store still enforces its own bindings and conflicts.
    const conflict = await storeA.bind('/open', 'https://up/mcp', 'sess-y', BOB);
    assert.equal(conflict.ok, false);
    await storeA.release('/open', 'sess-y');
    assert.equal(await storeA.lookup('/open', 'sess-y'), null);
    assert.equal(storeA.size, 0);
  });

  await check('RemoteSessionStore surfaces release failures', async () => {
    const failingStub = { fetch: async () => new Response('boom', { status: 500 }) };
    const store = new RemoteSessionStore(failingStub);
    await assert.rejects(() => store.release('/r', 'sess'), /release failed with status 500/);
    // bind and lookup fail closed the same way.
    await assert.rejects(() => store.bind('/r', 'https://up/mcp', 's', { subject: 'x' }), /bind failed/);
    await assert.rejects(() => store.lookup('/r', 's'), /lookup failed/);
  });

  await check('DO bind rebinds an expired owner instead of conflicting', async () => {
    // An abandoned expired binding must not block a valid re-initialization
    // when the upstream reuses the id: the TTL is applied inside bind,
    // before comparing ownership.
    const state = createFakeDoState();
    const doInstance = new SessionRegistryDO(state, {});
    state._store.set('session:/r\u0000sess-e', {
      subject: 'subject-alice',
      routePath: '/r',
      upstreamUrl: 'https://up.example/mcp',
      createdAt: Date.now() - SESSION_TTL_MS - 3600_000, // 25h stale
    });

    const bindResponse = await doInstance.fetch(new Request('https://do.local/bind', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        routePath: '/r',
        upstreamUrl: 'https://up.example/mcp',
        sessionId: 'sess-e',
        subject: 'subject-bob',
        email: 'bob@revrebel.io',
      }),
    }));
    assert.equal(bindResponse.status, 200, 'expired owner must not produce a conflict');
    const found = await (await doInstance.fetch(
      new Request('https://do.local/lookup?routePath=%2Fr&sessionId=sess-e'),
    )).json();
    assert.equal(found.binding.subject, 'subject-bob');
  });

  await check('memory bind rebinds an expired owner instead of conflicting', async () => {
    const store = new MemorySessionStore();
    const staleNow = Date.now() - SESSION_TTL_MS - 1000;
    assert.equal((await store.bind('/r', 'https://up/mcp', 'sess-m', ALICE, staleNow)).ok, true);
    const result = await store.bind('/r', 'https://up/mcp', 'sess-m', BOB);
    assert.equal(result.ok, true, 'expired owner must not produce a conflict');
    const found = await store.lookup('/r', 'sess-m');
    assert.equal(found?.subject, 'subject-bob');
  });

  await check('resolveSessionStore: binding wins, explicit opt-in for memory, denied otherwise', async () => {
    // No binding and no opt-in: the denied store. Session operations fail
    // closed (the proxy turns these into 503) — production can never
    // silently select the per-isolate fallback.
    const denied = resolveSessionStore({});
    assert.ok(denied instanceof DeniedSessionStore);
    await assert.rejects(() => denied.lookup('/r', 's'));
    await assert.rejects(() => denied.bind('/r', 'https://up/mcp', 's', { subject: 'x' }));
    // Release is a no-op (nothing could have been bound).
    await denied.release('/r', 's');

    // Explicit opt-in selects the single-isolate memory store.
    assert.equal(resolveSessionStore({ GATEWAY_ALLOW_MEMORY_SESSIONS: 'true' }), memorySessionStore);
    assert.equal(resolveSessionStore({ GATEWAY_ALLOW_MEMORY_SESSIONS: 'false' }) instanceof DeniedSessionStore, true);

    // A Durable Object namespace binding wins over everything.
    const fakeNamespace = {
      idFromName: () => 'shared',
      get: () => ({ fetch: async () => new Response('{}', { status: 200 }) }),
    };
    assert.ok(resolveSessionStore({ SESSION_REGISTRY: fakeNamespace }) instanceof RemoteSessionStore);
    assert.ok(resolveSessionStore({
      SESSION_REGISTRY: fakeNamespace,
      GATEWAY_ALLOW_MEMORY_SESSIONS: 'true',
    }) instanceof RemoteSessionStore);
  });

  console.log(`✅ test-gateway-sessions: ${passed} checks passed`);
  return true;
}

runIfMain(import.meta.url, runTests);