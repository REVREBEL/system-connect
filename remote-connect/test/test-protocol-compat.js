#!/usr/bin/env node

import assert from 'assert';
import {
  COMPATIBLE_PROTOCOL_VERSIONS,
  HEADER_MISMATCH,
  MODERN_PROTOCOL_VERSION,
  ProtocolCompatibility,
  UNSUPPORTED_PROTOCOL_VERSION,
  negotiateInitializeProtocolVersion,
} from '../dist/protocol-compat.js';
import { serverTransport } from './helpers/mcp-server.js';
import { runIfMain } from './helpers/run-if-main.js';

const discovery = {
  protocolVersion: MODERN_PROTOCOL_VERSION,
  protocolVersions: COMPATIBLE_PROTOCOL_VERSIONS,
  capabilities: { tools: {} },
  serverInfo: { name: 'test-server', version: '1.0.0' },
};

async function withRawServer(commands) {
  const transport = serverTransport();
  const pending = new Map();
  transport.onmessage = (message) => {
    const resolve = pending.get(message.id);
    if (resolve) {
      pending.delete(message.id);
      resolve(message);
    }
  };
  await transport.start();
  const call = async (message) => {
    const response = new Promise((resolve) => pending.set(message.id, resolve));
    await transport.send(message);
    return response;
  };
  try {
    return await commands(call);
  } finally {
    await transport.close();
  }
}

async function run() {
  for (const version of ['2026-07-28', '2025-11-25', '2025-06-18']) {
    assert(COMPATIBLE_PROTOCOL_VERSIONS.includes(version));
    assert.strictEqual(negotiateInitializeProtocolVersion(version), version);
  }
  const legacyFallback = negotiateInitializeProtocolVersion(undefined);
  assert.strictEqual(negotiateInitializeProtocolVersion('1999-01-01'), legacyFallback);
  console.log('✓ modern and legacy initialize versions negotiate without changing the legacy fallback');

  const compatibility = new ProtocolCompatibility(discovery);
  const modernDiscovery = compatibility.handleHttpRequest(
    { jsonrpc: '2.0', id: 1, method: 'server/discover', params: {} },
    { 'mcp-protocol-version': MODERN_PROTOCOL_VERSION, 'mcp-method': 'server/discover' },
  );
  assert.strictEqual(modernDiscovery.handled, true);
  assert.strictEqual(modernDiscovery.status, 200);
  assert.deepStrictEqual(modernDiscovery.headers, {
    'MCP-Protocol-Version': MODERN_PROTOCOL_VERSION,
    'Mcp-Method': 'server/discover',
  });
  assert.strictEqual(modernDiscovery.body.result.serverInfo.name, 'test-server');
  assert.deepStrictEqual(modernDiscovery.body.result.protocolVersions, COMPATIBLE_PROTOCOL_VERSIONS);

  const legacyInitialize = compatibility.handleHttpRequest(
    { jsonrpc: '2.0', id: 2, method: 'initialize', params: { protocolVersion: '2025-06-18' } },
    {},
  );
  assert.strictEqual(legacyInitialize.handled, false);
  assert.strictEqual(legacyInitialize.headers['MCP-Protocol-Version'], '2025-06-18');
  assert.strictEqual(legacyInitialize.headers['Mcp-Method'], 'initialize');

  const unknownInitializeFallback = compatibility.handleHttpRequest(
    { jsonrpc: '2.0', id: 6, method: 'initialize', params: { protocolVersion: '1999-01-01' } },
    {},
  );
  assert.strictEqual(unknownInitializeFallback.handled, false);
  assert.strictEqual(unknownInitializeFallback.headers['MCP-Protocol-Version'], legacyFallback);
  assert.strictEqual(unknownInitializeFallback.headers['Mcp-Method'], 'initialize');

  const methodMismatch = compatibility.handleHttpRequest(
    { jsonrpc: '2.0', id: 3, method: 'tools/list' },
    { 'MCP-Protocol-Version': MODERN_PROTOCOL_VERSION, 'Mcp-Method': 'tools/call' },
  );
  assert.strictEqual(methodMismatch.handled, true);
  assert.strictEqual(methodMismatch.body.error.code, HEADER_MISMATCH);
  assert.strictEqual(methodMismatch.body.error.message, 'HeaderMismatch');

  const versionMismatch = compatibility.handleHttpRequest(
    { jsonrpc: '2.0', id: 4, method: 'initialize', params: { protocolVersion: MODERN_PROTOCOL_VERSION } },
    { 'MCP-Protocol-Version': '2025-11-25' },
  );
  assert.strictEqual(versionMismatch.body.error.code, HEADER_MISMATCH);

  const unsupported = compatibility.handleHttpRequest(
    { jsonrpc: '2.0', id: 5, method: 'tools/list' },
    { 'MCP-Protocol-Version': '2030-01-01' },
  );
  assert.strictEqual(unsupported.body.error.code, UNSUPPORTED_PROTOCOL_VERSION);
  assert.strictEqual(unsupported.body.error.message, 'UnsupportedProtocolVersion');
  console.log('✓ HTTP adapter handles stateless discovery, mirrored headers, and both compatibility errors');

  await withRawServer(async (call) => {
    const found = await call({ jsonrpc: '2.0', id: 10, method: 'server/discover', params: {} });
    assert.strictEqual(found.result.serverInfo.name, 'system-connect');
    assert.strictEqual(found.result.protocolVersion, MODERN_PROTOCOL_VERSION);

    const initialized = await call({
      jsonrpc: '2.0', id: 11, method: 'initialize',
      params: { protocolVersion: MODERN_PROTOCOL_VERSION, capabilities: {}, clientInfo: { name: 'modern-test', version: '1.0.0' } },
    });
    assert.strictEqual(initialized.result.protocolVersion, MODERN_PROTOCOL_VERSION);
  });
  await withRawServer(async (call) => {
    const initialized = await call({
      jsonrpc: '2.0', id: 20, method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'legacy-test', version: '1.0.0' } },
    });
    assert.strictEqual(initialized.result.protocolVersion, '2025-06-18');
  });
  console.log('✓ stdio discovery works before initialize and both protocol eras initialize end to end');
}

runIfMain(import.meta.url, run);
