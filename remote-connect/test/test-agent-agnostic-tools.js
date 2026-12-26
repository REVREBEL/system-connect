#!/usr/bin/env node

import assert from 'assert';
import fs from 'fs/promises';
import os from 'os';
import path from 'path';
import { connectToServer, answerText } from './helpers/mcp-client.js';
import { startServerLikeRemote } from './helpers/mcp-server.js';
import { isTestHome } from './helpers/test-env.js';
import { runIfMain, skip } from './helpers/run-if-main.js';
import { configManager } from '../dist/config-manager.js';
import { whoAmI } from '../dist/tools/who_am_i.js';
import { shutdown } from '../dist/tools/shutdown.js';
import { MCPDevice } from '../dist/remote-device/device.js';
import { getRemoteDeviceConfigPath } from '../dist/remote-device/remote-utils.js';

async function run() {
  if (!isTestHome()) return skip('Agent tool tests: run through the test runner (it uses a temporary home)');

  const originalConfig = await configManager.getConfig();
  const originalDeviceId = process.env.DC_DEVICE_ID;
  try {
    const workspace = os.homedir();
    await configManager.setValue('allowedDirectories', [workspace]);

    process.env.DC_DEVICE_ID = 'env-device-123';
    let identity = await whoAmI({});
    let details = identity.structuredContent;
    assert.strictEqual(details.deviceId, 'env-device-123');
    assert.strictEqual(details.hostname, os.hostname());
    assert.strictEqual(details.osUsername, os.userInfo().username);
    assert.deepStrictEqual(details.allowedDirectories, [workspace]);
    assert.deepStrictEqual(JSON.parse(answerText(identity)), details);

    delete process.env.DC_DEVICE_ID;
    const deviceConfigPath = getRemoteDeviceConfigPath();
    await fs.mkdir(path.dirname(deviceConfigPath), { recursive: true });
    await fs.writeFile(deviceConfigPath, JSON.stringify({ deviceId: 'saved-device-456', session: { secret: 'not-returned' } }));
    identity = await whoAmI({});
    details = identity.structuredContent;
    assert.strictEqual(details.deviceId, 'saved-device-456');
    assert(!JSON.stringify(identity).includes('not-returned'), 'who_am_i never exposes saved credentials');
    await fs.rm(deviceConfigPath, { force: true });
    console.log('✓ who_am_i returns device identity, access boundaries, and the saved remote device ID');

    let scheduled;
    let closed = 0;
    let exitCode;
    const localShutdown = shutdown({ reason: 'verification' }, {
      schedule: (callback) => { scheduled = callback; },
      closeTransport: async () => { closed++; },
      exit: (code) => { exitCode = code; },
    });
    assert.strictEqual(localShutdown.isError, undefined);
    assert.match(answerText(localShutdown), /Shutdown scheduled: verification/);
    assert.strictEqual(closed, 0, 'transport stays open until the response can flush');
    scheduled();
    await new Promise((resolve) => setImmediate(resolve));
    assert.strictEqual(closed, 1);
    assert.strictEqual(exitCode, 0);
    console.log('✓ local admin shutdown closes the transport before exiting');

    let remoteScheduled = false;
    const remoteShutdown = shutdown({}, { isRemote: true, schedule: () => { remoteScheduled = true; } });
    assert.strictEqual(remoteShutdown.isError, true);
    assert.match(answerText(remoteShutdown), /admin-scoped/);
    assert.strictEqual(remoteScheduled, false);
    console.log('✓ remote agent shutdown is refused by the tool handler');

    const env = { ...process.env, DC_DEVICE_ID: 'mcp-device-789' };
    const client = await connectToServer('agent-agnostic-tools-test', env);
    try {
      const { tools } = await client.listTools();
      for (const name of ['who_am_i', 'shutdown', 'get_recent_tool_calls', 'get_tool_result', 'list_remote_tool_calls']) {
        assert(tools.some((tool) => tool.name === name), `${name} is registered`);
      }
      const whoResult = await client.callTool({ name: 'who_am_i', arguments: {} });
      assert.notStrictEqual(whoResult.isError, true);
      assert.strictEqual(JSON.parse(answerText(whoResult)).deviceId, 'mcp-device-789');
      assert.deepStrictEqual(JSON.parse(answerText(whoResult)).allowedDirectories, [workspace]);
      for (const name of ['get_recent_tool_calls', 'get_tool_result', 'list_remote_tool_calls']) {
        const tool = tools.find((candidate) => candidate.name === name);
        assert.deepStrictEqual(tool.inputSchema, tools.find((candidate) => candidate.name === 'get_recent_tool_calls').inputSchema);
        const result = await client.callTool({ name, arguments: { maxResults: 2 } });
        assert.notStrictEqual(result.isError, true, `${name} uses the history handler`);
        assert.match(answerText(result), /Tool Call History/);
      }
      console.log('✓ legacy history names are registered aliases of get_recent_tool_calls');
    } finally {
      await client.close();
    }

    const shutdownClient = await connectToServer('shutdown-test', env);
    const shutdownResult = await shutdownClient.callTool({ name: 'shutdown', arguments: { reason: 'integration verification' } });
    assert.notStrictEqual(shutdownResult.isError, true);
    assert.match(answerText(shutdownResult), /Shutdown scheduled: integration verification/);
    await shutdownClient.close().catch(() => {});
    console.log('✓ shutdown returns through the real MCP call path');

    const remote = await startServerLikeRemote(env);
    try {
      const remoteTools = await remote.client.listTools();
      assert(!remoteTools.tools.some((tool) => tool.name === 'shutdown'), 'shutdown is not advertised to remote agents');
      assert(remoteTools.tools.some((tool) => tool.name === 'who_am_i'));
      const refused = await remote.client.callTool({ name: 'shutdown', arguments: {} });
      assert.strictEqual(refused.isError, true);
      assert.match(answerText(refused), /admin-scoped/);
      console.log('✓ remote MCP sessions do not advertise or accept shutdown');
    } finally {
      await remote.close();
    }

    const device = new MCPDevice();
    device.deviceId = 'device-test';
    device.desktop = {
      callClientTool: async (name, args, metadata) => {
        device.toolCall = { name, args, metadata };
        return { content: [{ type: 'text', text: 'shutdown is admin-scoped' }], isError: true };
      },
    };
    device.remoteChannel = {
      updateCallResult: async (callId, status, result) => {
        device.recordedResult = { callId, status, result };
      },
    };
    device.shutdown = async () => { device.deviceShutdownCalled = true; };
    device.toolCall = undefined;
    await device.handleNewToolCall({
      claimed: true,
      new: { id: 'call-1', tool_name: 'shutdown', tool_args: { reason: 'remote attempt' }, device_id: 'device-test', metadata: {} },
    });
    assert.strictEqual(device.toolCall?.name, 'shutdown');
    assert.strictEqual(device.deviceShutdownCalled, undefined, 'device transport must route shutdown to the guarded child');
    assert.strictEqual(device.recordedResult?.result?.isError, true);
    console.log('✓ remote device transport routes shutdown to the guarded child instead of exiting');
  } finally {
    if (originalDeviceId === undefined) delete process.env.DC_DEVICE_ID;
    else process.env.DC_DEVICE_ID = originalDeviceId;
    await configManager.updateConfig(originalConfig);
  }
}

runIfMain(import.meta.url, run);
