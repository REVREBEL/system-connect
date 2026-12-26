import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { createLocalMcpRelay } from './relay/index.mjs';
import { connectLocalHostAgent } from './host-agent/index.mjs';
import { createCloudflareAccessAuthorizer } from './relay/cloudflare-access.mjs';

export { createLocalMcpRelay, connectLocalHostAgent, createCloudflareAccessAuthorizer };

export async function startSystemConnect(config, { keySet } = {}) {
  const { port, deviceId, workspace, access } = config ?? {};
  if (!Number.isInteger(port) || port < 0 || port > 65535 ||
      typeof workspace !== 'string' || !path.isAbsolute(workspace))
    throw TypeError('Explicit port and absolute approved workspace required');
  if (!access || typeof access !== 'object') throw TypeError('Cloudflare Access configuration required');
  const accessResource = createCloudflareAccessAuthorizer({ ...access, deviceId, keySet });
  const agentToken = randomBytes(32).toString('hex');
  const relay = createLocalMcpRelay({ accessResource, agentToken, deviceId });
  let agent;
  try {
    const address = await relay.listen(port);
    agent = await connectLocalHostAgent({
      endpoint: 'ws://127.0.0.1:' + address.port + '/agent', agentToken, deviceId, workspace,
    });
    let closing;
    let complete;
    const closed = new Promise(resolve => { complete = resolve; });
    function close(unexpected = false) {
      if (!closing) {
        closing = Promise.resolve().then(async () => {
          try { await agent.close(); } finally { await relay.close(); }
        });
        closing.then(() => complete({ unexpected }), () => complete({ unexpected: true }));
      }
      return closing;
    }
    agent.socket.once('close', () => { void close(true).catch(() => {}); });
    return Object.freeze({ address, closed, close: () => close(false) });
  } catch (error) {
    await relay.close();
    throw error;
  }
}

async function main() {
  const configPath = process.env.SYSTEM_CONNECT_CONFIG;
  if (!configPath || !path.isAbsolute(configPath)) throw Error('SYSTEM_CONNECT_CONFIG must be an absolute path');
  const config = JSON.parse(await readFile(configPath, 'utf8'));
  if (!Number.isInteger(config.port) || config.port < 1024 || config.port > 65535)
    throw Error('Service port must be explicit and unprivileged');
  const runtime = await startSystemConnect(config);
  console.log('System Connect ready on loopback port ' + runtime.address.port);
  for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => {
    void runtime.close().catch(() => {});
  });
  const outcome = await runtime.closed;
  if (outcome.unexpected) {
    console.error('System Connect pairing disconnected');
    process.exitCode = 1;
  }
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => { console.error('System Connect startup failed; check approved configuration'); process.exitCode = 1; });
}
