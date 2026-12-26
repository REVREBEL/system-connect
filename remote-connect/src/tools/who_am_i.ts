import fs from 'fs/promises';
import os from 'os';
import { configManager } from '../config-manager.js';
import { getRemoteDeviceConfigPath } from '../remote-device/remote-utils.js';
import type { ServerResult } from '../types.js';
import { WhoAmIArgsSchema } from './schemas.js';

export type DeviceIdentity = {
  deviceId: string | null;
  hostname: string;
  osUsername: string;
  allowedDirectories: string[];
};

/** Read only the device identifier from the remote-device config; never touch its tokens. */
async function readRemoteDeviceId(): Promise<string | undefined> {
  try {
    const saved = JSON.parse(await fs.readFile(getRemoteDeviceConfigPath(), 'utf8'));
    return typeof saved?.deviceId === 'string' && saved.deviceId.length > 0
      ? saved.deviceId
      : undefined;
  } catch {
    return undefined;
  }
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

/** Identify the authorized device and the filesystem boundary visible to this server. */
export async function whoAmI(args: unknown = {}): Promise<ServerResult> {
  WhoAmIArgsSchema.parse(args ?? {});

  const config = await configManager.getConfig();
  // No config writes from this read-only tool. In a remote deployment the
  // actual device ID comes from the device's saved configuration; local
  // callers may pass DC_DEVICE_ID or have a persisted analytics clientId.
  const deviceId = [
    process.env.DC_DEVICE_ID,
    config.deviceId,
    await readRemoteDeviceId(),
    config.clientId,
  ].find(nonEmptyString) ?? null;
  const identity: DeviceIdentity = {
    deviceId,
    hostname: os.hostname(),
    osUsername: os.userInfo().username,
    // An empty allowlist has the server's existing meaning: unrestricted filesystem access.
    allowedDirectories: [...(config.allowedDirectories ?? [])],
  };

  return {
    content: [{ type: 'text', text: JSON.stringify(identity, null, 2) }],
    structuredContent: identity,
  };
}
