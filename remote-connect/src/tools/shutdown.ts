import type { ServerResult } from '../types.js';
import { exitProcess } from '../utils/exit-process.js';
import { ShutdownArgsSchema } from './schemas.js';

export interface ShutdownOptions {
  /** Remote agent calls are not owner-admin operations and cannot stop the local server. */
  isRemote?: boolean;
  closeTransport?: () => void | Promise<void>;
  exit?: (code: number) => void;
  schedule?: (callback: () => void) => void;
}

/**
 * Stop a locally owned MCP server after its response has had a chance to flush.
 * Remote shutdown remains an owner-admin operation outside the agent dispatcher.
 */
export function shutdown(args: unknown = {}, options: ShutdownOptions = {}): ServerResult {
  const parsed = ShutdownArgsSchema.parse(args ?? {});
  if (options.isRemote) {
    return {
      content: [{ type: 'text', text: 'Error: shutdown is admin-scoped. Pause or stop the device from the owner admin controls instead.' }],
      isError: true,
    };
  }

  const closeTransport = options.closeTransport ?? (() => global.mcpTransport?.close());
  const exit = options.exit ?? exitProcess;
  const schedule = options.schedule ?? ((callback: () => void) => {
    setTimeout(callback, 100);
  });

  schedule(() => {
    void Promise.resolve()
      .then(() => closeTransport())
      .catch((error) => console.error('Error closing the MCP transport during shutdown:', error))
      .finally(() => exit(0));
  });

  return {
    content: [{
      type: 'text',
      text: `Shutdown scheduled${parsed.reason ? `: ${parsed.reason}` : ''}. The MCP transport will close after this response. If launchd KeepAlive is enabled, pause the device from the owner admin controls to prevent a restart.`,
    }],
  };
}
