import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  LATEST_PROTOCOL_VERSION,
  SUPPORTED_PROTOCOL_VERSIONS,
  RequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { z } from 'zod/v4';
import {
  COMPATIBLE_PROTOCOL_VERSIONS,
  MODERN_PROTOCOL_VERSION,
  negotiateInitializeProtocolVersion,
  ProtocolCompatibility,
  PROTOCOL_VERSION_HEADER,
  METHOD_HEADER,
  registerProtocolCompatibility,
} from '../protocol-compat.js';
import {
  WebStandardStreamableHTTPServerTransport,
} from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';

// MCP method constants
const METHOD_INITIALIZE = 'initialize';
const METHOD_TOOLS_LIST = 'tools/list';
const METHOD_TOOLS_CALL = 'tools/call';
const METHOD_RESOURCES_LIST = 'resources/list';
const METHOD_RESOURCES_READ = 'resources/read';
const METHOD_PROMPTS_LIST = 'prompts/list';

// Discovery document for MCP
const DISCOVERY_DOCUMENT = {
  protocolVersion: MODERN_PROTOCOL_VERSION,
  protocolVersions: COMPATIBLE_PROTOCOL_VERSIONS,
  capabilities: {
    tools: {},
    resources: {},
    prompts: {},
  },
  serverInfo: {
    name: 'system-connect-mcp-gateway',
    version: '0.3.9',
  },
  instructions: 'System Connect MCP Gateway - standalone Cloudflare Worker for MCP over HTTP',
};

/**
 * Configuration interface for the MCP gateway
 */
export interface McpGatewayConfig {
  /** Maximum number of concurrent connections */
  maxConnections?: number;
  /** Default protocol version */
  defaultProtocolVersion?: string;
  /** Whether to enable SSE streaming */
  enableSse?: boolean;
}

/**
 * Get configuration from environment variables with defaults
 */
function getMcpGatewayConfig(env: Record<string, string>): McpGatewayConfig {
  return {
    maxConnections: env.MAX_CONNECTIONS ? parseInt(env.MAX_CONNECTIONS, 10) : 100,
    defaultProtocolVersion: env.DEFAULT_PROTOCOL_VERSION || MODERN_PROTOCOL_VERSION,
    enableSse: env.ENABLE_SSE === 'true',
  };
}

/**
 * Initialize the MCP server with protocol compatibility and request handlers
 */
function createMcpServer(config: McpGatewayConfig = {}): {
  server: Server;
  protocolCompat: ProtocolCompatibility;
  transport: WebStandardStreamableHTTPServerTransport;
} {
  const SERVER_CAPABILITIES = {
    tools: {},
    resources: {},
    prompts: {},
    logging: {},
  };

  const server = new Server({
    name: 'system-connect-mcp-gateway',
    version: '0.3.9',
  }, { capabilities: SERVER_CAPABILITIES });

  const protocolCompat = new ProtocolCompatibility({
    protocolVersion: config.defaultProtocolVersion || MODERN_PROTOCOL_VERSION,
    protocolVersions: COMPATIBLE_PROTOCOL_VERSIONS,
    capabilities: SERVER_CAPABILITIES,
    serverInfo: { name: 'system-connect-mcp-gateway', version: '0.3.9' },
    instructions: 'System Connect MCP Gateway',
  });

  // Register protocol compatibility handlers
  registerProtocolCompatibility(server, protocolCompat);

  // Configure the transport
  const transport = new WebStandardStreamableHTTPServerTransport({
    sessionIdGenerator: undefined, // Stateless mode for standalone gateway
    enableJsonResponse: true, // Enable JSON response mode (no SSE)
    maxRequestBodySize: 1024 * 1024, // 1MB max body size
  });

  return { server, protocolCompat, transport };
}

export default {
  async fetch(request: Request, env: Record<string, string>, ctx: any): Promise<Response> {
    const url = new URL(request.url);
    const config = getMcpGatewayConfig(env);

    // Only handle /mcp path
    if (url.pathname !== '/mcp') {
      return new Response('Not Found', { status: 404 });
    }

    // Initialize MCP server if not already done
    let server: Server;
    let protocolCompat: ProtocolCompatibility;
    let transport: WebStandardStreamableHTTPServerTransport;

    if (!globalThis.__mcpGateway__) {
      const mcp = createMcpServer(config);
      server = mcp.server;
      protocolCompat = mcp.protocolCompat;
      transport = mcp.transport;

      // Store on global for persistence within this worker instance
      // @ts-ignore - global augmentation
      globalThis.__mcpGateway__ = { server, protocolCompat, transport };
    } else {
      const mcp = globalThis.__mcpGateway__;
      server = mcp.server;
      protocolCompat = mcp.protocolCompat;
      transport = mcp.transport;
    }

    // Handle the request using the Streamable HTTP transport
    // This will properly parse MCP messages and return appropriate responses
    try {
      const response = await transport.handleRequest(request);
      return response;
    } catch (error: any) {
      // Handle transport errors
      return new Response(JSON.stringify({
        jsonrpc: '2.0',
        error: {
          code: -32603,
          message: error.message || 'Internal error',
        },
      }), {
        headers: { 'Content-Type': 'application/json' },
        status: 500,
      });
    }
  },
} as any;