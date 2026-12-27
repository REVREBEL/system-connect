/**
 * System Connect MCP Gateway — standalone Cloudflare Worker (SYS-12/SYS-13).
 *
 * A reusable, configuration-driven MCP gateway. Each registered route maps a
 * public path (e.g. `/linear-mcp`, `/figma`, `/remote-connect`) to an upstream
 * MCP server or the gateway's own builtin server. Every route inherits the
 * gateway's authorization (SYS-11 decision: Cloudflare Access Managed OAuth):
 *
 * 1. Public OAuth discovery metadata (RFC 9728 protected resource, RFC 8414
 *    authorization server) is served per route.
 * 2. Unauthenticated route requests get the Access-shaped 401 challenge.
 * 3. Requests must carry a signed `Cf-Access-Jwt-Assertion`; the gateway
 *    validates it against the team JWKS, issuer, the route's Access
 *    application audience, expiration, and route principal policy. Opaque
 *    external OAuth access tokens are never accepted as JWTs.
 * 4. Authenticated traffic is proxied with an allowlisted header set — client
 *    bearer tokens and cookies never reach upstreams — with tool-level policy
 *    enforced on `tools/call` / `tools/list`.
 *
 * Adding a new MCP requires no OAuth code changes: register an Access
 * application, add a route entry to `GATEWAY_ROUTES_JSON`, and (for
 * confidential clients) register the client once via Managed OAuth DCR. See
 * docs/gateway-authorization.md.
 */
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import {
  COMPATIBLE_PROTOCOL_VERSIONS,
  MODERN_PROTOCOL_VERSION,
  ProtocolCompatibility,
  registerProtocolCompatibility,
} from '../protocol-compat.js';
import {
  WebStandardStreamableHTTPServerTransport,
} from '@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js';
import { parseGatewayConfig, matchRoute } from './auth/config.js';
import { JwksClient } from './auth/jwks.js';
import { verifyAccessAssertion } from './auth/jwt.js';
import { principalAllowed } from './auth/policy.js';
import { buildChallenge } from './auth/challenge.js';
import { handleMetadataRequest, resolveBaseUrl } from './auth/metadata.js';
import { validateOrigin } from './auth/origin.js';
import { proxyMcpRequest } from './proxy.js';
import { resolveSessionStore } from './session-store-remote.js';
import type { GatewayAuthConfig, RoutePolicy } from './auth/types.js';

// Durable session-binding authority. Wrangler instantiates this class for
// the SESSION_REGISTRY binding (see wrangler.toml); exporting it from the
// entry module is what makes it deployable.
export { SessionRegistryDO } from './sessions-do.js';

/**
 * Configuration interface for the MCP gateway (builtin-server options).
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
 * Get builtin-server configuration from environment variables with defaults
 */
export function getMcpGatewayConfig(env: Record<string, string>): McpGatewayConfig {
  return {
    maxConnections: env.MAX_CONNECTIONS ? parseInt(env.MAX_CONNECTIONS, 10) : 100,
    defaultProtocolVersion: env.DEFAULT_PROTOCOL_VERSION || MODERN_PROTOCOL_VERSION,
    enableSse: env.ENABLE_SSE === 'true',
  };
}

/**
 * Initialize the builtin MCP server with protocol compatibility and request
 * handlers, used for routes with `upstream: "builtin"`.
 */
export function createMcpServer(config: McpGatewayConfig = {}): {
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

interface BuiltinGateway {
  server: Server;
  protocolCompat: ProtocolCompatibility;
  transport: WebStandardStreamableHTTPServerTransport;
}

/** One JWKS client per endpoint, cached across requests in this isolate. */
const jwksClients = new Map<string, JwksClient>();

function getJwksClient(config: GatewayAuthConfig): JwksClient {
  const existing = jwksClients.get(config.jwksUrl);
  if (existing) return existing;
  const client = new JwksClient({ url: config.jwksUrl });
  jwksClients.set(config.jwksUrl, client);
  return client;
}

function getBuiltinGateway(env: Record<string, string>): BuiltinGateway {
  const existing = (globalThis as Record<string, unknown>).__mcpGateway__ as BuiltinGateway | undefined;
  if (existing) return existing;
  const created = createMcpServer(getMcpGatewayConfig(env));
  (globalThis as Record<string, unknown>).__mcpGateway__ = created;
  return created;
}

async function handleBuiltinRoute(request: Request, env: Record<string, string>): Promise<Response> {
  const { transport } = getBuiltinGateway(env);
  try {
    return await transport.handleRequest(request);
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : 'Internal error';
    return new Response(JSON.stringify({
      jsonrpc: '2.0',
      error: {
        code: -32603,
        message,
      },
    }), {
      headers: { 'Content-Type': 'application/json' },
      status: 500,
    });
  }
}

function jsonError(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

async function handleRouteRequest(
  request: Request,
  env: Record<string, string>,
  config: GatewayAuthConfig,
  route: RoutePolicy,
  baseUrl: string,
): Promise<Response> {
  if (!route.enabled) {
    return jsonError(403, {
      error: 'route_disabled',
      error_description: `Route "${route.path}" is disabled`,
    });
  }

  // Transport-level guard: validate Origin before ANY dispatch — builtin
  // and proxy alike — per the MCP Streamable HTTP DNS-rebinding protection.
  const originResponse = validateOrigin(request, config.allowedOrigins);
  if (originResponse) return originResponse;

  // Authorization gate: the signed Access assertion only. Opaque external
  // OAuth access tokens are rejected by verifyAccessAssertion.
  const assertion = request.headers.get('Cf-Access-Jwt-Assertion');
  if (!assertion) {
    return buildChallenge({
      publicBaseUrl: baseUrl,
      routePath: route.path,
      description: 'Missing or invalid access token',
    });
  }

  const jwks = getJwksClient(config);
  const verified = await verifyAccessAssertion(assertion, {
    issuer: config.issuer,
    aud: route.aud,
    jwks,
    clockSkewSeconds: config.clockSkewSeconds,
  });

  if (!verified.ok || !verified.principal) {
    return buildChallenge({
      publicBaseUrl: baseUrl,
      routePath: route.path,
      description: verified.detail ?? 'Missing or invalid access token',
    });
  }

  // Route principal policy: deny by default.
  if (!principalAllowed(verified.principal, route.allowedPrincipals)) {
    return jsonError(403, {
      error: 'forbidden',
      error_description: 'Principal is not allowed on this route',
    });
  }

  if (route.upstream.kind === 'builtin') {
    return handleBuiltinRoute(request, env);
  }

  return proxyMcpRequest({
    request,
    route,
    principal: verified.principal,
    env,
    allowedOrigins: config.allowedOrigins,
    store: resolveSessionStore(env),
  });
}

export default {
  async fetch(request: Request, env: Record<string, string>, _ctx: unknown): Promise<Response> {
    const url = new URL(request.url);

    const configResult = parseGatewayConfig(env);
    if (!configResult.ok || !configResult.config) {
      // Operator-facing detail goes to logs, never to the client.
      console.error('[gateway] configuration invalid:', configResult.errors.join('; '));
      return jsonError(503, {
        error: 'gateway_not_configured',
        error_description: 'The MCP gateway is not configured; see operator logs',
      });
    }
    const config = configResult.config;
    const baseUrl = resolveBaseUrl(config, url);

    // Public OAuth discovery metadata (no authentication required).
    const metadataResponse = handleMetadataRequest(config, url);
    if (metadataResponse) return metadataResponse;

    const route = matchRoute(config, url.pathname);
    if (!route) {
      return new Response('Not Found', { status: 404 });
    }

    return handleRouteRequest(request, env, config, route, baseUrl);
  },
} as any;