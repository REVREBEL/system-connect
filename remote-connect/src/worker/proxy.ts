/**
 * Upstream MCP proxy with header allowlisting and tool policy (SYS-13).
 *
 * Forwards authenticated MCP traffic to a route's upstream server. The
 * upstream never sees client credentials:
 *
 * - Only allowlisted MCP protocol headers are forwarded (deny by default);
 *   `Authorization`, `Cookie`, `Cf-Access-*` and every other client header
 *   is dropped.
 * - The verified principal is injected as identity headers only when the
 *   route explicitly opts in (`forwardIdentity`).
 * - An upstream bearer credential is injected only from a provisioned
 *   Worker secret named by the route (`upstream.authEnv`); a missing
 *   secret denies the request (502) instead of forwarding unauthenticated.
 * - `tools/call` requests for tools outside the route policy are rejected
 *   with a JSON-RPC error before reaching the upstream; `tools/list`
 *   responses are filtered when the route sets an allowlist and the upstream
 *   answers with plain JSON.
 */
import type { Principal, RoutePolicy } from './auth/types.js';
import { toolAllowed } from './auth/policy.js';

/** Headers copied to the upstream request. Everything else is dropped. */
export const FORWARDED_REQUEST_HEADERS: readonly string[] = [
  'content-type',
  'accept',
  'accept-language',
  'mcp-protocol-version',
  'mcp-method',
  'mcp-session-id',
  'last-event-id',
];

/** Response headers that must not be copied from the upstream. */
const HOP_BY_HOP_RESPONSE_HEADERS: readonly string[] = [
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
];

export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024; // 1 MB, matches SYS-12 gateway

export interface ProxyOptions {
  fetchImpl?: typeof fetch;
  maxBodyBytes?: number;
}

export interface ProxyRequest {
  request: Request;
  route: RoutePolicy;
  principal: Principal;
  env: Record<string, string>;
  options?: ProxyOptions;
}

function jsonRpcError(id: unknown, code: number, message: string): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: '2.0',
      id: id ?? null,
      error: { code, message },
    }),
    {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    },
  );
}

interface InspectedMessage {
  id: unknown;
  method: string;
  toolName?: string;
}

/** Extract MCP messages worth policy-checking from a JSON-RPC body. */
export function inspectJsonRpcBody(body: string): InspectedMessage[] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return null;
  }
  const entries = Array.isArray(parsed) ? parsed : [parsed];
  const messages: InspectedMessage[] = [];
  for (const entry of entries) {
    if (typeof entry !== 'object' || entry === null) continue;
    const record = entry as Record<string, unknown>;
    if (typeof record.method !== 'string') continue;
    const message: InspectedMessage = { id: record.id ?? null, method: record.method };
    if (record.method === 'tools/call') {
      const params = record.params as Record<string, unknown> | undefined;
      if (params && typeof params.name === 'string') message.toolName = params.name;
    }
    messages.push(message);
  }
  return messages;
}

function buildUpstreamHeaders(
  request: Request,
  route: RoutePolicy,
  principal: Principal,
  env: Record<string, string>,
): { headers: Headers; error?: string } {
  const headers = new Headers();
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }

  if (route.upstream.authEnv) {
    const secret = env[route.upstream.authEnv];
    if (!secret) {
      return { headers, error: `Upstream credential "${route.upstream.authEnv}" is not provisioned` };
    }
    headers.set('authorization', `Bearer ${secret}`);
  }

  if (route.forwardIdentity) {
    headers.set('x-system-connect-principal', principal.email ?? principal.subject);
    headers.set('x-system-connect-route', route.path);
  }

  return { headers };
}

function filterUpstreamHeaders(response: Response): Headers {
  const headers = new Headers();
  response.headers.forEach((value, name) => {
    if (!HOP_BY_HOP_RESPONSE_HEADERS.includes(name.toLowerCase())) {
      headers.set(name, value);
    }
  });
  return headers;
}

async function filterToolsListResponse(
  response: Response,
  route: RoutePolicy,
): Promise<Response> {
  const contentType = response.headers.get('content-type') ?? '';
  if (!contentType.includes('application/json')) return response;
  if ((response.headers.get('content-encoding') ?? '').length > 0) return response;

  let parsed: unknown;
  try {
    parsed = await response.clone().json();
  } catch {
    return response;
  }
  if (
    typeof parsed !== 'object' || parsed === null
    || !('result' in parsed)
  ) {
    return response;
  }
  const result = (parsed as Record<string, unknown>).result as Record<string, unknown> | undefined;
  if (!result || !Array.isArray(result.tools)) return response;

  const filtered = result.tools.filter((tool) => {
    const name = typeof tool === 'object' && tool !== null && typeof (tool as { name?: unknown }).name === 'string'
      ? (tool as { name: string }).name
      : '';
    return toolAllowed(route, name);
  });
  const filteredTools = filtered.length === result.tools.length ? null : filtered;
  if (!filteredTools) return response;

  const body = JSON.stringify({
    ...(parsed as Record<string, unknown>),
    result: { ...result, tools: filteredTools },
  });
  // The upstream content-length describes the unfiltered body; replace it.
  const headers = filterUpstreamHeaders(response);
  headers.delete('content-length');
  headers.set('content-length', String(new TextEncoder().encode(body).length));
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/** Proxy one authenticated MCP request to the route's upstream. */
export async function proxyMcpRequest(input: ProxyRequest): Promise<Response> {
  const { request, route, principal, env } = input;
  const fetchImpl = input.options?.fetchImpl ?? fetch;
  const maxBodyBytes = input.options?.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;

  if (!route.upstream.url) {
    return new Response(
      JSON.stringify({ error: 'upstream_not_configured', error_description: 'Route has no upstream URL' }),
      { status: 500, headers: { 'Content-Type': 'application/json' } },
    );
  }

  const headerResult = buildUpstreamHeaders(request, route, principal, env);
  if (headerResult.error) {
    return new Response(
      JSON.stringify({ error: 'upstream_credential_missing', error_description: headerResult.error }),
      { status: 502, headers: { 'Content-Type': 'application/json' } },
    );
  }

  const method = request.method.toUpperCase();
  const headers = headerResult.headers;
  let body: string | undefined;

  if (method === 'POST') {
    const raw = await request.text();
    // Measure UTF-8 bytes, not UTF-16 code units: multibyte content can
    // otherwise exceed the cap.
    if (new TextEncoder().encode(raw).length > maxBodyBytes) {
      return new Response(
        JSON.stringify({ error: 'payload_too_large', error_description: `Request body exceeds ${maxBodyBytes} bytes` }),
        { status: 413, headers: { 'Content-Type': 'application/json' } },
      );
    }
    const messages = inspectJsonRpcBody(raw);
    if (messages) {
      const denied = messages.find(
        (message) => message.method === 'tools/call'
          && (!message.toolName || !toolAllowed(route, message.toolName)),
      );
      if (denied) {
        return jsonRpcError(
          denied.id,
          -32001,
          `Tool "${denied.toolName ?? '<unknown>'}" is not allowed on route "${route.path}"`,
        );
      }
    }
    body = raw;
  } else if (method !== 'GET' && method !== 'DELETE') {
    return new Response(
      JSON.stringify({ error: 'method_not_allowed', error_description: `Method ${method} is not allowed` }),
      { status: 405, headers: { 'Content-Type': 'application/json' } },
    );
  }

  let upstreamResponse: Response;
  try {
    upstreamResponse = await fetchImpl(route.upstream.url, {
      method,
      headers,
      body,
      redirect: 'manual',
    });
  } catch {
    return new Response(
      JSON.stringify({ error: 'upstream_unavailable', error_description: 'Upstream MCP server could not be reached' }),
      { status: 502, headers: { 'Content-Type': 'application/json' } },
    );
  }

  // Filter when either list is configured: a denylist-only route should not
  // advertise the tools it refuses to call, either.
  const wantsToolsListFilter = method === 'POST'
    && (route.allowedTools !== undefined || route.deniedTools !== undefined)
    && inspectJsonRpcBody(body ?? '')?.some((message) => message.method === 'tools/list');
  if (wantsToolsListFilter) {
    return filterToolsListResponse(upstreamResponse, route);
  }

  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    statusText: upstreamResponse.statusText,
    headers: filterUpstreamHeaders(upstreamResponse),
  });
}