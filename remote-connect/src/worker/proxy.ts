/**
 * Upstream MCP proxy with header allowlisting, tool policy, Origin
 * validation and session binding (SYS-13).
 *
 * Forwards authenticated MCP traffic to a route's upstream server. The
 * upstream never sees client credentials:
 *
 * - Only allowlisted MCP protocol headers are forwarded (deny by default);
 *   `Authorization`, `Cookie`, `Cf-Access-*` and every other client header
 *   is dropped. `Origin` is validated first (MCP Streamable HTTP
 *   DNS-rebinding protection) and forwarded only when allowed, so the
 *   upstream can enforce its own Origin check too.
 * - The verified principal is injected as identity headers only when the
 *   route explicitly opts in (`forwardIdentity`).
 * - An upstream bearer credential is injected only from a provisioned
 *   Worker secret named by the route (`upstream.authEnv`); a missing
 *   secret denies the request (502) instead of forwarding unauthenticated.
 * - `tools/call` requests for tools outside the route policy are rejected
 *   with a JSON-RPC error before reaching the upstream; `tools/list`
 *   responses are filtered in every supported Streamable HTTP response
 *   format (JSON and SSE), and policy-bearing responses in any other
 *   format fail closed instead of advertising denied tools.
 * - `Mcp-Session-Id` is enforced against the gateway's session registry
 *   (sessions.ts): every session is bound to the verified principal, route
 *   and upstream, and mismatched ids on POST/GET/DELETE/resume are
 *   rejected — a replayed id cannot ride another principal's session.
 */
import type { Principal, RoutePolicy } from './auth/types.js';
import { toolAllowed } from './auth/policy.js';
import { sessionRegistry } from './sessions.js';

/** Headers copied to the upstream request. Everything else is dropped. */
export const FORWARDED_REQUEST_HEADERS: readonly string[] = [
  'content-type',
  'accept',
  'accept-language',
  'mcp-protocol-version',
  'mcp-method',
  'mcp-session-id',
  'last-event-id',
  // Validated against the allowlist before reaching this point; forwarded
  // so the upstream can enforce its own Origin check.
  'origin',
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
  /**
   * Allowed Origin values (resolved from config; an empty list means
   * "same origin as the request"). A present Origin outside this list is
   * rejected with 403 per the MCP Streamable HTTP transport.
   */
  allowedOrigins: string[];
  options?: ProxyOptions;
}

function jsonResponse(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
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

/**
 * Validate a present Origin against the allowlist (MCP Streamable HTTP
 * DNS-rebinding protection). Absent Origin is fine (non-browser clients).
 * Returns null when allowed, or the 403 response.
 */
export function validateOrigin(request: Request, allowedOrigins: string[]): Response | null {
  const raw = request.headers.get('origin');
  if (raw === null) return null;

  let normalized: string;
  try {
    normalized = new URL(raw).origin;
  } catch {
    normalized = raw.trim().replace(/\/+$/, '');
  }

  // With no configured allowlist, same-origin requests are allowed.
  const effective = allowedOrigins.length > 0
    ? allowedOrigins
    : [new URL(request.url).origin];
  if (effective.includes(normalized)) return null;

  return jsonResponse(403, {
    error: 'origin_not_allowed',
    error_description: 'Origin is not in the gateway allowlist',
  });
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

/** Filter a parsed `tools/list` result in place; returns the filtered list or null. */
function filterToolArray(route: RoutePolicy, tools: unknown[]): unknown[] | null {
  const filtered = tools.filter((tool) => {
    const name = typeof tool === 'object' && tool !== null && typeof (tool as { name?: unknown }).name === 'string'
      ? (tool as { name: string }).name
      : '';
    return toolAllowed(route, name);
  });
  return filtered.length === tools.length ? null : filtered;
}

/** Filter one JSON-RPC message; returns the replacement message or null when unchanged. */
function filterToolsInMessage(route: RoutePolicy, parsed: Record<string, unknown>): Record<string, unknown> | null {
  const result = parsed.result as Record<string, unknown> | undefined;
  if (!result || !Array.isArray(result.tools)) return null;
  const filteredTools = filterToolArray(route, result.tools);
  if (!filteredTools) return null;
  return { ...parsed, result: { ...result, tools: filteredTools } };
}

async function filterToolsListJson(response: Response, route: RoutePolicy): Promise<Response> {
  let parsed: unknown;
  try {
    // fetch() transparently decodes content-encodings, so the decoded body
    // is what gets filtered; the re-emitted body is then plain.
    parsed = await response.clone().json();
  } catch {
    // Unparseable body: nothing structured is advertised; pass through.
    return response;
  }
  if (typeof parsed !== 'object' || parsed === null || !('result' in parsed)) {
    return response;
  }
  const replacement = filterToolsInMessage(route, parsed as Record<string, unknown>);
  if (!replacement) return response;

  const body = JSON.stringify(replacement);
  // The upstream content-length/content-encoding describe the unfiltered,
  // possibly encoded body; both are stale once replaced.
  const headers = filterUpstreamHeaders(response);
  headers.delete('content-length');
  headers.delete('content-encoding');
  headers.set('content-length', String(new TextEncoder().encode(body).length));
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/**
 * Filter a `tools/list` response carried as Server-Sent Events. The stream
 * is buffered (discovery responses are short), every `data:` payload must
 * parse, and JSON-RPC tool lists are filtered. Anything unexpected fails
 * closed: an unparseable discovery stream must not advertise tools the
 * route policy denies.
 */
async function filterToolsListSse(response: Response, route: RoutePolicy): Promise<Response> {
  const text = await response.text();
  const blocks = text.split(/\r?\n\r?\n/);
  const outBlocks: string[] = [];

  for (const block of blocks) {
    if (block.length === 0) {
      outBlocks.push(block);
      continue;
    }
    const otherLines: string[] = [];
    const dataLines: string[] = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).replace(/^ /, ''));
      } else {
        otherLines.push(line);
      }
    }
    if (dataLines.length === 0) {
      outBlocks.push(block);
      continue;
    }
    const data = dataLines.join('\n');
    let parsed: unknown;
    try {
      parsed = JSON.parse(data);
    } catch {
      // Fail closed: cannot prove this payload carries no denied tools.
      return jsonResponse(502, {
        error: 'tools_policy_unenforceable',
        error_description: 'Upstream tools/list SSE payload could not be validated against the route tool policy',
      });
    }
    if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
      const replacement = filterToolsInMessage(route, parsed as Record<string, unknown>);
      if (replacement) {
        outBlocks.push([...otherLines, `data: ${JSON.stringify(replacement)}`].join('\r\n'));
        continue;
      }
    }
    outBlocks.push([...otherLines, ...dataLines.map((line) => `data: ${line}`)].join('\r\n'));
  }

  const headers = filterUpstreamHeaders(response);
  headers.delete('content-length');
  // The body is re-emitted as plain (decoded) text.
  headers.delete('content-encoding');
  headers.set('content-type', 'text/event-stream');
  const body = outBlocks.join('\r\n\r\n');
  headers.set('content-length', String(new TextEncoder().encode(body).length));
  return new Response(body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/**
 * Enforce the route tool policy on a `tools/list` response across the
 * response formats Streamable HTTP allows. Formats that cannot carry a
 * policy check fail closed.
 */
async function enforceToolsListPolicy(response: Response, route: RoutePolicy): Promise<Response> {
  if (response.status === 202 || response.status === 204) return response;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    return filterToolsListJson(response, route);
  }
  if (contentType.includes('text/event-stream')) {
    return filterToolsListSse(response, route);
  }
  // No body at all: nothing is advertised, pass through.
  const bodyPreview = (await response.clone().text()).trim();
  if (bodyPreview.length === 0) return response;
  return jsonResponse(502, {
    error: 'tools_policy_unenforceable',
    error_description: `Route "${route.path}" tool policy cannot be enforced on content-type "${contentType.split(';')[0]}"`,
  });
}

/** Proxy one authenticated MCP request to the route's upstream. */
export async function proxyMcpRequest(input: ProxyRequest): Promise<Response> {
  const { request, route, principal, env } = input;
  const fetchImpl = input.options?.fetchImpl ?? fetch;
  const maxBodyBytes = input.options?.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;

  if (!route.upstream.url) {
    return jsonResponse(500, { error: 'upstream_not_configured', error_description: 'Route has no upstream URL' });
  }

  // MCP Streamable HTTP DNS-rebinding protection: validate Origin first.
  const originResponse = validateOrigin(request, input.allowedOrigins);
  if (originResponse) return originResponse;

  const headerResult = buildUpstreamHeaders(request, route, principal, env);
  if (headerResult.error) {
    return jsonResponse(502, {
      error: 'upstream_credential_missing',
      error_description: headerResult.error,
    });
  }

  const method = request.method.toUpperCase();
  const headers = headerResult.headers;
  let body: string | undefined;
  let postMessages: InspectedMessage[] | null = null;

  if (method === 'POST') {
    const raw = await request.text();
    // Measure UTF-8 bytes, not UTF-16 code units: multibyte content can
    // otherwise exceed the cap.
    if (new TextEncoder().encode(raw).length > maxBodyBytes) {
      return jsonResponse(413, {
        error: 'payload_too_large',
        error_description: `Request body exceeds ${maxBodyBytes} bytes`,
      });
    }
    postMessages = inspectJsonRpcBody(raw);
    if (postMessages) {
      const denied = postMessages.find(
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
    return jsonResponse(405, {
      error: 'method_not_allowed',
      error_description: `Method ${method} is not allowed`,
    });
  }

  // Session binding: a client-supplied Mcp-Session-Id (POST, GET, DELETE or
  // resume via Last-Event-ID) must belong to this principal on this route's
  // upstream. Unknown ids fail closed (404); foreign ids are refused (403).
  const clientSessionId = request.headers.get('mcp-session-id');
  if (clientSessionId) {
    const binding = sessionRegistry.lookup(route.path, clientSessionId);
    if (!binding) {
      return jsonResponse(404, {
        error: 'unknown_session',
        error_description: 'Session id is not bound to this route; re-initialize',
      });
    }
    if (!sessionRegistry.matches(binding, principal.subject, route.upstream.url)) {
      return jsonResponse(403, {
        error: 'session_forbidden',
        error_description: 'Session id belongs to a different principal or upstream',
      });
    }
  }

  // A fresh initialize (no client session id yet) captures the id the
  // upstream issues and binds it to this principal/route/upstream.
  const isFreshInitialize = method === 'POST'
    && !clientSessionId
    && (postMessages?.some((message) => message.method === 'initialize') ?? false);

  let upstreamResponse: Response;
  try {
    upstreamResponse = await fetchImpl(route.upstream.url, {
      method,
      headers,
      body,
      redirect: 'manual',
    });
  } catch {
    return jsonResponse(502, {
      error: 'upstream_unavailable',
      error_description: 'Upstream MCP server could not be reached',
    });
  }

  if (isFreshInitialize) {
    const issuedSessionId = upstreamResponse.headers.get('mcp-session-id');
    if (issuedSessionId) {
      const bindResult = sessionRegistry.bind(route.path, route.upstream.url!, issuedSessionId, {
        subject: principal.subject,
        email: principal.email,
      });
      if (!bindResult.ok) {
        // The upstream issued an id already bound to another principal:
        // refuse rather than hand one caller another's session.
        return jsonResponse(403, {
          error: 'session_conflict',
          error_description: 'Upstream issued a session id already bound to another principal',
        });
      }
    }
  } else if (upstreamResponse.headers.get('mcp-session-id')) {
    // Only a fresh initialize may introduce a session id; strip any others
    // to prevent session confusion.
    const headersCopy = filterUpstreamHeaders(upstreamResponse);
    headersCopy.delete('mcp-session-id');
    upstreamResponse = new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: headersCopy,
    });
  }

  // Release the binding when the client terminates the session.
  if (method === 'DELETE' && clientSessionId
    && upstreamResponse.status >= 200 && upstreamResponse.status < 300) {
    sessionRegistry.release(route.path, clientSessionId);
  }

  // Filter when either list is configured: a denylist-only route should not
  // advertise the tools it refuses to call, either.
  const wantsToolsListFilter = method === 'POST'
    && (route.allowedTools !== undefined || route.deniedTools !== undefined)
    && postMessages?.some((message) => message.method === 'tools/list') === true;
  if (wantsToolsListFilter) {
    return enforceToolsListPolicy(upstreamResponse, route);
  }

  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    statusText: upstreamResponse.statusText,
    headers: filterUpstreamHeaders(upstreamResponse),
  });
}