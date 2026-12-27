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
 *   discovery responses are filtered in every supported Streamable HTTP
 *   response format — buffered for POST (JSON and SSE, fail closed on
 *   unparseable discovery bodies) and stream-filtered for resumed GET
 *   streams — and policy-bearing responses in any other format fail closed
 *   instead of advertising denied tools.
 * - `Mcp-Session-Id` is enforced against the gateway's session store
 *   (sessions.ts / sessions-do.ts): every session is bound to the verified
 *   principal, route and upstream, and mismatched ids on POST/GET/DELETE/
 *   resume are rejected — a replayed id cannot ride another principal's
 *   session. A `Last-Event-ID` without a bound session is refused outright:
 *   resumable streams require an authenticated, bound session.
 */
import type { Principal, RoutePolicy } from './auth/types.js';
import { toolAllowed } from './auth/policy.js';
import { validateOrigin } from './auth/origin.js';
import type { SessionStore } from './sessions.js';
import { bindingMatches } from './sessions.js';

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
  /** Session binding authority (Durable Object in production, memory in dev). */
  store: SessionStore;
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

function hasToolPolicy(route: RoutePolicy): boolean {
  return route.allowedTools !== undefined || route.deniedTools !== undefined;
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
 * Split one SSE event block into its non-data and data lines. Data lines are
 * returned with the `data:` prefix and optional single space normalized
 * away. Comment/`id`/`event`/`retry` lines are preserved verbatim.
 */
function splitSseBlock(block: string): {
  otherLines: string[];
  dataLinesRaw: string[];
  data: string;
} {
  const otherLines: string[] = [];
  const dataLinesRaw: string[] = [];
  const dataValues: string[] = [];
  // Buffered blocks keep their original line endings; the stream filter's
  // buffer is normalized to LF — splitting on any SSE terminator handles both.
  for (const line of block.split(/\r\n|\r|\n/)) {
    if (line.startsWith('data:')) {
      dataLinesRaw.push(line);
      dataValues.push(line.slice(5).replace(/^ /, ''));
    } else {
      otherLines.push(line);
    }
  }
  return { otherLines, dataLinesRaw, data: dataValues.join('\n') };
}

/**
 * Filter a POST `tools/list` response carried as SSE. One parser for both
 * directions: the response body is piped through the same incremental
 * `createSsePolicyStream` used for GET/resume streams (chunk-safe
 * normalization of CRLF/CR/LF, correct handling of blank and priming
 * events), then buffered — a discovery answer is short. A malformed
 * policy-bearing payload terminates the stream, which fails closed here as
 * 502 rather than forwarding an unfiltered discovery body.
 */
async function filterToolsListSse(response: Response, route: RoutePolicy): Promise<Response> {
  if (!response.body) return response;
  let text: string;
  try {
    text = await new Response(
      response.body.pipeThrough(createSsePolicyStream(route)),
    ).text();
  } catch {
    return jsonResponse(502, {
      error: 'tools_policy_unenforceable',
      error_description: 'Upstream tools/list SSE payload could not be validated against the route tool policy',
    });
  }
  const headers = filterUpstreamHeaders(response);
  headers.delete('content-length');
  headers.delete('content-encoding');
  headers.set('content-type', 'text/event-stream');
  headers.set('content-length', String(new TextEncoder().encode(text).length));
  return new Response(text, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

/**
 * Incremental SSE filter for streamed (GET/resume) responses: preserves
 * valid streaming semantics — events are filtered as they arrive, comment
 * lines, `id:` lines and empty-data priming frames pass through untouched —
 * while any JSON-RPC tool list in the stream is filtered to the route
 * policy. Off-spec non-JSON payloads cannot be rendered as tool
 * descriptions by MCP clients and pass through; a stream that stops being
 * well-formed after carrying policy-relevant content is terminated rather
 * than leaked.
 */
export function createSsePolicyStream(route: RoutePolicy): TransformStream<Uint8Array, Uint8Array> {
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let buffer = '';
  // A '\r' at a chunk boundary may begin a CRLF pair whose '\n' arrives in
  // the next chunk. It is held here (pendingCR) until resolved, so
  // normalization never misses a split delimiter.
  let pendingCR = false;

  const emitBlock = (block: string, controller: TransformStreamDefaultController<Uint8Array>): void => {
    const { otherLines, dataLinesRaw, data } = splitSseBlock(block);
    if (dataLinesRaw.length > 0 && data.trim().length > 0) {
      let parsed: unknown;
      let parsedOk = true;
      try {
        parsed = JSON.parse(data);
      } catch {
        parsedOk = false;
      }
      if (!parsedOk) {
        // Fail closed: a malformed discovery payload must never pass
        // through unfiltered. Terminate the stream.
        controller.error(new Error('Malformed SSE data payload in policy-filtered stream'));
        return;
      }
      if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
        const replacement = filterToolsInMessage(route, parsed as Record<string, unknown>);
        if (replacement) {
          const out = [...otherLines, `data: ${JSON.stringify(replacement)}`].join('\n');
          controller.enqueue(encoder.encode(`${out}\n\n`));
          return;
        }
      }
    }
    // Unfiltered (or non-message) event: re-emit verbatim, original data
    // lines untouched — priming frames (`id:` + empty `data:`) included.
    const out = [...otherLines, ...dataLinesRaw].join('\n');
    controller.enqueue(encoder.encode(`${out}\n\n`));
  };

  // Normalize line endings across chunk boundaries (CRLF pairs and lone CRs
  // are both SSE line terminators), then split complete event blocks.
  const feed = (text: string, controller: TransformStreamDefaultController<Uint8Array>): void => {
    if (pendingCR) {
      // The held '\r' is a line terminator either way; if the next chunk
      // starts with '\n', the CRLF pair is complete and the '\n' is consumed.
      buffer += '\n';
      if (text.startsWith('\n')) text = text.slice(1);
      pendingCR = false;
    }
    if (text.endsWith('\r')) {
      pendingCR = true;
      text = text.slice(0, -1);
    }
    buffer += text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    let separator = buffer.indexOf('\n\n');
    while (separator >= 0) {
      const block = buffer.slice(0, separator);
      buffer = buffer.slice(separator + 2);
      if (block.trim().length > 0) {
        emitBlock(block, controller);
      }
      separator = buffer.indexOf('\n\n');
    }
  };

  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      feed(decoder.decode(chunk, { stream: true }), controller);
    },
    flush(controller) {
      const rest = decoder.decode();
      if (rest.length > 0) feed(rest, controller);
      if (pendingCR) buffer += '\n';
      if (buffer.trim().length > 0) {
        emitBlock(buffer, controller);
      }
    },
  });
}

/**
 * Enforce the route tool policy on a POST `tools/list` response across the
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

/**
 * Enforce the route tool policy on a GET response (SSE stream, possibly a
 * resumed replay of earlier messages). JSON answers are filtered as a
 * whole; event streams are filtered incrementally so valid streaming
 * semantics survive; anything else with a body fails closed.
 */
async function enforceDiscoveryPolicyGet(response: Response, route: RoutePolicy): Promise<Response> {
  if (response.status === 202 || response.status === 204) return response;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    return filterToolsListJson(response, route);
  }
  if (contentType.includes('text/event-stream')) {
    if (!response.body) return response;
    const headers = filterUpstreamHeaders(response);
    // Streaming length is unknown; let the runtime frame the response.
    headers.delete('content-length');
    return new Response(response.body.pipeThrough(createSsePolicyStream(route)), {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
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

  // Resumable streams require a bound session: a Last-Event-ID without an
  // Mcp-Session-Id is refused instead of reaching the upstream unbound.
  const lastEventId = request.headers.get('last-event-id');
  const clientSessionId = request.headers.get('mcp-session-id');
  if (lastEventId !== null && !clientSessionId) {
    return jsonResponse(400, {
      error: 'unbound_resume',
      error_description: 'Last-Event-ID requires an authenticated bound session; re-initialize',
    });
  }

  // Session binding: a client-supplied Mcp-Session-Id (POST, GET, DELETE or
  // resume via Last-Event-ID) must belong to this principal on this route's
  // upstream. Unknown ids fail closed (404); foreign ids are refused (403).
  if (clientSessionId) {
    let binding;
    try {
      binding = await input.store.lookup(route.path, clientSessionId);
    } catch {
      return jsonResponse(503, {
        error: 'session_store_unavailable',
        error_description: 'Session binding authority could not be reached',
      });
    }
    if (!binding) {
      return jsonResponse(404, {
        error: 'unknown_session',
        error_description: 'Session id is not bound to this route; re-initialize',
      });
    }
    if (!bindingMatches(binding, principal.subject, route.upstream.url!)) {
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
      let bindResult;
      try {
        bindResult = await input.store.bind(route.path, route.upstream.url!, issuedSessionId, {
          subject: principal.subject,
          email: principal.email,
        });
      } catch {
        return jsonResponse(503, {
          error: 'session_store_unavailable',
          error_description: 'Session binding authority could not be reached',
        });
      }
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
    try {
      await input.store.release(route.path, clientSessionId);
    } catch (error) {
      // Best-effort: the binding expires via TTL regardless, but a release
      // failure must be visible in logs, never silent.
      console.error(
        '[gateway] session release failed:',
        error instanceof Error ? error.message : String(error),
      );
    }
  }

  // Discovery policy enforcement. POST tools/list is buffered and strict;
  // GET responses (including resumed replays) are filtered in whatever
  // format they arrive, on routes that configure a tool policy.
  const wantsToolsListFilter = method === 'POST'
    && hasToolPolicy(route)
    && postMessages?.some((message) => message.method === 'tools/list') === true;
  if (wantsToolsListFilter) {
    return enforceToolsListPolicy(upstreamResponse, route);
  }
  if (method === 'GET' && hasToolPolicy(route)) {
    return enforceDiscoveryPolicyGet(upstreamResponse, route);
  }

  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    statusText: upstreamResponse.statusText,
    headers: filterUpstreamHeaders(upstreamResponse),
  });
}