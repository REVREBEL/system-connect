/**
 * Remote (Durable Object) session store + store resolution (SYS-13).
 *
 * `RemoteSessionStore` speaks the `SessionRegistryDO` HTTP contract through
 * a Durable Object stub. `resolveSessionStore` picks the store for a request:
 * the bound Durable Object namespace (`env.SESSION_REGISTRY`, configured in
 * wrangler.toml) when present — the production authority shared across
 * isolates — and the explicit single-isolate in-memory fallback otherwise
 * (local development and tests; sessions then fail closed across isolates).
 */
import type { BindResult, SessionBinding, SessionStore } from './sessions.js';
import { memorySessionStore } from './sessions.js';

/** Minimal structural type for a Durable Object stub. */
export interface DurableObjectStub {
  fetch(input: string | Request, init?: RequestInit): Promise<Response>;
}

/** Minimal structural type for a Durable Object namespace. */
export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStub;
}

const DO_ORIGIN = 'https://session.internal';

export class RemoteSessionStore implements SessionStore {
  private readonly stub: DurableObjectStub;

  constructor(stub: DurableObjectStub) {
    this.stub = stub;
  }

  async bind(
    routePath: string,
    upstreamUrl: string,
    sessionId: string,
    principal: { subject: string; email?: string },
  ): Promise<BindResult> {
    const response = await this.stub.fetch(`${DO_ORIGIN}/bind`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        routePath,
        upstreamUrl,
        sessionId,
        subject: principal.subject,
        email: principal.email,
      }),
    });
    if (response.status === 200) return { ok: true };
    if (response.status === 409) return { ok: false, reason: 'conflict' };
    // Fail closed: an unavailable authority must not mint unbound sessions.
    throw new Error(`session bind failed with status ${response.status}`);
  }

  async lookup(routePath: string, sessionId: string): Promise<SessionBinding | null> {
    const params = new URLSearchParams({ routePath, sessionId });
    const response = await this.stub.fetch(`${DO_ORIGIN}/lookup?${params.toString()}`);
    if (response.status === 404) return null;
    if (!response.ok) {
      throw new Error(`session lookup failed with status ${response.status}`);
    }
    const body = await response.json() as { binding?: SessionBinding };
    return body.binding ?? null;
  }

  async release(routePath: string, sessionId: string): Promise<void> {
    const response = await this.stub.fetch(`${DO_ORIGIN}/release`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ routePath, sessionId }),
    });
    // Surface release failures: the caller decides best-effort vs. fatal,
    // but a silent "success" on an errored DO would hide a stuck binding.
    if (!response.ok) {
      throw new Error(`session release failed with status ${response.status}`);
    }
  }
}

/**
 * The store selected when no Durable Object is bound and no explicit
 * opt-in is given. Every binding operation fails closed (the proxy turns
 * store errors into 503), so a deployment that expects session/resume
 * traffic can never silently fall back to per-isolate memory: Workers do
 * not guarantee isolate continuity, and named environments do not inherit
 * top-level bindings.
 */
export class DeniedSessionStore implements SessionStore {
  async bind(): Promise<never> {
    throw new Error(
      'Session binding authority is not configured. Bind the SESSION_REGISTRY '
      + 'Durable Object, or set GATEWAY_ALLOW_MEMORY_SESSIONS=true to explicitly '
      + 'opt into the single-isolate memory store (development/tests only).',
    );
  }

  async lookup(): Promise<never> {
    throw new Error(
      'Session binding authority is not configured. Bind the SESSION_REGISTRY '
      + 'Durable Object, or set GATEWAY_ALLOW_MEMORY_SESSIONS=true to explicitly '
      + 'opt into the single-isolate memory store (development/tests only).',
    );
  }

  async release(): Promise<void> {
    // Nothing could ever have been bound; no-op.
  }
}

const deniedSessionStore = new DeniedSessionStore();

/**
 * Resolve the session store for a Worker invocation:
 * 1. A Durable Object namespace binding named `SESSION_REGISTRY` selects
 *    the shared authority (production; declared per environment in
 *    wrangler.toml — named environments do not inherit top-level bindings).
 * 2. `GATEWAY_ALLOW_MEMORY_SESSIONS=true` explicitly opts into the
 *    single-isolate memory store (development and tests only).
 * 3. Otherwise the denied store: session operations fail closed (503)
 *    instead of silently using per-isolate state.
 */
export function resolveSessionStore(env: Record<string, unknown>): SessionStore {
  const namespace = env.SESSION_REGISTRY as DurableObjectNamespaceLike | undefined;
  if (namespace && typeof namespace.idFromName === 'function' && typeof namespace.get === 'function') {
    return new RemoteSessionStore(namespace.get(namespace.idFromName('gateway-sessions')));
  }
  if (env.GATEWAY_ALLOW_MEMORY_SESSIONS === 'true') {
    return memorySessionStore;
  }
  return deniedSessionStore;
}