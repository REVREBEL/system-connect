/**
 * Durable session-binding authority (SYS-13).
 *
 * A Durable Object that owns the gateway's session bindings for the whole
 * account. Workers do not guarantee isolate continuity, so the in-memory
 * fallback in `sessions.ts` loses sessions on eviction; this DO is the
 * shared authority that makes session/resume binding durable across Worker
 * instances. A single-threaded DO gives atomic ownership for free: bind,
 * lookup and release serialize per object, and bindings live in DO storage
 * with a TTL checked lazily on lookup.
 *
 * HTTP contract (used by `RemoteSessionStore`; the host is arbitrary, the
 * path routes):
 * - `POST /bind`    body {routePath, upstreamUrl, sessionId, subject, email}
 *     → 200 {ok:true} | 409 {ok:false, reason:"conflict"}
 * - `GET /lookup?routePath=…&sessionId=…` → 200 {binding} | 404 {}
 * - `POST /release` body {routePath, sessionId} → 200 {ok:true}
 *
 * The class is structured-typed (no Workers type package required): Workers
 * instantiates it as `new SessionRegistryDO(state, env)` and routes
 * `fetch()` here; `state.storage` is the DO storage API.
 */
import { SESSION_TTL_MS } from './sessions.js';
import type { SessionBinding } from './sessions.js';

interface DoStorage {
  get<T = unknown>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<boolean>;
}

interface DoState {
  storage: DoStorage;
}

function storageKey(routePath: string, sessionId: string): string {
  return `session:${routePath}\u0000${sessionId}`;
}

function json(status: number, body: Record<string, unknown>): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

export class SessionRegistryDO {
  private readonly state: DoState;

  constructor(state: DoState, _env: unknown) {
    this.state = state;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === 'POST' && url.pathname === '/bind') {
      let payload: { routePath?: unknown; upstreamUrl?: unknown; sessionId?: unknown; subject?: unknown; email?: unknown };
      try {
        payload = await request.json();
      } catch {
        return json(400, { error: 'invalid_body' });
      }
      const { routePath, upstreamUrl, sessionId, subject, email } = payload;
      if (
        typeof routePath !== 'string' || typeof upstreamUrl !== 'string'
        || typeof sessionId !== 'string' || typeof subject !== 'string' || !subject
      ) {
        return json(400, { error: 'invalid_body' });
      }
      const key = storageKey(routePath, sessionId);
      const existing = await this.state.storage.get<SessionBinding>(key);
      if (existing) {
        // Apply the TTL before comparing ownership: an abandoned expired
        // binding must not block a valid re-initialization when the
        // upstream reuses the id.
        if (Date.now() - existing.createdAt > SESSION_TTL_MS) {
          await this.state.storage.delete(key);
        } else if (existing.subject !== subject) {
          return json(409, { ok: false, reason: 'conflict' });
        } else if (existing.routePath !== routePath || existing.upstreamUrl !== upstreamUrl) {
          await this.state.storage.delete(key);
        } else {
          return json(200, { ok: true });
        }
      }
      const binding: SessionBinding = {
        subject,
        email: typeof email === 'string' ? email : undefined,
        routePath,
        upstreamUrl,
        createdAt: Date.now(),
      };
      await this.state.storage.put(key, binding);
      return json(200, { ok: true });
    }

    if (request.method === 'GET' && url.pathname === '/lookup') {
      const routePath = url.searchParams.get('routePath') ?? '';
      const sessionId = url.searchParams.get('sessionId') ?? '';
      if (!routePath || !sessionId) return json(400, { error: 'missing_params' });
      const key = storageKey(routePath, sessionId);
      const binding = await this.state.storage.get<SessionBinding>(key);
      if (!binding) return json(404, {});
      if (Date.now() - binding.createdAt > SESSION_TTL_MS) {
        await this.state.storage.delete(key);
        return json(404, {});
      }
      return json(200, { binding });
    }

    if (request.method === 'POST' && url.pathname === '/release') {
      let payload: { routePath?: unknown; sessionId?: unknown };
      try {
        payload = await request.json();
      } catch {
        return json(400, { error: 'invalid_body' });
      }
      const { routePath, sessionId } = payload;
      if (typeof routePath !== 'string' || typeof sessionId !== 'string') {
        return json(400, { error: 'invalid_body' });
      }
      await this.state.storage.delete(storageKey(routePath, sessionId));
      return json(200, { ok: true });
    }

    return json(404, { error: 'not_found' });
  }
}