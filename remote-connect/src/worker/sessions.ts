/**
 * Upstream MCP session binding — store contract and in-memory implementation
 * (SYS-13).
 *
 * SYS-13 requires sessions bound to the verified principal, route and
 * machine/upstream — per-request JWT validation alone is not enough, because
 * a client-supplied `Mcp-Session-Id` replayed against a shared upstream
 * credential would otherwise ride someone else's session.
 *
 * The gateway therefore records every session id the upstream issues during
 * an authenticated `initialize`, bound to:
 * - the verified principal's stable subject key (`sub`, or an
 *   `email:`-namespaced derivation for email-only assertions),
 * - the route path,
 * - the route's upstream URL (the "machine" binding: if route config moves
 *   the upstream, old session ids no longer resolve).
 *
 * Enforcement (in the proxy):
 * - POST/GET/DELETE/resume (`Last-Event-ID`) carrying an `Mcp-Session-Id`
 *   must resolve to a binding whose subject and upstream match the caller;
 *   a mismatch is 403, an unknown id is 404 — fail closed in both cases.
 * - A `Last-Event-ID` without a bound session is refused outright:
 *   resumable streams require an authenticated, bound session.
 * - `initialize` without a session id captures the id the upstream issues;
 *   an id that collides with another principal's binding is refused.
 * - A successful DELETE releases the binding.
 *
 * Storage: `SessionStore` is the contract. The production store is the
 * Durable Object authority (`sessions-do.ts` + `session-store-remote.ts`),
 * shared across isolates with single-threaded atomic ownership. The
 * in-memory store here is the explicit single-isolate fallback for local
 * development and tests only: Workers do not guarantee isolate continuity,
 * so with the fallback a session created on one isolate is unknown to
 * another and fails closed (404) rather than open. Deployments that expect
 * session/resume traffic MUST bind the Durable Object (see wrangler.toml).
 */

export interface SessionBinding {
  /** Verified principal subject key (`sub` or `email:<email>`). */
  subject: string;
  /** Principal email, for logs only. */
  email?: string;
  /** Route path the session was created on. */
  routePath: string;
  /** Upstream URL the session was created against. */
  upstreamUrl: string;
  createdAt: number;
}

export type BindResult =
  | { ok: true }
  /** The id is already bound to a different principal: refuse the collision. */
  | { ok: false; reason: 'conflict' };

export interface SessionStore {
  bind(
    routePath: string,
    upstreamUrl: string,
    sessionId: string,
    principal: { subject: string; email?: string },
    now?: number,
  ): Promise<BindResult>;
  lookup(routePath: string, sessionId: string, now?: number): Promise<SessionBinding | null>;
  release(routePath: string, sessionId: string): Promise<void>;
}

export const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

/** True when the binding belongs to `subject` on this upstream. */
export function bindingMatches(
  binding: SessionBinding,
  subject: string,
  upstreamUrl: string,
): boolean {
  return binding.subject === subject && binding.upstreamUrl === upstreamUrl;
}

function key(routePath: string, sessionId: string): string {
  return `${routePath}\u0000${sessionId}`;
}

/** Single-isolate in-memory store (development/tests fallback). */
export class MemorySessionStore implements SessionStore {
  private bindings = new Map<string, SessionBinding>();

  async bind(
    routePath: string,
    upstreamUrl: string,
    sessionId: string,
    principal: { subject: string; email?: string },
    now: number = Date.now(),
  ): Promise<BindResult> {
    const mapKey = key(routePath, sessionId);
    const existing = this.bindings.get(mapKey);
    if (existing) {
      // Apply the TTL before comparing ownership (mirrors the DO authority):
      // an abandoned expired binding must not block a valid re-bind.
      if (now - existing.createdAt > SESSION_TTL_MS) {
        this.bindings.delete(mapKey);
      } else if (existing.subject !== principal.subject) {
        return { ok: false, reason: 'conflict' };
      } else if (existing.routePath !== routePath || existing.upstreamUrl !== upstreamUrl) {
        this.bindings.delete(mapKey);
      } else {
        return { ok: true };
      }
    }
    this.bindings.set(mapKey, {
      subject: principal.subject,
      email: principal.email,
      routePath,
      upstreamUrl,
      createdAt: now,
    });
    return { ok: true };
  }

  async lookup(routePath: string, sessionId: string, now: number = Date.now()): Promise<SessionBinding | null> {
    const mapKey = key(routePath, sessionId);
    const binding = this.bindings.get(mapKey);
    if (!binding) return null;
    if (now - binding.createdAt > SESSION_TTL_MS) {
      this.bindings.delete(mapKey);
      return null;
    }
    return binding;
  }

  async release(routePath: string, sessionId: string): Promise<void> {
    this.bindings.delete(key(routePath, sessionId));
  }

  /** Test hook: drop all bindings. */
  clear(): void {
    this.bindings.clear();
  }

  /** Current binding count (test/observability). */
  get size(): number {
    return this.bindings.size;
  }
}

/** Per-isolate fallback store used by the gateway when no Durable Object is bound. */
export const memorySessionStore = new MemorySessionStore();

// Keep the historical export name for tests.
export const sessionRegistry = memorySessionStore;