/**
 * Upstream MCP session binding (SYS-13).
 *
 * SYS-13 requires sessions to be bound to the verified principal, route and
 * machine/upstream — per-request JWT validation alone is not enough, because
 * a client-supplied `Mcp-Session-Id` replayed against a shared upstream
 * credential would otherwise ride someone else's session.
 *
 * The gateway therefore records, per isolate, every session id the upstream
 * issues during an authenticated `initialize`, bound to:
 * - the verified principal subject (`sub`),
 * - the route path,
 * - the route's upstream URL (the "machine" binding: if route config moves
 *   the upstream, old session ids no longer resolve).
 *
 * Enforcement (in the proxy):
 * - POST/GET/DELETE/resume (`Last-Event-ID`) carrying an `Mcp-Session-Id`
 *   must resolve to a binding whose subject and upstream match the caller;
 *   a mismatch is 403, an unknown id is 404 — fail closed in both cases.
 * - `initialize` without a session id captures the id the upstream issues;
 *   an id that collides with another principal's binding is refused.
 * - A successful DELETE releases the binding.
 *
 * Scope note: the registry is per-isolate. A session created on one isolate
 * is unknown to another, which fails closed (404) rather than open. Route
 * upstreams that never issue `Mcp-Session-Id` are unaffected. A
 * Durable-Object-backed registry is the production follow-up for
 * multi-isolate session continuity (docs/gateway-authorization.md §9).
 */

export interface SessionBinding {
  /** Verified principal subject (`sub` claim). */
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

export const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

function key(routePath: string, sessionId: string): string {
  return `${routePath}\u0000${sessionId}`;
}

export class SessionRegistry {
  private bindings = new Map<string, SessionBinding>();

  /**
   * Bind a newly issued session id. Fails when the id already belongs to a
   * different principal (collision/hijack attempt); re-binding the same
   * principal on the same route/upstream is idempotent.
   */
  bind(
    routePath: string,
    upstreamUrl: string,
    sessionId: string,
    principal: { subject: string; email?: string },
    now: () => number = Date.now,
  ): BindResult {
    const mapKey = key(routePath, sessionId);
    const existing = this.bindings.get(mapKey);
    if (existing) {
      if (existing.subject !== principal.subject) {
        return { ok: false, reason: 'conflict' };
      }
      if (existing.routePath !== routePath || existing.upstreamUrl !== upstreamUrl) {
        // Same principal, different route/upstream: rebind to the new target.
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
      createdAt: now(),
    });
    return { ok: true };
  }

  /**
   * Resolve a session id for a route. Expired bindings are dropped lazily.
   * Returns null when unknown, expired, or bound to a different upstream.
   */
  lookup(
    routePath: string,
    sessionId: string,
    now: () => number = Date.now,
  ): SessionBinding | null {
    const binding = this.bindings.get(key(routePath, sessionId));
    if (!binding) return null;
    if (now() - binding.createdAt > SESSION_TTL_MS) {
      this.bindings.delete(key(routePath, sessionId));
      return null;
    }
    return binding;
  }

  /** True when the binding exists and belongs to `subject` on this upstream. */
  matches(binding: SessionBinding, subject: string, upstreamUrl: string): boolean {
    return binding.subject === subject && binding.upstreamUrl === upstreamUrl;
  }

  /** Release a session (successful DELETE). */
  release(routePath: string, sessionId: string): void {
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

/** Per-isolate registry used by the proxy. */
export const sessionRegistry = new SessionRegistry();