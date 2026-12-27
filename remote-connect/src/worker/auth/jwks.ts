/**
 * JWKS client for Cloudflare Access signing keys (SYS-13).
 *
 * Fetches the team's JWKS document (default
 * `https://<team-domain>/cdn-cgi/access/certs`), caches it for a TTL, and
 * refreshes once on an unknown `kid` so key rotation is picked up without a
 * restart. Fails closed: any fetch or parse problem yields `null`, and the
 * caller rejects the assertion.
 *
 * The fetch implementation is injectable for tests; production uses the
 * Workers/Node global `fetch`.
 */

export interface Jwk {
  kty?: string;
  kid?: string;
  n?: string;
  e?: string;
  alg?: string;
  use?: string;
}

export interface JwksDocument {
  keys?: Jwk[];
}

export interface JwksClientOptions {
  url: string;
  fetchImpl?: typeof fetch;
  /** Cache TTL in milliseconds. Default 300000 (5 minutes). */
  ttlMs?: number;
  /**
   * Minimum interval between refresh attempts. Default 30000 (30 seconds);
   * tests may set 0. Without it an unauthenticated caller could force one
   * outbound JWKS fetch per request by presenting tokens with random kids,
   * and a JWKS outage would retry on every request.
   */
  refreshMinIntervalMs?: number;
  /** Time source, injectable for tests. Defaults to Date.now. */
  now?: () => number;
}

const DEFAULT_TTL_MS = 300_000;
const DEFAULT_REFRESH_MIN_INTERVAL_MS = 30_000;
/** Hard timeout on a JWKS fetch so a slow endpoint cannot stall requests. */
const FETCH_TIMEOUT_MS = 5_000;

interface CacheEntry {
  keys: Map<string, Jwk>;
  fetchedAt: number;
}

export class JwksClient {
  private readonly url: string;
  private readonly fetchImpl: typeof fetch;
  private readonly ttlMs: number;
  private readonly refreshMinIntervalMs: number;
  private readonly now: () => number;
  private cache: CacheEntry | null = null;
  /** Shared in-flight refresh so concurrent misses do not stack fetches. */
  private inflight: Promise<void> | null = null;
  private lastFetchAttempt = 0;

  constructor(options: JwksClientOptions) {
    this.url = options.url;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.refreshMinIntervalMs = options.refreshMinIntervalMs ?? DEFAULT_REFRESH_MIN_INTERVAL_MS;
    this.now = options.now ?? Date.now;
  }

  /**
   * Resolve a signing key by `kid`.
   *
   * Fail-closed contract: keys are served **only** from a cache that is
   * within its TTL. An expired cache is never served — not even when the
   * refresh that would replace it fails (a JWKS outage must not keep
   * accepting assertions signed by removed keys). Refresh attempts are
   * deduplicated and rate-limited so random kids or an outage cannot
   * trigger a fetch storm.
   */
  async getKey(kid: string): Promise<Jwk | null> {
    if (!kid) return null;

    if (this.hasFreshCache()) {
      const hit = this.cache!.keys.get(kid);
      if (hit) return hit;
      // Fresh cache without this kid: possible rotation. Throttled refresh.
      if (this.now() - this.lastFetchAttempt >= this.refreshMinIntervalMs) {
        await this.fetchKeys();
      }
      return this.hasFreshCache() ? this.cache!.keys.get(kid) ?? null : null;
    }

    // No fresh cache (absent, stale, or left stale by a failed refresh).
    // Fetch unless rate-limited; then serve only if the fetch succeeded.
    if (this.cache === null || this.now() - this.lastFetchAttempt >= this.refreshMinIntervalMs) {
      await this.fetchKeys();
    }
    return this.hasFreshCache() ? this.cache!.keys.get(kid) ?? null : null;
  }

  /** Drop the cache so the next lookup refetches. */
  invalidate(): void {
    this.cache = null;
  }

  private hasFreshCache(): boolean {
    return this.cache !== null && this.now() - this.cache.fetchedAt < this.ttlMs;
  }

  private fetchKeys(): Promise<void> {
    if (this.inflight) return this.inflight;
    this.lastFetchAttempt = this.now();
    const request = (async () => {
      try {
        const response = await this.fetchImpl(this.url, {
          headers: { accept: 'application/json' },
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (!response.ok) return;
        const document = (await response.json()) as JwksDocument;
        const keys = new Map<string, Jwk>();
        for (const key of document.keys ?? []) {
          if (key && typeof key.kid === 'string' && key.kty === 'RSA' && typeof key.n === 'string' && typeof key.e === 'string') {
            keys.set(key.kid, key);
          }
        }
        this.cache = { keys, fetchedAt: this.now() };
      } catch {
        // Fail closed: the stale cache (if any) is never served again;
        // getKey returns null unless a fresh fetch succeeds.
      }
    })();
    this.inflight = request;
    const clear = () => {
      if (this.inflight === request) this.inflight = null;
    };
    request.then(clear, clear);
    return request;
  }
}