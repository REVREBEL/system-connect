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
  /** Time source, injectable for tests. Defaults to Date.now. */
  now?: () => number;
}

const DEFAULT_TTL_MS = 300_000;
/**
 * Minimum interval between forced (unknown-kid) refreshes. Without this an
 * unauthenticated caller could force one outbound JWKS fetch per request by
 * presenting tokens with random kids.
 */
const FORCE_REFRESH_MIN_INTERVAL_MS = 30_000;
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
  private readonly now: () => number;
  private cache: CacheEntry | null = null;
  /** Shared in-flight refresh so concurrent misses do not stack fetches. */
  private inflight: Promise<void> | null = null;
  private lastForcedFetch = 0;

  constructor(options: JwksClientOptions) {
    this.url = options.url;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.now = options.now ?? Date.now;
  }

  /**
   * Resolve a signing key by `kid`. On a cache miss the document is refreshed
   * once (JWKS rotation); a still-missing kid returns null. Forced refreshes
   * are deduplicated and rate-limited; a missing cache always fetches.
   */
  async getKey(kid: string): Promise<Jwk | null> {
    if (!kid) return null;
    const cached = this.cachedKeys();
    const hit = cached.get(kid);
    if (hit) return hit;
    // Unknown kid: could be rotation. Refresh (throttled when a fresh cache
    // exists so random kids cannot trigger a fetch storm), then look again.
    await this.refreshForUnknownKid();
    return this.cache?.keys.get(kid) ?? null;
  }

  /** Drop the cache so the next lookup refetches. */
  invalidate(): void {
    this.cache = null;
  }

  private cachedKeys(): Map<string, Jwk> {
    if (this.cache && this.now() - this.cache.fetchedAt < this.ttlMs) {
      return this.cache.keys;
    }
    return new Map();
  }

  private hasFreshCache(): boolean {
    return this.cache !== null && this.now() - this.cache.fetchedAt < this.ttlMs;
  }

  private refreshForUnknownKid(): Promise<void> {
    // A fresh cache that does not know the kid is the rotation case: throttle.
    // An empty/stale cache (or an explicit invalidate) must always fetch.
    if (this.hasFreshCache() && this.now() - this.lastForcedFetch < FORCE_REFRESH_MIN_INTERVAL_MS) {
      return Promise.resolve();
    }
    return this.fetchKeys(true);
  }

  private fetchKeys(force: boolean): Promise<void> {
    if (!force && this.hasFreshCache()) return Promise.resolve();
    if (this.inflight) return this.inflight;
    const request = (async () => {
      this.lastForcedFetch = this.now();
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
        // Fail closed: keep whatever cache existed; callers see null on miss.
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