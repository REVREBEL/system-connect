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

  constructor(options: JwksClientOptions) {
    this.url = options.url;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.now = options.now ?? Date.now;
  }

  /**
   * Resolve a signing key by `kid`. On a cache miss the document is refreshed
   * once (JWKS rotation); a still-missing kid returns null.
   */
  async getKey(kid: string): Promise<Jwk | null> {
    if (!kid) return null;
    const cached = this.cachedKeys();
    const hit = cached.get(kid);
    if (hit) return hit;
    // Unknown kid: could be rotation. Refresh once, then look again.
    await this.fetchKeys(true);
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

  private async fetchKeys(force: boolean): Promise<void> {
    if (!force && this.cache && this.now() - this.cache.fetchedAt < this.ttlMs) return;
    try {
      const response = await this.fetchImpl(this.url, {
        headers: { accept: 'application/json' },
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
  }
}