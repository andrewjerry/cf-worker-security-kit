export interface RateLimitResult {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly resetAtMs: number;
  readonly retryAfterSec: number;
}

export interface RateLimitStore<T = unknown> {
  get(key: string): Promise<T | undefined>;
  set(key: string, value: T, ttlMs: number): Promise<void>;
}

interface StoredEntry<T> {
  readonly value: T;
  readonly expiresAtMs: number;
}

/**
 * Bounded in-memory RateLimitStore suitable for tests, single-isolate workers,
 * or local development. Use a distributed store (e.g. Durable Objects / KV)
 * for globally consistent multi-PoP enforcement.
 */
export class MemoryRateLimitStore<T = unknown> implements RateLimitStore<T> {
  private readonly entries = new Map<string, StoredEntry<T>>();
  private readonly maxEntries: number;
  private readonly nowMs: () => number;

  constructor(options: { maxEntries?: number; nowMs?: () => number } = {}) {
    this.maxEntries = options.maxEntries ?? 10_000;
    this.nowMs = options.nowMs ?? Date.now;
  }

  async get(key: string): Promise<T | undefined> {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (this.nowMs() >= entry.expiresAtMs) {
      this.entries.delete(key);
      return undefined;
    }
    // Refresh insertion order for LRU eviction.
    this.entries.delete(key);
    this.entries.set(key, entry);
    return entry.value;
  }

  async set(key: string, value: T, ttlMs: number): Promise<void> {
    const now = this.nowMs();
    if (this.entries.size >= this.maxEntries && !this.entries.has(key)) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }
    this.entries.delete(key);
    this.entries.set(key, {
      value,
      expiresAtMs: now + Math.max(1, Math.ceil(ttlMs)),
    });
  }

  clear(): void {
    this.entries.clear();
  }
}

export interface FixedWindowState {
  readonly count: number;
  readonly windowStartMs: number;
}

export interface FixedWindowRateLimiterOptions {
  readonly limit: number;
  readonly windowMs: number;
  readonly store?: RateLimitStore<FixedWindowState>;
  readonly nowMs?: () => number;
  readonly keyPrefix?: string;
}

export class FixedWindowRateLimiter {
  private readonly limit: number;
  private readonly windowMs: number;
  private readonly store: RateLimitStore<FixedWindowState>;
  private readonly nowMs: () => number;
  private readonly keyPrefix: string;

  constructor(options: FixedWindowRateLimiterOptions) {
    if (!Number.isSafeInteger(options.limit) || options.limit <= 0) {
      throw new RangeError("limit must be a positive safe integer");
    }
    if (!Number.isFinite(options.windowMs) || options.windowMs <= 0) {
      throw new RangeError("windowMs must be a positive finite number");
    }
    this.limit = options.limit;
    this.windowMs = options.windowMs;
    this.nowMs = options.nowMs ?? Date.now;
    this.store = options.store ?? new MemoryRateLimitStore<FixedWindowState>({ nowMs: this.nowMs });
    this.keyPrefix = options.keyPrefix ?? "fw:";
  }

  async check(key: string): Promise<RateLimitResult> {
    const now = this.nowMs();
    const storeKey = `${this.keyPrefix}${key}`;
    const current = await this.store.get(storeKey);

    let state: FixedWindowState;
    if (!current || now >= current.windowStartMs + this.windowMs) {
      state = { count: 0, windowStartMs: now };
    } else {
      state = current;
    }

    const resetAtMs = state.windowStartMs + this.windowMs;
    const ttlMs = Math.max(1, resetAtMs - now);

    if (state.count >= this.limit) {
      return {
        allowed: false,
        remaining: 0,
        resetAtMs,
        retryAfterSec: Math.max(1, Math.ceil((resetAtMs - now) / 1000)),
      };
    }

    const updated: FixedWindowState = {
      count: state.count + 1,
      windowStartMs: state.windowStartMs,
    };
    await this.store.set(storeKey, updated, ttlMs);

    return {
      allowed: true,
      remaining: Math.max(0, this.limit - updated.count),
      resetAtMs,
      retryAfterSec: 0,
    };
  }
}

export interface TokenBucketState {
  readonly tokens: number;
  readonly updatedAtMs: number;
}

export interface TokenBucketRateLimiterOptions {
  readonly capacity: number;
  readonly refillRatePerSec: number;
  readonly store?: RateLimitStore<TokenBucketState>;
  readonly nowMs?: () => number;
  readonly keyPrefix?: string;
}

export class TokenBucketRateLimiter {
  private readonly capacity: number;
  private readonly refillRatePerSec: number;
  private readonly store: RateLimitStore<TokenBucketState>;
  private readonly nowMs: () => number;
  private readonly keyPrefix: string;

  constructor(options: TokenBucketRateLimiterOptions) {
    if (!Number.isFinite(options.capacity) || options.capacity <= 0) {
      throw new RangeError("capacity must be a positive finite number");
    }
    if (!Number.isFinite(options.refillRatePerSec) || options.refillRatePerSec <= 0) {
      throw new RangeError("refillRatePerSec must be a positive finite number");
    }
    this.capacity = options.capacity;
    this.refillRatePerSec = options.refillRatePerSec;
    this.nowMs = options.nowMs ?? Date.now;
    this.store = options.store ?? new MemoryRateLimitStore<TokenBucketState>({ nowMs: this.nowMs });
    this.keyPrefix = options.keyPrefix ?? "tb:";
  }

  async check(key: string, cost = 1): Promise<RateLimitResult> {
    if (!Number.isFinite(cost) || cost <= 0) {
      throw new RangeError("cost must be a positive finite number");
    }
    const now = this.nowMs();
    const storeKey = `${this.keyPrefix}${key}`;
    const existing = await this.store.get(storeKey);

    let tokens = this.capacity;
    if (existing) {
      const elapsedSec = Math.max(0, (now - existing.updatedAtMs) / 1000);
      tokens = Math.min(this.capacity, existing.tokens + elapsedSec * this.refillRatePerSec);
    }

    const fullRefillMs = Math.ceil((this.capacity / this.refillRatePerSec) * 1000);

    if (tokens < cost) {
      const deficit = cost - tokens;
      const retryAfterMs = (deficit / this.refillRatePerSec) * 1000;
      await this.store.set(storeKey, { tokens, updatedAtMs: now }, fullRefillMs);
      return {
        allowed: false,
        remaining: 0,
        resetAtMs: now + Math.ceil(retryAfterMs),
        retryAfterSec: Math.max(1, Math.ceil(retryAfterMs / 1000)),
      };
    }

    const nextTokens = tokens - cost;
    await this.store.set(storeKey, { tokens: nextTokens, updatedAtMs: now }, fullRefillMs);
    const msToFull = ((this.capacity - nextTokens) / this.refillRatePerSec) * 1000;

    return {
      allowed: true,
      remaining: Math.floor(nextTokens),
      resetAtMs: now + Math.ceil(msToFull),
      retryAfterSec: 0,
    };
  }
}

export function getClientIp(headers: Headers): string {
  const cfIp = headers.get("cf-connecting-ip")?.trim();
  if (cfIp) return cfIp;
  const xff = headers.get("x-forwarded-for");
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return first;
  }
  return "unknown";
}

export interface ExternalRateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface CheckExternalRateLimitOptions {
  /** Allow requests when `limiter` is undefined (default false, fail closed). */
  readonly failOpen?: boolean;
}

/**
 * Helper for platform-provided bindings such as Cloudflare Workers Rate Limiting.
 * Fails closed (`false`) when `limiter` is undefined unless `options.failOpen` is true.
 */
export async function checkExternalRateLimit(
  limiter: ExternalRateLimiter | undefined,
  key: string,
  options: CheckExternalRateLimitOptions = {},
): Promise<boolean> {
  if (!limiter) {
    return options.failOpen === true;
  }
  const outcome = await limiter.limit({ key });
  return outcome.success;
}
