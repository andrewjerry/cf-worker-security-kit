export interface SessionLeasePolicy {
  readonly subjectId: string;
  readonly sessionId: string;
  readonly revision: number;
  readonly enabled: boolean;
}

export interface SessionLeaseSnapshot {
  readonly policy: SessionLeasePolicy;
  readonly generation: number;
  readonly expiresAt: number;
}

export interface SessionLeaseManagerOptions {
  /** Maximum lifetime of a verified lease in milliseconds (default 1 hour). */
  readonly maxLeaseMs?: number;
  readonly wallTime?: () => number;
  readonly monotonicTime?: () => number;
}

const DEFAULT_MAX_LEASE_MS = 60 * 60 * 1000;

/**
 * In-memory authority lease with generation fencing to reject late results
 * from work admitted under an invalidated, expired, or superseded session policy.
 */
export class SessionLeaseManager {
  private policy: SessionLeasePolicy | null = null;
  private expiresAt = 0;
  private lastWallTime = 0;
  private verifiedMonotonicTime = 0;
  private generation = 0;

  private readonly maxLeaseMs: number;
  private readonly wallTime: () => number;
  private readonly monotonicTime: () => number;

  constructor(options: SessionLeaseManagerOptions = {}) {
    const maxLeaseMs = options.maxLeaseMs ?? DEFAULT_MAX_LEASE_MS;
    if (!Number.isSafeInteger(maxLeaseMs) || maxLeaseMs <= 0) {
      throw new RangeError("maxLeaseMs must be a positive safe integer");
    }
    this.maxLeaseMs = maxLeaseMs;
    this.wallTime = options.wallTime ?? Date.now;
    this.monotonicTime = options.monotonicTime ?? (() => performance.now());
  }

  verify(policy: SessionLeasePolicy, expiresAt = this.wallTime() + this.maxLeaseMs): number {
    const now = this.wallTime();
    if (
      !policy.subjectId ||
      !policy.sessionId ||
      !Number.isSafeInteger(policy.revision) ||
      policy.revision < 0 ||
      typeof policy.enabled !== "boolean" ||
      !Number.isSafeInteger(now) ||
      now < 0 ||
      !Number.isSafeInteger(expiresAt) ||
      expiresAt <= now ||
      expiresAt > now + this.maxLeaseMs
    ) {
      this.invalidate();
      return this.generation;
    }

    // Any policy change bumps the generation so work admitted earlier is fenced off.
    if (
      !this.policy ||
      this.policy.subjectId !== policy.subjectId ||
      this.policy.sessionId !== policy.sessionId ||
      this.policy.revision !== policy.revision ||
      this.policy.enabled !== policy.enabled
    ) {
      this.generation += 1;
    }

    this.policy = { ...policy };
    this.lastWallTime = now;
    this.expiresAt = expiresAt;
    this.verifiedMonotonicTime = this.monotonicTime();
    return this.generation;
  }

  invalidate(): void {
    this.generation += 1;
    this.policy = null;
    this.expiresAt = 0;
  }

  admit(): number | null {
    const now = this.wallTime();
    const elapsed = this.monotonicTime() - this.verifiedMonotonicTime;
    if (
      !this.policy ||
      !Number.isSafeInteger(now) ||
      now < this.lastWallTime ||
      now >= this.expiresAt ||
      !Number.isFinite(elapsed) ||
      elapsed < 0 ||
      elapsed >= this.maxLeaseMs
    ) {
      if (this.policy) {
        this.invalidate();
      }
      return null;
    }
    this.lastWallTime = now;
    return this.policy.enabled ? this.generation : null;
  }

  accepts(generation: number): boolean {
    return this.admit() === generation;
  }

  getSnapshot(): SessionLeaseSnapshot | null {
    if (!this.policy) return null;
    return {
      policy: { ...this.policy },
      generation: this.generation,
      expiresAt: this.expiresAt,
    };
  }
}
