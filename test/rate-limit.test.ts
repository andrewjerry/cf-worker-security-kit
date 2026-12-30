import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  checkExternalRateLimit,
  FixedWindowRateLimiter,
  getClientIp,
  MemoryRateLimitStore,
  TokenBucketRateLimiter,
} from "../src/rate-limit.js";

describe("rate-limit", () => {
  it("extracts client IP from cf-connecting-ip then x-forwarded-for", () => {
    const h1 = new Headers({
      "cf-connecting-ip": "198.51.100.10",
      "x-forwarded-for": "203.0.113.5, 192.0.2.1",
    });
    assert.equal(getClientIp(h1), "198.51.100.10");

    const h2 = new Headers({ "x-forwarded-for": "203.0.113.5, 192.0.2.1" });
    assert.equal(getClientIp(h2), "203.0.113.5");

    assert.equal(getClientIp(new Headers()), "unknown");
  });

  it("enforces fixed-window limits and resets after window elapses", async () => {
    let now = 1_000_000;
    const limiter = new FixedWindowRateLimiter({
      limit: 2,
      windowMs: 10_000,
      nowMs: () => now,
      store: new MemoryRateLimitStore({ nowMs: () => now }),
    });

    const r1 = await limiter.check("192.0.2.1");
    assert.equal(r1.allowed, true);
    assert.equal(r1.remaining, 1);

    const r2 = await limiter.check("192.0.2.1");
    assert.equal(r2.allowed, true);
    assert.equal(r2.remaining, 0);

    const r3 = await limiter.check("192.0.2.1");
    assert.equal(r3.allowed, false);
    assert.equal(r3.remaining, 0);
    assert.ok(r3.retryAfterSec >= 1);

    now += 10_000;
    const r4 = await limiter.check("192.0.2.1");
    assert.equal(r4.allowed, true);
    assert.equal(r4.remaining, 1);
  });

  it("enforces token-bucket burst and refill rate", async () => {
    let now = 5_000;
    const limiter = new TokenBucketRateLimiter({
      capacity: 3,
      refillRatePerSec: 1,
      nowMs: () => now,
    });

    assert.equal((await limiter.check("user-1", 2)).allowed, true);
    assert.equal((await limiter.check("user-1", 2)).allowed, false);

    now += 1_000;
    const afterRefill = await limiter.check("user-1", 2);
    assert.equal(afterRefill.allowed, true);
    assert.equal(afterRefill.remaining, 0);
  });

  it("supports external rate limit binding helper and fails closed by default", async () => {
    assert.equal(await checkExternalRateLimit(undefined, "k"), false);
    assert.equal(await checkExternalRateLimit(undefined, "k", { failOpen: true }), true);
    assert.equal(await checkExternalRateLimit({ limit: async () => ({ success: false }) }, "k"), false);
    assert.equal(await checkExternalRateLimit({ limit: async () => ({ success: true }) }, "k"), true);
  });
});
