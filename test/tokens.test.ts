import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { signHmacToken, verifyHmacToken } from "../src/tokens.js";

function randomSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

describe("tokens", () => {
  it("signs and verifies HMAC token with exp, iss, and aud", async () => {
    const secret = randomSecret();
    const nowSec = 1_750_000_000;
    const token = await signHmacToken(
      { jti: "01J00000000000000000000001", sub: "acct_1" },
      secret,
      { ttlSec: 300, nowSec, iss: "https://api.example.com", aud: "onboarding" },
    );

    const verified = await verifyHmacToken<{ jti: string; sub: string; exp: number }>(
      token,
      secret,
      { nowSec: nowSec + 60, issuer: "https://api.example.com", audience: "onboarding" },
    );
    assert.equal(verified.ok, true);
    if (verified.ok) {
      assert.equal(verified.payload.sub, "acct_1");
      assert.equal(verified.payload.exp, nowSec + 300);
    }
  });

  it("rejects tampered payload, wrong secret, expired token, and claim mismatches", async () => {
    const secret = randomSecret();
    const otherSecret = randomSecret();
    const nowSec = 1_750_000_000;

    const token = await signHmacToken(
      { sub: "acct_1", role: "viewer" },
      secret,
      { ttlSec: 100, nowSec, iss: "https://api.example.com", aud: "portal" },
    );

    const [, sig] = token.split(".");
    const tamperedPayload = btoa(JSON.stringify({ sub: "acct_1", role: "admin", exp: nowSec + 9999 }))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replace(/=+$/u, "");

    assert.deepEqual(await verifyHmacToken(`${tamperedPayload}.${sig}`, secret, { nowSec }), {
      ok: false,
      reason: "invalid_signature",
    });

    assert.deepEqual(await verifyHmacToken(token, otherSecret, { nowSec }), {
      ok: false,
      reason: "invalid_signature",
    });

    assert.deepEqual(await verifyHmacToken(token, secret, { nowSec: nowSec + 100 }), {
      ok: false,
      reason: "expired",
    });

    assert.deepEqual(
      await verifyHmacToken(token, secret, { nowSec, issuer: "https://other.example.org" }),
      { ok: false, reason: "issuer_mismatch" },
    );

    assert.deepEqual(
      await verifyHmacToken(token, secret, { nowSec, audience: "admin-api" }),
      { ok: false, reason: "audience_mismatch" },
    );

    assert.deepEqual(await verifyHmacToken(token, undefined, { nowSec }), {
      ok: false,
      reason: "not_configured",
    });
  });

  it("requires exp by default", async () => {
    const secret = randomSecret();
    const token = await signHmacToken({ sub: "acct_1" }, secret);
    assert.deepEqual(await verifyHmacToken(token, secret), {
      ok: false,
      reason: "missing_exp",
    });
  });
});
