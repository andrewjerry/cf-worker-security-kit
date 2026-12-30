import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  verifyHmacWebhookSignature,
  verifyResendWebhookSignature,
  verifyStripeWebhookSignature,
  verifySvixWebhookSignature,
} from "../src/webhooks.js";

async function hmacSha256Raw(keyBytes: Uint8Array<ArrayBuffer>, message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return new Uint8Array(sig);
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function toBase64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

function randomBytes(length = 32): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(length));
  crypto.getRandomValues(out);
  return out;
}

describe("webhooks", () => {
  it("verifies Stripe webhook signature including rotated v1 signatures", async () => {
    const rawBody = JSON.stringify({ id: "evt_example_1", type: "invoice.paid" });
    const secretBytes = randomBytes(24);
    const secret = toHex(secretBytes);
    const nowSec = 1_750_000_000;
    const validSig = toHex(
      await hmacSha256Raw(new TextEncoder().encode(secret) as Uint8Array<ArrayBuffer>, `${nowSec}.${rawBody}`),
    );
    const oldSig = toHex(randomBytes(32));

    const header = `t=${nowSec},v1=${oldSig},v1=${validSig}`;
    const res = await verifyStripeWebhookSignature({
      rawBody,
      signatureHeader: header,
      secret,
      nowSec: nowSec + 10,
    });
    assert.deepEqual(res, { ok: true, timestamp: nowSec });
  });

  it("rejects replayed, tampered, and malformed Stripe webhook signatures", async () => {
    const rawBody = JSON.stringify({ id: "evt_example_2" });
    const secret = toHex(randomBytes(24));
    const ts = 1_750_000_000;
    const sig = toHex(
      await hmacSha256Raw(new TextEncoder().encode(secret) as Uint8Array<ArrayBuffer>, `${ts}.${rawBody}`),
    );

    assert.deepEqual(
      await verifyStripeWebhookSignature({
        rawBody,
        signatureHeader: `t=${ts},v1=${sig}`,
        secret,
        nowSec: ts + 301,
      }),
      { ok: false, reason: "timestamp_out_of_range" },
    );

    assert.deepEqual(
      await verifyStripeWebhookSignature({
        rawBody: rawBody + " ",
        signatureHeader: `t=${ts},v1=${sig}`,
        secret,
        nowSec: ts,
      }),
      { ok: false, reason: "invalid_signature" },
    );

    // Regression: trailing non-digits in timestamp must be rejected rather than parsed with parseInt.
    assert.deepEqual(
      await verifyStripeWebhookSignature({
        rawBody,
        signatureHeader: `t=${ts}abc,v1=${sig}`,
        secret,
        nowSec: ts,
      }),
      { ok: false, reason: "malformed" },
    );

    // Regression: duplicate t= timestamps must be rejected as malformed.
    assert.deepEqual(
      await verifyStripeWebhookSignature({
        rawBody,
        signatureHeader: `t=${ts - 600},t=${ts},v1=${sig}`,
        secret,
        nowSec: ts,
      }),
      { ok: false, reason: "malformed" },
    );
  });

  it("verifies Svix / Resend webhook with whsec_ prefix and rotation", async () => {
    const rawKey = randomBytes(24);
    const secret = ["whsec", toBase64(rawKey)].join("_");
    const msgId = "msg_test_001";
    const ts = "1750000000";
    const payload = JSON.stringify({ type: "email.delivered", data: { to: "user@example.com" } });

    const validB64 = toBase64(await hmacSha256Raw(rawKey, `${msgId}.${ts}.${payload}`));
    const staleB64 = toBase64(randomBytes(32));

    const headers = new Headers({
      "svix-id": msgId,
      "svix-timestamp": ts,
      "svix-signature": `v1,${staleB64} v1,${validB64}`,
    });

    const svixResult = await verifySvixWebhookSignature({
      payload,
      headers,
      secret,
      nowSec: 1_750_000_030,
    });
    assert.deepEqual(svixResult, { ok: true, timestamp: 1_750_000_000, id: msgId });

    const resendResult = await verifyResendWebhookSignature({
      payload,
      headers,
      secret,
      nowSec: 1_750_000_030,
    });
    assert.deepEqual(resendResult, { ok: true, timestamp: 1_750_000_000, id: msgId });
  });

  it("rejects expired, tampered, and non-whsec Svix webhooks", async () => {
    const rawKey = randomBytes(24);
    const secret = ["whsec", toBase64(rawKey)].join("_");
    const msgId = "msg_test_002";
    const ts = "1750000000";
    const payload = JSON.stringify({ type: "event.test" });
    const sig = toBase64(await hmacSha256Raw(rawKey, `${msgId}.${ts}.${payload}`));

    const headers = {
      svixId: msgId,
      svixTimestamp: ts,
      svixSignature: `v1,${sig}`,
    };

    assert.deepEqual(
      await verifySvixWebhookSignature({ payload, headers, secret, nowSec: 1_750_000_500 }),
      { ok: false, reason: "timestamp_out_of_range" },
    );

    assert.deepEqual(
      await verifySvixWebhookSignature({ payload: "{}", headers, secret, nowSec: 1_750_000_000 }),
      { ok: false, reason: "invalid_signature" },
    );

    assert.deepEqual(
      await verifySvixWebhookSignature({
        payload,
        headers,
        secret: toBase64(rawKey),
        nowSec: 1_750_000_000,
      }),
      { ok: false, reason: "invalid_secret" },
    );
  });

  it("verifies generic HMAC webhook signatures with optional replay window", async () => {
    const secret = toHex(randomBytes(24));
    const ts = 1_750_000_000;
    const payload = `document_completed@${ts}`;
    const hexSig = toHex(
      await hmacSha256Raw(new TextEncoder().encode(secret) as Uint8Array<ArrayBuffer>, payload),
    );

    assert.deepEqual(
      await verifyHmacWebhookSignature({
        payload,
        signature: hexSig,
        secret,
        timestamp: ts,
        nowSec: ts + 60,
      }),
      { ok: true },
    );

    assert.deepEqual(
      await verifyHmacWebhookSignature({
        payload,
        signature: hexSig,
        secret,
        timestamp: ts,
        nowSec: ts + 600,
      }),
      { ok: false, reason: "timestamp_out_of_range" },
    );
  });
});
