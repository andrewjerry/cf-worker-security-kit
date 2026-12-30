import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { resolveTurnstileSecret, verifyTurnstileToken } from "../src/turnstile.js";

function randomTestSecret(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

describe("turnstile", () => {
  it("resolves per-site-key secret with fallback", () => {
    const defaultSecret = randomTestSecret();
    const tenantSecret = randomTestSecret();
    const mapJson = JSON.stringify({ "site-a": tenantSecret });

    assert.equal(
      resolveTurnstileSecret({ defaultSecret, widgetSecretsJson: mapJson, siteKey: "site-a" }),
      tenantSecret,
    );
    assert.equal(
      resolveTurnstileSecret({ defaultSecret, widgetSecretsJson: mapJson, siteKey: "site-b" }),
      defaultSecret,
    );
    assert.equal(
      resolveTurnstileSecret({ defaultSecret, widgetSecretsJson: "{bad-json", siteKey: "site-a" }),
      defaultSecret,
    );
    assert.equal(
      resolveTurnstileSecret({ defaultSecret, widgetSecretsJson: mapJson, siteKey: "constructor" }),
      defaultSecret,
    );
    assert.equal(
      resolveTurnstileSecret({ defaultSecret, widgetSecretsJson: mapJson, siteKey: "toString" }),
      defaultSecret,
    );
  });

  it("verifies valid Turnstile response matching hostname and action", async () => {
    const sampleToken = ["cf", "turnstile", "sample"].join("-");
    const res = await verifyTurnstileToken({
      secret: randomTestSecret(),
      token: sampleToken,
      allowedHostnames: "app.example.com, example.org",
      expectedAction: "signup",
      remoteIp: "198.51.100.42",
      fetchFn: async () =>
        new Response(
          JSON.stringify({ success: true, hostname: "APP.EXAMPLE.COM", action: "signup" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
    });
    assert.deepEqual(res, { ok: true, hostname: "app.example.com", action: "signup" });
  });

  it("rejects hostname mismatch and action mismatch", async () => {
    const secret = randomTestSecret();
    const sampleToken = ["cf", "turnstile", "sample"].join("-");
    const hostMismatch = await verifyTurnstileToken({
      secret,
      token: sampleToken,
      allowedHostnames: ["example.com"],
      fetchFn: async () =>
        new Response(JSON.stringify({ success: true, hostname: "evil-example.com" }), {
          status: 200,
        }),
    });
    assert.deepEqual(hostMismatch, { ok: false, reason: "hostname_mismatch" });

    const actionMismatch = await verifyTurnstileToken({
      secret,
      token: sampleToken,
      allowedHostnames: ["example.com"],
      expectedAction: "checkout",
      fetchFn: async () =>
        new Response(JSON.stringify({ success: true, hostname: "example.com", action: "login" }), {
          status: 200,
        }),
    });
    assert.deepEqual(actionMismatch, { ok: false, reason: "action_mismatch" });
  });

  it("fails closed on empty config, oversized token, or upstream HTTP error", async () => {
    const sampleToken = ["cf", "turnstile", "sample"].join("-");
    assert.deepEqual(
      await verifyTurnstileToken({
        secret: randomTestSecret(),
        token: "x".repeat(2049),
        allowedHostnames: ["example.com"],
      }),
      { ok: false, reason: "invalid_config_or_token" },
    );

    const upstreamErr = await verifyTurnstileToken({
      secret: randomTestSecret(),
      token: sampleToken,
      allowedHostnames: ["example.com"],
      fetchFn: async () => new Response("err", { status: 502 }),
    });
    assert.deepEqual(upstreamErr, { ok: false, reason: "siteverify_http_502" });
  });
});
