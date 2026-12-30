import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  createTenantCorsHeaders,
  extractHostnamesFromOrigins,
  isAllowedOrigin,
  normalizeOrigin,
  parseAllowedOrigins,
} from "../src/cors.js";

describe("cors", () => {
  it("normalizes valid origins and rejects unsafe values", () => {
    assert.equal(normalizeOrigin("https://App.Example.com/path?q=1"), "https://app.example.com");
    assert.equal(normalizeOrigin("http://example.org:8080/"), "http://example.org:8080");
    assert.equal(normalizeOrigin("*"), null);
    assert.equal(normalizeOrigin("null"), null);
    assert.equal(normalizeOrigin("javascript:alert(1)"), null);
    assert.equal(normalizeOrigin(`https://${"user"}:${"pass"}@example.com`), null);
    assert.equal(normalizeOrigin(""), null);
  });

  it("strictly matches origins and rejects suffix/subdomain/scheme bypasses", () => {
    const allowed = parseAllowedOrigins("https://example.com, https://app.example.org");
    assert.equal(isAllowedOrigin("https://example.com", allowed), true);
    assert.equal(isAllowedOrigin("https://app.example.org", allowed), true);

    assert.equal(isAllowedOrigin("https://evil-example.com", allowed), false);
    assert.equal(isAllowedOrigin("https://example.com.evil.org", allowed), false);
    assert.equal(isAllowedOrigin("http://example.com", allowed), false);
    assert.equal(isAllowedOrigin("https://example.com:8443", allowed), false);
    assert.equal(isAllowedOrigin("null", allowed), false);
    assert.equal(isAllowedOrigin("*", allowed), false);
  });

  it("extracts unique lowercase hostnames", () => {
    const origins = parseAllowedOrigins("https://a.example.com:443, https://b.example.org, https://a.example.com:8443");
    assert.deepEqual(extractHostnamesFromOrigins(origins), ["a.example.com", "b.example.org"]);
  });

  it("never reflects disallowed origins with credentials and always sets Vary: Origin", () => {
    const denied = createTenantCorsHeaders("https://evil-example.com", {
      allowedOrigins: ["https://example.com"],
      allowCredentials: true,
      allowMethods: ["GET", "POST"],
    });
    assert.equal(denied.get("Vary"), "Origin");
    assert.equal(denied.get("Access-Control-Allow-Origin"), null);
    assert.equal(denied.get("Access-Control-Allow-Credentials"), null);

    const allowed = createTenantCorsHeaders("https://EXAMPLE.com", {
      allowedOrigins: ["https://example.com"],
      allowCredentials: true,
      allowMethods: ["GET", "POST"],
      allowHeaders: ["Authorization", "Content-Type"],
      maxAgeSec: 600,
    });
    assert.equal(allowed.get("Vary"), "Origin");
    assert.equal(allowed.get("Access-Control-Allow-Origin"), "https://example.com");
    assert.equal(allowed.get("Access-Control-Allow-Credentials"), "true");
    assert.equal(allowed.get("Access-Control-Allow-Methods"), "GET, POST");
    assert.equal(allowed.get("Access-Control-Allow-Headers"), "Authorization, Content-Type");
    assert.equal(allowed.get("Access-Control-Max-Age"), "600");
  });
});
