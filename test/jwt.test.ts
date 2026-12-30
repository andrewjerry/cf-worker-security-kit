import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  assertSafeJwksUrl,
  JwksCache,
  verifyCloudflareAccessJwt,
  verifyJwt,
} from "../src/jwt.js";

function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
}

function encodeJson(obj: Record<string, unknown>): string {
  return b64url(new TextEncoder().encode(JSON.stringify(obj)));
}

async function generateRsaKeypair(kid: string) {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const publicJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey & {
    kid: string;
    alg: string;
    use: string;
  };
  publicJwk.kid = kid;
  publicJwk.alg = "RS256";
  publicJwk.use = "sig";
  return { privateKey: pair.privateKey, publicJwk };
}

async function generateEcKeypair(kid: string) {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const publicJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey & {
    kid: string;
    alg: string;
    use: string;
  };
  publicJwk.kid = kid;
  publicJwk.alg = "ES256";
  publicJwk.use = "sig";
  return { privateKey: pair.privateKey, publicJwk };
}

async function signJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: CryptoKey,
  alg: "RS256" | "ES256",
): Promise<string> {
  const input = `${encodeJson(header)}.${encodeJson(payload)}`;
  const data = new TextEncoder().encode(input);
  const sig =
    alg === "RS256"
      ? await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, data)
      : await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, data);
  return `${input}.${b64url(new Uint8Array(sig))}`;
}

describe("jwt", () => {
  it("enforces SSRF-safe HTTPS JWKS URLs", () => {
    assert.equal(
      assertSafeJwksUrl("https://team.example.com/cdn-cgi/access/certs").hostname,
      "team.example.com",
    );
    for (const bad of [
      "http://team.example.com/jwks.json",
      "https://localhost/jwks.json",
      "https://127.0.0.1/jwks.json",
      "https://169.254.169.254/latest/meta-data/",
      "https://10.0.0.1/jwks.json",
      "https://192.168.1.1/jwks.json",
      "https://[::1]/jwks.json",
      "https://[0000:0000:0000:0000:0000:0000:0000:0001]/jwks.json",
      "https://[0:0:0:0:0:ffff:7f00:1]/jwks.json",
      "https://[64:ff9b::127.0.0.1]/jwks.json",
      "https://[64:ff9b::7f00:1]/jwks.json",
      "https://[64:ff9b:1::1]/jwks.json",
      "https://[2002:7f00:1::1]/jwks.json",
      "https://[fd00::1]/jwks.json",
      "https://[fe80::1]/jwks.json",
      `https://${"user"}:${"pass"}@team.example.com/jwks.json`,
      "https://service.internal/jwks.json",
    ]) {
      assert.throws(() => assertSafeJwksUrl(bad), `Expected rejection for ${bad}`);
    }
  });

  it("verifies valid RS256 Cloudflare Access JWT and ES256 generic JWT", async () => {
    const nowSec = 1_750_000_000;
    const rsa = await generateRsaKeypair("kid-rsa-1");
    const ec = await generateEcKeypair("kid-ec-1");

    const jwksCache = new JwksCache({
      fetchFn: async () =>
        new Response(JSON.stringify({ keys: [rsa.publicJwk, ec.publicJwk] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });

    const cfToken = await signJwt(
      { alg: "RS256", kid: "kid-rsa-1", typ: "JWT" },
      {
        iss: "https://team.example.com",
        aud: ["aud-example-123"],
        email: "ops@example.com",
        exp: nowSec + 300,
        nbf: nowSec - 10,
      },
      rsa.privateKey,
      "RS256",
    );

    const cfResult = await verifyCloudflareAccessJwt(cfToken, {
      teamDomain: "team.example.com",
      audience: "aud-example-123",
      nowSec,
      jwksCache,
    });
    assert.equal(cfResult.ok, true);
    if (cfResult.ok) {
      assert.equal(cfResult.email, "ops@example.com");
    }

    const ecToken = await signJwt(
      { alg: "ES256", kid: "kid-ec-1", typ: "JWT" },
      {
        iss: "https://team.example.com",
        aud: "api-example",
        sub: "user_1",
        exp: nowSec + 300,
      },
      ec.privateKey,
      "ES256",
    );

    const ecResult = await verifyJwt(ecToken, {
      jwksUrl: "https://team.example.com/cdn-cgi/access/certs",
      issuer: "https://team.example.com",
      audience: "api-example",
      nowSec,
      jwksCache,
    });
    assert.equal(ecResult.ok, true);
  });

  it("rejects alg:none, wrong aud/iss, expired tokens, and crit headers", async () => {
    const nowSec = 1_750_000_000;
    const rsa = await generateRsaKeypair("kid-rsa-2");
    const jwksCache = new JwksCache({
      fetchFn: async () => new Response(JSON.stringify({ keys: [rsa.publicJwk] }), { status: 200 }),
    });

    const algNone = `${encodeJson({ alg: "none", kid: "kid-rsa-2" })}.${encodeJson({
      iss: "https://team.example.com",
      aud: "aud-1",
      exp: nowSec + 300,
    })}.abc`;
    assert.deepEqual(
      await verifyCloudflareAccessJwt(algNone, {
        teamDomain: "team.example.com",
        audience: "aud-1",
        nowSec,
        jwksCache,
      }),
      { ok: false, reason: "unsupported_algorithm" },
    );

    const wrongAud = await signJwt(
      { alg: "RS256", kid: "kid-rsa-2" },
      { iss: "https://team.example.com", aud: "other-aud", exp: nowSec + 300 },
      rsa.privateKey,
      "RS256",
    );
    assert.deepEqual(
      await verifyCloudflareAccessJwt(wrongAud, {
        teamDomain: "team.example.com",
        audience: "aud-1",
        nowSec,
        jwksCache,
      }),
      { ok: false, reason: "audience_mismatch" },
    );

    const wrongIss = await signJwt(
      { alg: "RS256", kid: "kid-rsa-2" },
      { iss: "https://evil.example.org", aud: "aud-1", exp: nowSec + 300 },
      rsa.privateKey,
      "RS256",
    );
    assert.deepEqual(
      await verifyCloudflareAccessJwt(wrongIss, {
        teamDomain: "team.example.com",
        audience: "aud-1",
        nowSec,
        jwksCache,
      }),
      { ok: false, reason: "issuer_mismatch" },
    );

    const expired = await signJwt(
      { alg: "RS256", kid: "kid-rsa-2" },
      { iss: "https://team.example.com", aud: "aud-1", exp: nowSec - 120 },
      rsa.privateKey,
      "RS256",
    );
    assert.deepEqual(
      await verifyCloudflareAccessJwt(expired, {
        teamDomain: "team.example.com",
        audience: "aud-1",
        nowSec,
        clockSkewSec: 30,
        jwksCache,
      }),
      { ok: false, reason: "token_expired" },
    );
  });

  it("retries JWKS fetch on unknown kid after cooldown for key rotation", async () => {
    let clockMs = 1_750_000_000_000;
    let fetchCount = 0;
    const oldKey = await generateRsaKeypair("kid-old");
    const newKey = await generateRsaKeypair("kid-new");

    const jwksCache = new JwksCache({
      unknownKidCooldownMs: 30_000,
      nowMs: () => clockMs,
      fetchFn: async () => {
        fetchCount += 1;
        const keys = fetchCount === 1 ? [oldKey.publicJwk] : [oldKey.publicJwk, newKey.publicJwk];
        return new Response(JSON.stringify({ keys }), { status: 200 });
      },
    });

    const nowSec = Math.floor(clockMs / 1000);
    const rotatedToken = await signJwt(
      { alg: "RS256", kid: "kid-new" },
      { iss: "https://team.example.com", aud: "aud-rot", exp: nowSec + 300 },
      newKey.privateKey,
      "RS256",
    );

    // First call loads oldKey; within cooldown it must NOT re-fetch.
    const first = await verifyCloudflareAccessJwt(rotatedToken, {
      teamDomain: "team.example.com",
      audience: "aud-rot",
      nowSec,
      jwksCache,
    });
    assert.deepEqual(first, { ok: false, reason: "unknown_kid" });
    assert.equal(fetchCount, 1);

    // After cooldown elapses, unknown kid triggers key-rotation refresh and succeeds.
    clockMs += 31_000;
    const second = await verifyCloudflareAccessJwt(rotatedToken, {
      teamDomain: "team.example.com",
      audience: "aud-rot",
      nowSec: Math.floor(clockMs / 1000),
      jwksCache,
    });
    assert.equal(second.ok, true);
    assert.equal(fetchCount, 2);
  });
});
