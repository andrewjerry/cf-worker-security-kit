import {
  JwksCache,
  readBodyWithLimit,
  signHmacToken,
  verifyCloudflareAccessJwt,
  verifyHmacToken,
  verifySvixWebhookSignature,
} from "../dist/index.js";

const nowSec = Math.floor(Date.now() / 1000);

// 1. HMAC token sign + verify (WebCrypto native verify)
const hmacSecretBytes = new Uint8Array(32);
crypto.getRandomValues(hmacSecretBytes);
const hmacSecret = Array.from(hmacSecretBytes, (b) => b.toString(16).padStart(2, "0")).join("");

const token = await signHmacToken(
  { sub: "user_example_1", role: "member" },
  hmacSecret,
  { ttlSec: 300, nowSec, iss: "https://api.example.com", aud: "portal" },
);
const tokenResult = await verifyHmacToken(token, hmacSecret, {
  nowSec,
  issuer: "https://api.example.com",
  audience: "portal",
});
console.log("HMAC token:", tokenResult.ok ? `verified (${tokenResult.payload.sub})` : tokenResult.reason);

// 2. Svix webhook signature verify
const svixKeyBytes = new Uint8Array(24);
crypto.getRandomValues(svixKeyBytes);
const svixSecret = ["whsec", btoa(String.fromCharCode(...svixKeyBytes))].join("_");
const svixId = "msg_quickstart_1";
const svixTs = String(nowSec);
const svixPayload = JSON.stringify({ event: "email.delivered" });
const svixCryptoKey = await crypto.subtle.importKey(
  "raw",
  svixKeyBytes,
  { name: "HMAC", hash: "SHA-256" },
  false,
  ["sign"],
);
const svixSig = btoa(
  String.fromCharCode(
    ...new Uint8Array(
      await crypto.subtle.sign(
        "HMAC",
        svixCryptoKey,
        new TextEncoder().encode(`${svixId}.${svixTs}.${svixPayload}`),
      ),
    ),
  ),
);
const svixResult = await verifySvixWebhookSignature({
  payload: svixPayload,
  headers: new Headers({
    "svix-id": svixId,
    "svix-timestamp": svixTs,
    "svix-signature": `v1,${svixSig}`,
  }),
  secret: svixSecret,
  nowSec,
});
console.log("Svix webhook:", svixResult.ok ? `verified (${svixResult.id})` : svixResult.reason);

// 3. Cloudflare Access JWT verify (RS256 via offline mocked JWKS fetch)
const keyPair = await crypto.subtle.generateKey(
  {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  },
  true,
  ["sign", "verify"],
);
const pubJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
pubJwk.kid = "kid-quickstart-1";
pubJwk.alg = "RS256";
pubJwk.use = "sig";

const b64url = (bytes) =>
  btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/u, "");
const headerB64 = b64url(new TextEncoder().encode(JSON.stringify({ alg: "RS256", kid: "kid-quickstart-1" })));
const payloadB64 = b64url(
  new TextEncoder().encode(
    JSON.stringify({
      iss: "https://team.example.com",
      aud: ["aud-quickstart"],
      email: "ops@example.com",
      exp: nowSec + 300,
    }),
  ),
);
const jwtSig = await crypto.subtle.sign(
  "RSASSA-PKCS1-v1_5",
  keyPair.privateKey,
  new TextEncoder().encode(`${headerB64}.${payloadB64}`),
);
const jwt = `${headerB64}.${payloadB64}.${b64url(new Uint8Array(jwtSig))}`;

const jwksCache = new JwksCache({
  fetchFn: async () => new Response(JSON.stringify({ keys: [pubJwk] }), { status: 200 }),
});
const jwtResult = await verifyCloudflareAccessJwt(jwt, {
  teamDomain: "team.example.com",
  audience: "aud-quickstart",
  nowSec,
  jwksCache,
});
console.log("Access JWT:", jwtResult.ok ? `verified (${jwtResult.email})` : jwtResult.reason);

// 4. Streaming body limit
const stream = new ReadableStream({
  start(controller) {
    controller.enqueue(new TextEncoder().encode('{"ok":true}'));
    controller.close();
  },
});
const body = await readBodyWithLimit(stream, 64, { timeoutMs: 1000 });
console.log("Body limit:", `read ${body.byteLength} bytes`);
