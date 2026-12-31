# cf-worker-security-kit

[![CI](https://github.com/andrewjerry/cf-worker-security-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/cf-worker-security-kit/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/cf-worker-security-kit)](https://www.npmjs.com/package/cf-worker-security-kit)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

Zero-dependency WebCrypto JWT, webhook, HMAC token, streaming body-limit, CORS, rate-limit, Turnstile, and session-lease primitives for Cloudflare Workers and WinterCG runtimes.

## Quickstart

```bash
npm install cf-worker-security-kit
```

```js
import { readBodyWithLimit, signHmacToken, verifyHmacToken } from "cf-worker-security-kit";

const token = await signHmacToken({ sub: "user_example_1" }, secret, { ttlSec: 300 });
const result = await verifyHmacToken(token, secret);
const body = await readBodyWithLimit(request.body, 65_536, { timeoutMs: 5_000 });
```

Run the offline quickstart covering HMAC tokens, Svix webhooks, RS256 Cloudflare Access JWTs, and streaming body caps:

```bash
npm run build && npm run quickstart
```

```text
HMAC token: verified (user_example_1)
Svix webhook: verified (msg_quickstart_1)
Access JWT: verified (ops@example.com)
Body limit: read 11 bytes
```

Subpath exports are available for smaller bundles: `.`, `./jwt`, `./webhooks`, `./tokens`, `./body-limit`, `./cors`, `./rate-limit`, `./turnstile`, and `./session-lease`.

## What's included

- RS256/ES256 JWT verification (including Cloudflare Access) with bounded LRU/KV JWKS caching, unknown-`kid` cooldown rotation retry, and SSRF-safe HTTPS URL checks.
- Stripe, Svix/Resend, and generic HMAC-SHA256 webhook verification plus signed HMAC tokens using WebCrypto `crypto.subtle.verify` with strict replay windows.
- Streaming `ReadableStream` byte limits with deadline cancellation, strict allowlist CORS headers, pluggable rate limiters (`checkExternalRateLimit` fails closed by default), Turnstile verification, and generation-fenced session leases.

Framework middleware, ORM adapters, database writes, alerting side effects, OAuth/OIDC session management, and browser-extension storage wrappers live outside this package. Globally consistent rate limiting or JWKS caching across PoPs requires a distributed store (such as Durable Objects or KV).

## Design notes

- **Native cryptographic verification:** HMAC token and webhook verifiers pass decoded signature bytes straight to `crypto.subtle.verify("HMAC", ...)` instead of manual string comparisons, avoiding timing leaks and hex-case bugs.
- **SSRF and cache-DoS resistance:** `JwksCache` rejects non-HTTPS URLs, embedded credentials, loopback/private/link-local/NAT64/6to4 IPs (via full 8-hextet IPv6 parsing), and HTTP redirects (`redirect: "manual"`), caps response bodies via `readBodyWithLimit`, and throttles unknown-`kid` refetches during rotation cooldowns.
- **Stream-level resource bounds:** `readBodyWithLimit` ignores spoofable `Content-Length` headers, cancels the underlying `ReadableStream` on overflow or timeout, and rejects the read promise before canceling so stalled streams cannot resolve as empty bodies.

## Related

- [`cf-byok-vault`](https://github.com/andrewjerry/cf-byok-vault): multi-tenant BYOK credential storage with AES-256-GCM AAD envelope encryption and Durable Objects.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
