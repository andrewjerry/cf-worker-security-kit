# cf-worker-security-kit

[![CI](https://github.com/andrewjerry/cf-worker-security-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/cf-worker-security-kit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/cf-worker-security-kit?include_prereleases&label=version)](https://github.com/andrewjerry/cf-worker-security-kit/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](package.json)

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

Run the full offline quickstart covering HMAC tokens, Svix webhooks, RS256 Cloudflare Access JWTs, and streaming body caps:

```bash
npm run build && npm run quickstart
```

```text
HMAC token: verified (user_example_1)
Svix webhook: verified (msg_quickstart_1)
Access JWT: verified (ops@example.com)
Body limit: read 11 bytes
```

Subpath exports are available for minimal bundles: `.`, `./jwt`, `./webhooks`, `./tokens`, `./body-limit`, `./cors`, `./rate-limit`, `./turnstile`, and `./session-lease`.

## Scope & Non-Goals

**Does**
- Verify RS256/ES256 JWTs (including Cloudflare Access) using bounded LRU/KV JWKS caching, unknown-`kid` cooldown rotation retry, and SSRF-safe HTTPS URL checks.
- Verify Stripe, Svix/Resend, and generic HMAC-SHA256 webhooks plus signed HMAC tokens using WebCrypto `crypto.subtle.verify` with strict replay windows.
- Enforce actual `ReadableStream` byte limits with deadline cancellation, strict allowlist CORS headers, pluggable rate limiters, Turnstile verification, and generation-fenced session leases.

**Does not**
- Ship framework middleware, ORM adapters, database writes, email/issue alerting side effects, or browser-extension storage wrappers.
- Issue or manage OAuth/OIDC sessions, refresh tokens, user accounts, or provider-specific authorization claims.
- Guarantee globally consistent rate limiting or JWKS caching across PoPs without a caller-provided distributed store (such as Durable Objects or KV).

## Design Notes

- **Native cryptographic verification:** HMAC token and webhook verifiers pass decoded signature bytes directly to `crypto.subtle.verify("HMAC", ...)` instead of manual JavaScript string comparisons, avoiding timing leaks and hex-case bugs.
- **SSRF and cache-DoS resistance:** `JwksCache` rejects non-HTTPS URLs, embedded credentials, loopback/private/link-local IPs, and HTTP redirects (`redirect: "manual"`), caps response bodies via `readBodyWithLimit`, and throttles unknown-`kid` refetches during rotation cooldowns.
- **Stream-level resource bounds:** `readBodyWithLimit` ignores spoofable `Content-Length` headers, cancels the underlying `ReadableStream` on overflow or timeout, and rejects the read promise before canceling so stalled streams cannot resolve as empty bodies.

## Status

Active v0.x — APIs may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE).
