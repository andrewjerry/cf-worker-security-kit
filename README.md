# cf-worker-security-kit

Zero-dependency WebCrypto JWT, webhook, streaming body-limit, and Zero Trust auth primitives for Cloudflare Workers.

**Target format:** TypeScript / npm package (WinterCG / WebCrypto)

## Planned Capabilities

- RS256 Cloudflare Access / OIDC JWT verification with 2-tier LRU/KV JWKS caching
- Unknown-`kid` cooldown window to prevent JWKS cache-busting DoS
- Constant-time HMAC webhook verifiers with replay tolerance (Stripe, Svix/Resend, SignWell)
- Streaming `ReadableStream` byte-cap reader with deadline cancellation
- POST-confirmed magic-link pattern resisting email scanner GET pre-fetches

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
