import { readBodyWithLimit } from "./body-limit.js";
import { base64UrlToBytes, decodeJsonObjectSegment, decodeUtf8Strict, isPlainObject } from "./encoding.js";

export type SupportedJwtAlgorithm = "RS256" | "ES256";

export interface JwksKvStore {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export interface JwksCacheOptions {
  /** Cache entry TTL in milliseconds (default 1 hour). */
  readonly ttlMs?: number;
  /** Begin background refresh this many ms before expiry when waitUntil is provided (default 10 minutes). */
  readonly refreshAheadMs?: number;
  /** Minimum delay before refetching JWKS for an unknown kid to blunt cache-busting DoS (default 30 seconds). */
  readonly unknownKidCooldownMs?: number;
  /** Maximum number of JWKS URLs held in the in-memory LRU cache (default 16). */
  readonly maxEntries?: number;
  /** Maximum JWKS response body size in bytes (default 64 KiB). */
  readonly maxBodyBytes?: number;
  /** Timeout for JWKS fetches in milliseconds (default 5 seconds). */
  readonly fetchTimeoutMs?: number;
  readonly fetchFn?: typeof fetch;
  readonly kv?: JwksKvStore;
  readonly waitUntil?: (promise: Promise<unknown>) => void;
  readonly nowMs?: () => number;
}

interface ImportedJwk {
  readonly alg: SupportedJwtAlgorithm;
  readonly key: CryptoKey;
}

interface JwksCacheEntry {
  readonly keys: Map<string, ImportedJwk>;
  readonly rawKeys: readonly JsonWebKey[];
  readonly fetchedAt: number;
  readonly expiresAt: number;
}

interface StoredJwksPayload {
  readonly keys: readonly JsonWebKey[];
  readonly fetchedAt: number;
  readonly expiresAt: number;
}

export interface JwtClaims {
  readonly iss?: string;
  readonly aud?: string | readonly string[];
  readonly sub?: string;
  readonly email?: string;
  readonly iat?: number;
  readonly nbf?: number;
  readonly exp: number;
  readonly [key: string]: unknown;
}

export type JwtVerifyFailureReason =
  | "not_configured"
  | "missing_token"
  | "malformed_jwt"
  | "unsupported_algorithm"
  | "invalid_header"
  | "invalid_payload"
  | "issuer_mismatch"
  | "audience_mismatch"
  | "token_expired"
  | "token_not_yet_valid"
  | "jwks_url_rejected"
  | "jwks_unavailable"
  | "unknown_kid"
  | "algorithm_mismatch"
  | "invalid_signature";

export type VerifyJwtResult =
  | { readonly ok: true; readonly claims: JwtClaims; readonly email?: string }
  | { readonly ok: false; readonly reason: JwtVerifyFailureReason };

export interface VerifyJwtOptions {
  readonly jwksUrl: string;
  readonly issuer?: string;
  readonly audience?: string;
  readonly allowedAlgorithms?: readonly SupportedJwtAlgorithm[];
  readonly clockSkewSec?: number;
  readonly nowSec?: number;
  readonly jwksCache?: JwksCache;
  readonly fetchFn?: typeof fetch;
}

export interface VerifyCloudflareAccessJwtOptions {
  readonly teamDomain: string;
  readonly audience: string;
  readonly allowedAlgorithms?: readonly SupportedJwtAlgorithm[];
  readonly clockSkewSec?: number;
  readonly nowSec?: number;
  readonly jwksCache?: JwksCache;
  readonly fetchFn?: typeof fetch;
}

const DEFAULT_TTL_MS = 60 * 60 * 1000;
const DEFAULT_REFRESH_AHEAD_MS = 10 * 60 * 1000;
const DEFAULT_UNKNOWN_KID_COOLDOWN_MS = 30 * 1000;
const DEFAULT_MAX_ENTRIES = 16;
const DEFAULT_MAX_BODY_BYTES = 65_536;
const DEFAULT_FETCH_TIMEOUT_MS = 5_000;
const DEFAULT_CLOCK_SKEW_SEC = 60;
const DEFAULT_ALGORITHMS: readonly SupportedJwtAlgorithm[] = ["RS256", "ES256"];

function isBlockedIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/u.test(p))) {
    return false;
  }
  const octets = parts.map((p) => Number(p));
  if (octets.some((n) => n < 0 || n > 255)) {
    return true;
  }
  const a = octets[0]!;
  const b = octets[1]!;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv4Octets(host: string): number[] | null {
  const parts = host.split(".");
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/u.test(p))) {
    return null;
  }
  const octets = parts.map((p) => Number(p));
  if (octets.some((n) => n < 0 || n > 255)) {
    return null;
  }
  return octets;
}

function parseIpv6Hextets(raw: string): number[] | null {
  const lower = raw.toLowerCase();
  const doubleColonParts = lower.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSegment = (segment: string, allowIpv4Tail: boolean): number[] | null => {
    if (!segment) return [];
    const tokens = segment.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i]!;
      if (allowIpv4Tail && i === tokens.length - 1 && token.includes(".")) {
        const octets = parseIpv4Octets(token);
        if (!octets) return null;
        out.push((octets[0]! << 8) | octets[1]!);
        out.push((octets[2]! << 8) | octets[3]!);
      } else {
        if (!/^[0-9a-f]{1,4}$/u.test(token)) return null;
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const hextets = parseSegment(doubleColonParts[0]!, true);
    return hextets && hextets.length === 8 ? hextets : null;
  }

  const left = parseSegment(doubleColonParts[0]!, false);
  const right = parseSegment(doubleColonParts[1]!, true);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isBlockedIpv6(rawHost: string): boolean {
  const host = rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  if (!host.includes(":")) return false;
  const h = parseIpv6Hextets(host);
  if (!h) {
    // Fail closed on malformed IPv6 literals.
    return true;
  }
  const [h0, h1, h2, h3, h4, h5, h6, h7] = h as [
    number,
    number,
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const allZeroPrefix =
    h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0;
  // Unspecified (::) and loopback (::1).
  if (allZeroPrefix && h5 === 0 && h6 === 0 && (h7 === 0 || h7 === 1)) return true;
  // IPv4-mapped IPv6 (::ffff:0:0/96).
  if (allZeroPrefix && h5 === 0xffff) return true;
  // Unique local addresses (fc00::/7).
  if ((h0 & 0xfe00) === 0xfc00) return true;
  // Link-local addresses (fe80::/10).
  if ((h0 & 0xffc0) === 0xfe80) return true;
  // Multicast (ff00::/8).
  if ((h0 & 0xff00) === 0xff00) return true;
  // NAT64 well-known prefix (64:ff9b::/96) and local-use prefix (64:ff9b:1::/48).
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) return true;
  if (h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001) return true;
  // 6to4 (2002::/16).
  if (h0 === 0x2002) return true;
  return false;
}

/**
 * Validates that a JWKS URL uses HTTPS, carries no embedded credentials,
 * and does not target localhost, private, link-local, or loopback addresses.
 */
export function assertSafeJwksUrl(rawUrl: string): URL {
  const url = new URL(rawUrl);
  if (url.protocol !== "https:") {
    throw new Error("JWKS URL must use https:");
  }
  if (url.username || url.password) {
    throw new Error("JWKS URL must not include embedded credentials");
  }
  const host = url.hostname.toLowerCase();
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    throw new Error("JWKS URL hostname is not permitted");
  }
  if (isBlockedIpv4(host) || isBlockedIpv6(host)) {
    throw new Error("JWKS URL must not target a private, loopback, or link-local IP");
  }
  return url;
}

function normalizeTeamDomain(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const url = assertSafeJwksUrl(withScheme);
    if (url.pathname !== "/" || url.search || url.hash) {
      return null;
    }
    return url.host.toLowerCase();
  } catch {
    return null;
  }
}

function isSupportedRsaJwk(value: unknown): value is JsonWebKey & { kid: string } {
  if (!isPlainObject(value)) return false;
  if (value.kty !== "RSA") return false;
  if (typeof value.kid !== "string" || value.kid.length === 0) return false;
  if (typeof value.n !== "string" || value.n.length === 0) return false;
  if (typeof value.e !== "string" || value.e.length === 0) return false;
  if (value.use !== undefined && value.use !== "sig") return false;
  if (value.alg !== undefined && value.alg !== "RS256") return false;
  return true;
}

function isSupportedEcJwk(value: unknown): value is JsonWebKey & { kid: string } {
  if (!isPlainObject(value)) return false;
  if (value.kty !== "EC" || value.crv !== "P-256") return false;
  if (typeof value.kid !== "string" || value.kid.length === 0) return false;
  if (typeof value.x !== "string" || value.x.length === 0) return false;
  if (typeof value.y !== "string" || value.y.length === 0) return false;
  if (value.use !== undefined && value.use !== "sig") return false;
  if (value.alg !== undefined && value.alg !== "ES256") return false;
  return true;
}

async function importJwksKeys(rawKeys: readonly unknown[]): Promise<Map<string, ImportedJwk>> {
  const imported = new Map<string, ImportedJwk>();
  for (const jwk of rawKeys) {
    try {
      if (isSupportedRsaJwk(jwk)) {
        const key = await crypto.subtle.importKey(
          "jwk",
          jwk,
          { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
          false,
          ["verify"],
        );
        imported.set(jwk.kid, { alg: "RS256", key });
      } else if (isSupportedEcJwk(jwk)) {
        const key = await crypto.subtle.importKey(
          "jwk",
          jwk,
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
        imported.set(jwk.kid, { alg: "ES256", key });
      }
    } catch {
      // Skip individual malformed keys without discarding valid keys in the JWKS.
    }
  }
  return imported;
}

/**
 * Bounded LRU + optional KV JWKS cache with in-flight deduplication,
 * unknown-kid cooldown, key-rotation retry, and SSRF-safe HTTPS fetch enforcement.
 */
export class JwksCache {
  private readonly ttlMs: number;
  private readonly refreshAheadMs: number;
  private readonly unknownKidCooldownMs: number;
  private readonly maxEntries: number;
  private readonly maxBodyBytes: number;
  private readonly fetchTimeoutMs: number;
  private readonly fetchFn: typeof fetch;
  private readonly kv: JwksKvStore | undefined;
  private readonly waitUntil: ((promise: Promise<unknown>) => void) | undefined;
  private readonly nowMs: () => number;

  private readonly lru = new Map<string, JwksCacheEntry>();
  private readonly inFlight = new Map<string, Promise<JwksCacheEntry | null>>();

  constructor(options: JwksCacheOptions = {}) {
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.refreshAheadMs = options.refreshAheadMs ?? DEFAULT_REFRESH_AHEAD_MS;
    this.unknownKidCooldownMs = options.unknownKidCooldownMs ?? DEFAULT_UNKNOWN_KID_COOLDOWN_MS;
    this.maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
    this.maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    this.fetchTimeoutMs = options.fetchTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
    this.fetchFn = options.fetchFn ?? fetch;
    this.kv = options.kv;
    this.waitUntil = options.waitUntil;
    this.nowMs = options.nowMs ?? Date.now;
  }

  clear(): void {
    this.lru.clear();
    this.inFlight.clear();
  }

  private getLruEntry(cacheKey: string, now: number): JwksCacheEntry | null {
    const entry = this.lru.get(cacheKey);
    if (!entry) return null;
    if (now >= entry.expiresAt) {
      this.lru.delete(cacheKey);
      return null;
    }
    this.lru.delete(cacheKey);
    this.lru.set(cacheKey, entry);
    return entry;
  }

  private setLruEntry(cacheKey: string, entry: JwksCacheEntry): void {
    if (this.lru.size >= this.maxEntries && !this.lru.has(cacheKey)) {
      const oldest = this.lru.keys().next().value;
      if (oldest !== undefined) {
        this.lru.delete(oldest);
      }
    }
    this.lru.delete(cacheKey);
    this.lru.set(cacheKey, entry);
  }

  private async readFromKv(cacheKey: string, now: number): Promise<JwksCacheEntry | null> {
    if (!this.kv) return null;
    try {
      const raw = await this.kv.get(cacheKey);
      if (!raw) return null;
      const stored = JSON.parse(raw) as Partial<StoredJwksPayload>;
      if (
        !Array.isArray(stored.keys) ||
        typeof stored.fetchedAt !== "number" ||
        typeof stored.expiresAt !== "number" ||
        now >= stored.expiresAt
      ) {
        return null;
      }
      const rawKeys = stored.keys.filter((k) => isSupportedRsaJwk(k) || isSupportedEcJwk(k));
      const keys = await importJwksKeys(rawKeys);
      if (keys.size === 0) return null;
      const entry: JwksCacheEntry = {
        keys,
        rawKeys,
        fetchedAt: stored.fetchedAt,
        expiresAt: stored.expiresAt,
      };
      this.setLruEntry(cacheKey, entry);
      return entry;
    } catch {
      return null;
    }
  }

  private writeToKv(cacheKey: string, entry: JwksCacheEntry): void {
    if (!this.kv) return;
    const payload: StoredJwksPayload = {
      keys: entry.rawKeys,
      fetchedAt: entry.fetchedAt,
      expiresAt: entry.expiresAt,
    };
    const write = this.kv
      .put(cacheKey, JSON.stringify(payload), {
        expirationTtl: Math.max(1, Math.ceil(this.ttlMs / 1000)),
      })
      .catch(() => undefined);
    if (this.waitUntil) {
      this.waitUntil(write);
    }
  }

  private fetchAndCache(safeUrl: URL, cacheKey: string): Promise<JwksCacheEntry | null> {
    const existing = this.inFlight.get(cacheKey);
    if (existing) return existing;

    const task = (async (): Promise<JwksCacheEntry | null> => {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.fetchTimeoutMs);
      try {
        const res = await this.fetchFn(safeUrl.toString(), {
          headers: { Accept: "application/json" },
          redirect: "manual",
          signal: controller.signal,
        });
        if (!res.ok) {
          void res.body?.cancel().catch(() => undefined);
          return null;
        }
        const bytes = await readBodyWithLimit(res.body, this.maxBodyBytes, {
          timeoutMs: this.fetchTimeoutMs,
        });
        const text = decodeUtf8Strict(bytes);
        if (text === null) return null;
        const parsed: unknown = JSON.parse(text);
        if (!isPlainObject(parsed) || !Array.isArray(parsed.keys)) return null;
        const rawKeys = parsed.keys.filter((k) => isSupportedRsaJwk(k) || isSupportedEcJwk(k));
        const keys = await importJwksKeys(rawKeys);
        if (keys.size === 0) return null;
        const fetchedAt = this.nowMs();
        const entry: JwksCacheEntry = {
          keys,
          rawKeys,
          fetchedAt,
          expiresAt: fetchedAt + this.ttlMs,
        };
        this.setLruEntry(cacheKey, entry);
        this.writeToKv(cacheKey, entry);
        return entry;
      } catch {
        return null;
      } finally {
        clearTimeout(timer);
        this.inFlight.delete(cacheKey);
      }
    })();

    this.inFlight.set(cacheKey, task);
    return task;
  }

  private maybeScheduleBackgroundRefresh(
    safeUrl: URL,
    cacheKey: string,
    entry: JwksCacheEntry,
    now: number,
  ): void {
    if (!this.waitUntil) return;
    if (now < entry.expiresAt - this.refreshAheadMs) return;
    if (this.inFlight.has(cacheKey)) return;
    this.waitUntil(this.fetchAndCache(safeUrl, cacheKey).catch(() => undefined));
  }

  async resolveKey(
    jwksUrl: string,
    kid: string,
    options: { readonly forceRefresh?: boolean } = {},
  ): Promise<{ readonly entry: ImportedJwk | null; readonly jwksAvailable: boolean }> {
    const safeUrl = assertSafeJwksUrl(jwksUrl);
    const cacheKey = `jwks:${safeUrl.toString()}`;
    const now = this.nowMs();

    let cached: JwksCacheEntry | null = null;
    if (!options.forceRefresh) {
      cached = this.getLruEntry(cacheKey, now);
      if (!cached && this.kv) {
        cached = await this.readFromKv(cacheKey, now);
      }
    }

    if (cached) {
      this.maybeScheduleBackgroundRefresh(safeUrl, cacheKey, cached, now);
      const found = cached.keys.get(kid);
      if (found) {
        return { entry: found, jwksAvailable: true };
      }
      // Retry on unknown kid once the cooldown window has elapsed to support key rotation.
      if (now - cached.fetchedAt >= this.unknownKidCooldownMs) {
        const refreshed = await this.fetchAndCache(safeUrl, cacheKey);
        if (refreshed) {
          return { entry: refreshed.keys.get(kid) ?? null, jwksAvailable: true };
        }
      }
      return { entry: null, jwksAvailable: true };
    }

    const fetched = await this.fetchAndCache(safeUrl, cacheKey);
    if (!fetched) {
      return { entry: null, jwksAvailable: false };
    }
    return { entry: fetched.keys.get(kid) ?? null, jwksAvailable: true };
  }
}

/**
 * Verifies an RS256 or ES256 JWT against an HTTPS JWKS endpoint using WebCrypto.
 */
export async function verifyJwt(
  token: string | undefined | null,
  options: VerifyJwtOptions,
): Promise<VerifyJwtResult> {
  let safeUrl: URL;
  try {
    safeUrl = assertSafeJwksUrl(options.jwksUrl);
  } catch {
    return { ok: false, reason: "jwks_url_rejected" };
  }

  const raw = token?.trim();
  if (!raw) {
    return { ok: false, reason: "missing_token" };
  }

  const parts = raw.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    return { ok: false, reason: "malformed_jwt" };
  }
  const [headerPart, payloadPart, signaturePart] = parts;

  const header = decodeJsonObjectSegment(headerPart);
  if (!header || header.crit !== undefined) {
    return { ok: false, reason: "invalid_header" };
  }

  const allowedAlgs = options.allowedAlgorithms ?? DEFAULT_ALGORITHMS;
  if (typeof header.alg !== "string" || !allowedAlgs.includes(header.alg as SupportedJwtAlgorithm)) {
    return { ok: false, reason: "unsupported_algorithm" };
  }
  const alg = header.alg as SupportedJwtAlgorithm;

  if (typeof header.kid !== "string" || header.kid.length === 0) {
    return { ok: false, reason: "invalid_header" };
  }

  const payload = decodeJsonObjectSegment(payloadPart);
  if (!payload) {
    return { ok: false, reason: "invalid_payload" };
  }

  if (options.issuer !== undefined && payload.iss !== options.issuer) {
    return { ok: false, reason: "issuer_mismatch" };
  }

  if (options.audience !== undefined) {
    const audList = Array.isArray(payload.aud)
      ? payload.aud
      : typeof payload.aud === "string"
        ? [payload.aud]
        : [];
    if (!audList.includes(options.audience)) {
      return { ok: false, reason: "audience_mismatch" };
    }
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = Math.max(0, options.clockSkewSec ?? DEFAULT_CLOCK_SKEW_SEC);

  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    return { ok: false, reason: "invalid_payload" };
  }
  if (payload.exp <= nowSec - skew) {
    return { ok: false, reason: "token_expired" };
  }

  if (payload.nbf !== undefined) {
    if (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf)) {
      return { ok: false, reason: "invalid_payload" };
    }
    if (payload.nbf > nowSec + skew) {
      return { ok: false, reason: "token_not_yet_valid" };
    }
  }

  const signatureBytes = base64UrlToBytes(signaturePart);
  if (!signatureBytes) {
    return { ok: false, reason: "malformed_jwt" };
  }

  const cache =
    options.jwksCache ??
    new JwksCache(options.fetchFn ? { fetchFn: options.fetchFn } : undefined);

  const { entry, jwksAvailable } = await cache.resolveKey(safeUrl.toString(), header.kid);
  if (!jwksAvailable) {
    return { ok: false, reason: "jwks_unavailable" };
  }
  if (!entry) {
    return { ok: false, reason: "unknown_kid" };
  }
  if (entry.alg !== alg) {
    return { ok: false, reason: "algorithm_mismatch" };
  }

  const signingInput = new TextEncoder().encode(`${headerPart}.${payloadPart}`);
  let valid = false;
  try {
    if (alg === "RS256") {
      valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", entry.key, signatureBytes, signingInput);
    } else {
      valid = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        entry.key,
        signatureBytes,
        signingInput,
      );
    }
  } catch {
    return { ok: false, reason: "invalid_signature" };
  }

  if (!valid) {
    return { ok: false, reason: "invalid_signature" };
  }

  const claims = payload as JwtClaims;
  return typeof claims.email === "string"
    ? { ok: true, claims, email: claims.email }
    : { ok: true, claims };
}

/**
 * Verifies a Cloudflare Access JWT (`Cf-Access-Jwt-Assertion`) using WebCrypto
 * against `https://<teamDomain>/cdn-cgi/access/certs`.
 */
export async function verifyCloudflareAccessJwt(
  token: string | undefined | null,
  options: VerifyCloudflareAccessJwtOptions,
): Promise<VerifyJwtResult> {
  const teamDomain = normalizeTeamDomain(options.teamDomain);
  const audience = options.audience.trim();
  if (!teamDomain || !audience) {
    return { ok: false, reason: "not_configured" };
  }

  return verifyJwt(token, {
    jwksUrl: `https://${teamDomain}/cdn-cgi/access/certs`,
    issuer: `https://${teamDomain}`,
    audience,
    allowedAlgorithms: options.allowedAlgorithms ?? DEFAULT_ALGORITHMS,
    ...(options.clockSkewSec !== undefined ? { clockSkewSec: options.clockSkewSec } : {}),
    ...(options.nowSec !== undefined ? { nowSec: options.nowSec } : {}),
    ...(options.jwksCache !== undefined ? { jwksCache: options.jwksCache } : {}),
    ...(options.fetchFn !== undefined ? { fetchFn: options.fetchFn } : {}),
  });
}
