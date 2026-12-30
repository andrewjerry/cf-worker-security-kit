import { base64ToBytes, encodeUtf8, hexToBytes } from "./encoding.js";

const DEFAULT_TOLERANCE_SEC = 300;
const SVIX_SECRET_PREFIX = "whsec_";

function toUtf8Bytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    return encodeUtf8(input);
  }
  const out = new Uint8Array(new ArrayBuffer(input.byteLength));
  out.set(input);
  return out;
}

function concatBytes(
  a: Uint8Array<ArrayBuffer>,
  b: Uint8Array<ArrayBuffer>,
): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(a.byteLength + b.byteLength));
  out.set(a, 0);
  out.set(b, a.byteLength);
  return out;
}

function parseStrictEpochSeconds(raw: string): number | null {
  if (!/^\d{1,12}$/u.test(raw)) return null;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

async function importHmacVerifyKey(rawKey: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", rawKey, { name: "HMAC", hash: "SHA-256" }, false, [
    "verify",
  ]);
}

export interface VerifyStripeWebhookOptions {
  readonly rawBody: string | Uint8Array;
  readonly signatureHeader: string | null | undefined;
  readonly secret: string | undefined;
  readonly nowSec?: number;
  readonly toleranceSec?: number;
}

export type VerifyStripeWebhookResult =
  | { readonly ok: true; readonly timestamp: number }
  | {
      readonly ok: false;
      readonly reason:
        | "not_configured"
        | "missing_header"
        | "malformed"
        | "timestamp_out_of_range"
        | "invalid_signature";
    };

/**
 * Verifies a Stripe webhook signature header (`t=...,v1=...`) using WebCrypto HMAC-SHA256.
 * Supports multiple `v1` signatures for secret rotation and enforces a replay window.
 */
export async function verifyStripeWebhookSignature(
  options: VerifyStripeWebhookOptions,
): Promise<VerifyStripeWebhookResult> {
  if (!options.secret) return { ok: false, reason: "not_configured" };
  if (!options.signatureHeader) return { ok: false, reason: "missing_header" };

  let timestamp: number | null = null;
  const signatures: string[] = [];

  for (const part of options.signatureHeader.split(",")) {
    const eqIndex = part.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = part.slice(0, eqIndex).trim();
    const val = part.slice(eqIndex + 1).trim();
    if (!val) continue;
    if (key === "t") {
      if (timestamp !== null) {
        return { ok: false, reason: "malformed" };
      }
      const parsed = parseStrictEpochSeconds(val);
      if (parsed === null) {
        return { ok: false, reason: "malformed" };
      }
      timestamp = parsed;
    } else if (key === "v1") {
      signatures.push(val);
    }
  }

  if (timestamp === null || signatures.length === 0) {
    return { ok: false, reason: "malformed" };
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const toleranceSec = options.toleranceSec ?? DEFAULT_TOLERANCE_SEC;
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { ok: false, reason: "timestamp_out_of_range" };
  }

  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await importHmacVerifyKey(encodeUtf8(options.secret));
  } catch {
    return { ok: false, reason: "not_configured" };
  }

  const signedPayload = concatBytes(encodeUtf8(`${timestamp}.`), toUtf8Bytes(options.rawBody));

  for (const candidate of signatures) {
    const sigBytes = hexToBytes(candidate);
    if (!sigBytes) continue;
    try {
      const valid = await crypto.subtle.verify("HMAC", cryptoKey, sigBytes, signedPayload);
      if (valid) {
        return { ok: true, timestamp };
      }
    } catch {
      // Continue checking remaining candidate signatures during secret rotation.
    }
  }

  return { ok: false, reason: "invalid_signature" };
}

export interface SvixHeaders {
  readonly svixId: string;
  readonly svixTimestamp: string;
  readonly svixSignature: string;
}

export interface HeaderGetter {
  get(name: string): string | null;
}

export interface VerifySvixWebhookOptions {
  readonly payload: string | Uint8Array;
  readonly headers: HeaderGetter | SvixHeaders;
  readonly secret: string | undefined;
  readonly nowSec?: number;
  readonly toleranceSec?: number;
  /** Require the standard `whsec_` base64 prefix (default true). */
  readonly requireWhsecPrefix?: boolean;
}

export type VerifySvixWebhookResult =
  | { readonly ok: true; readonly timestamp: number; readonly id: string }
  | {
      readonly ok: false;
      readonly reason:
        | "not_configured"
        | "missing_headers"
        | "invalid_timestamp"
        | "timestamp_out_of_range"
        | "invalid_secret"
        | "invalid_signature";
    };

function extractSvixHeaders(input: HeaderGetter | SvixHeaders): SvixHeaders | null {
  if ("get" in input && typeof input.get === "function") {
    const svixId = input.get("svix-id")?.trim() ?? "";
    const svixTimestamp = input.get("svix-timestamp")?.trim() ?? "";
    const svixSignature = input.get("svix-signature")?.trim() ?? "";
    if (!svixId || !svixTimestamp || !svixSignature) return null;
    return { svixId, svixTimestamp, svixSignature };
  }
  const typed = input as SvixHeaders;
  const svixId = typed.svixId?.trim() ?? "";
  const svixTimestamp = typed.svixTimestamp?.trim() ?? "";
  const svixSignature = typed.svixSignature?.trim() ?? "";
  if (!svixId || !svixTimestamp || !svixSignature) return null;
  return { svixId, svixTimestamp, svixSignature };
}

/**
 * Verifies a Svix-compatible webhook signature (Svix, Resend, and similar providers)
 * using WebCrypto HMAC-SHA256 with replay protection and multi-signature rotation.
 */
export async function verifySvixWebhookSignature(
  options: VerifySvixWebhookOptions,
): Promise<VerifySvixWebhookResult> {
  if (!options.secret) {
    return { ok: false, reason: "not_configured" };
  }

  const hdrs = extractSvixHeaders(options.headers);
  if (!hdrs) {
    return { ok: false, reason: "missing_headers" };
  }

  const timestamp = parseStrictEpochSeconds(hdrs.svixTimestamp);
  if (timestamp === null) {
    return { ok: false, reason: "invalid_timestamp" };
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const toleranceSec = options.toleranceSec ?? DEFAULT_TOLERANCE_SEC;
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { ok: false, reason: "timestamp_out_of_range" };
  }

  const requirePrefix = options.requireWhsecPrefix ?? true;
  let encodedKey: string;
  if (options.secret.startsWith(SVIX_SECRET_PREFIX)) {
    encodedKey = options.secret.slice(SVIX_SECRET_PREFIX.length);
  } else if (requirePrefix) {
    return { ok: false, reason: "invalid_secret" };
  } else {
    encodedKey = options.secret;
  }

  const rawKey = base64ToBytes(encodedKey);
  if (!rawKey || rawKey.byteLength === 0) {
    return { ok: false, reason: "invalid_secret" };
  }

  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await importHmacVerifyKey(rawKey);
  } catch {
    return { ok: false, reason: "invalid_secret" };
  }

  const signedPayload = concatBytes(
    encodeUtf8(`${hdrs.svixId}.${hdrs.svixTimestamp}.`),
    toUtf8Bytes(options.payload),
  );

  for (const token of hdrs.svixSignature.split(/\s+/u)) {
    if (!token.startsWith("v1,")) continue;
    const sigBytes = base64ToBytes(token.slice(3));
    if (!sigBytes) continue;
    try {
      const valid = await crypto.subtle.verify("HMAC", cryptoKey, sigBytes, signedPayload);
      if (valid) {
        return { ok: true, timestamp, id: hdrs.svixId };
      }
    } catch {
      // Ignore malformed token and continue checking remaining rotated signatures.
    }
  }

  return { ok: false, reason: "invalid_signature" };
}

/** Convenience alias for Resend webhooks, which use the Svix signing scheme. */
export const verifyResendWebhookSignature = verifySvixWebhookSignature;

export interface VerifyHmacWebhookOptions {
  /** Signed payload bytes or string (for example `${eventType}@${eventTime}` or raw body). */
  readonly payload: string | Uint8Array;
  /** Expected signature string (hex or base64 encoded). */
  readonly signature: string | null | undefined;
  readonly secret: string | undefined;
  /** Signature encoding format (default "hex"). */
  readonly encoding?: "hex" | "base64";
  /** Optional event timestamp (epoch seconds) to enforce a replay window. */
  readonly timestamp?: number | string | undefined;
  readonly nowSec?: number;
  readonly toleranceSec?: number;
}

export type VerifyHmacWebhookResult =
  | { readonly ok: true }
  | {
      readonly ok: false;
      readonly reason:
        | "not_configured"
        | "missing_fields"
        | "invalid_timestamp"
        | "timestamp_out_of_range"
        | "invalid_signature";
    };

/**
 * Generic WebCrypto HMAC-SHA256 webhook verifier supporting hex or base64 signatures
 * and optional timestamp replay enforcement.
 */
export async function verifyHmacWebhookSignature(
  options: VerifyHmacWebhookOptions,
): Promise<VerifyHmacWebhookResult> {
  if (!options.secret) {
    return { ok: false, reason: "not_configured" };
  }
  const trimmedSig = options.signature?.trim();
  if (!trimmedSig) {
    return { ok: false, reason: "missing_fields" };
  }

  if (options.timestamp !== undefined) {
    const rawTs = typeof options.timestamp === "number" ? String(options.timestamp) : options.timestamp.trim();
    const ts = parseStrictEpochSeconds(rawTs);
    if (ts === null) {
      return { ok: false, reason: "invalid_timestamp" };
    }
    const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
    const toleranceSec = options.toleranceSec ?? DEFAULT_TOLERANCE_SEC;
    if (Math.abs(nowSec - ts) > toleranceSec) {
      return { ok: false, reason: "timestamp_out_of_range" };
    }
  }

  const encoding = options.encoding ?? "hex";
  const sigBytes = encoding === "base64" ? base64ToBytes(trimmedSig) : hexToBytes(trimmedSig);
  if (!sigBytes) {
    return { ok: false, reason: "invalid_signature" };
  }

  try {
    const cryptoKey = await importHmacVerifyKey(encodeUtf8(options.secret));
    const valid = await crypto.subtle.verify(
      "HMAC",
      cryptoKey,
      sigBytes,
      toUtf8Bytes(options.payload),
    );
    return valid ? { ok: true } : { ok: false, reason: "invalid_signature" };
  } catch {
    return { ok: false, reason: "invalid_signature" };
  }
}
