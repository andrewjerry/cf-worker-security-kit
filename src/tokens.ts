import {
  base64UrlToBytes,
  bytesToBase64Url,
  decodeJsonObjectSegment,
  encodeUtf8,
} from "./encoding.js";

export interface HmacTokenClaims {
  readonly exp?: number;
  readonly nbf?: number;
  readonly iss?: string;
  readonly aud?: string | readonly string[];
  readonly [key: string]: unknown;
}

export interface SignHmacTokenOptions {
  /** Relative lifetime in seconds when payload.exp is omitted. */
  readonly ttlSec?: number;
  /** Override current epoch time in seconds (useful for deterministic tests). */
  readonly nowSec?: number;
  /** Issuer claim embedded when payload.iss is omitted. */
  readonly iss?: string;
  /** Audience claim embedded when payload.aud is omitted. */
  readonly aud?: string | readonly string[];
}

export interface VerifyHmacTokenOptions {
  /** Override current epoch time in seconds. */
  readonly nowSec?: number;
  /** Allowed clock skew in seconds (default 0). */
  readonly clockSkewSec?: number;
  /** Expected exact `iss` claim. */
  readonly issuer?: string;
  /** Expected `aud` claim (matches string or array element). */
  readonly audience?: string;
  /** Whether to require a numeric `exp` claim (default true). */
  readonly requireExp?: boolean;
}

export type VerifyHmacTokenFailureReason =
  | "not_configured"
  | "malformed"
  | "invalid_signature"
  | "missing_exp"
  | "expired"
  | "not_yet_valid"
  | "issuer_mismatch"
  | "audience_mismatch";

export type VerifyHmacTokenResult<T extends Record<string, unknown>> =
  | { readonly ok: true; readonly payload: T }
  | { readonly ok: false; readonly reason: VerifyHmacTokenFailureReason };

async function importHmacKey(secret: string, usages: KeyUsage[]): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    encodeUtf8(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    usages,
  );
}

/**
 * Signs a JSON payload as `<base64url(payload)>.<base64url(HMAC-SHA256)>`.
 */
export async function signHmacToken<T extends Record<string, unknown>>(
  payload: T,
  secret: string,
  options: SignHmacTokenOptions = {},
): Promise<string> {
  if (!secret) {
    throw new Error("HMAC signing secret must be non-empty");
  }
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const claims: Record<string, unknown> = { ...payload };
  if (claims.exp === undefined && options.ttlSec !== undefined) {
    if (!Number.isFinite(options.ttlSec) || options.ttlSec <= 0) {
      throw new RangeError("ttlSec must be a positive finite number");
    }
    claims.exp = nowSec + Math.floor(options.ttlSec);
  }
  if (claims.iss === undefined && options.iss !== undefined) {
    claims.iss = options.iss;
  }
  if (claims.aud === undefined && options.aud !== undefined) {
    claims.aud = options.aud;
  }

  const encodedPayload = bytesToBase64Url(encodeUtf8(JSON.stringify(claims)));
  const key = await importHmacKey(secret, ["sign"]);
  const signature = await crypto.subtle.sign("HMAC", key, encodeUtf8(encodedPayload));
  return `${encodedPayload}.${bytesToBase64Url(new Uint8Array(signature))}`;
}

/**
 * Verifies an HMAC-SHA256 token using WebCrypto `crypto.subtle.verify` directly
 * (no manual string comparison), then validates `exp`, `nbf`, `iss`, and `aud`.
 */
export async function verifyHmacToken<T extends Record<string, unknown> = HmacTokenClaims>(
  token: string | undefined | null,
  secret: string | undefined,
  options: VerifyHmacTokenOptions = {},
): Promise<VerifyHmacTokenResult<T>> {
  if (!secret) {
    return { ok: false, reason: "not_configured" };
  }
  if (typeof token !== "string" || token.length === 0) {
    return { ok: false, reason: "malformed" };
  }
  const parts = token.split(".");
  if (parts.length !== 2) {
    return { ok: false, reason: "malformed" };
  }
  const [encodedPayload, encodedSig] = parts;
  if (!encodedPayload || !encodedSig) {
    return { ok: false, reason: "malformed" };
  }

  const sigBytes = base64UrlToBytes(encodedSig);
  if (!sigBytes) {
    return { ok: false, reason: "malformed" };
  }

  let valid = false;
  try {
    const key = await importHmacKey(secret, ["verify"]);
    valid = await crypto.subtle.verify("HMAC", key, sigBytes, encodeUtf8(encodedPayload));
  } catch {
    return { ok: false, reason: "invalid_signature" };
  }
  if (!valid) {
    return { ok: false, reason: "invalid_signature" };
  }

  const parsed = decodeJsonObjectSegment(encodedPayload);
  if (!parsed) {
    return { ok: false, reason: "malformed" };
  }

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const skew = Math.max(0, options.clockSkewSec ?? 0);
  const requireExp = options.requireExp ?? true;

  if (parsed.exp === undefined) {
    if (requireExp) {
      return { ok: false, reason: "missing_exp" };
    }
  } else if (typeof parsed.exp !== "number" || !Number.isFinite(parsed.exp)) {
    return { ok: false, reason: "malformed" };
  } else if (parsed.exp <= nowSec - skew) {
    return { ok: false, reason: "expired" };
  }

  if (parsed.nbf !== undefined) {
    if (typeof parsed.nbf !== "number" || !Number.isFinite(parsed.nbf)) {
      return { ok: false, reason: "malformed" };
    }
    if (parsed.nbf > nowSec + skew) {
      return { ok: false, reason: "not_yet_valid" };
    }
  }

  if (options.issuer !== undefined && parsed.iss !== options.issuer) {
    return { ok: false, reason: "issuer_mismatch" };
  }

  if (options.audience !== undefined) {
    const aud = parsed.aud;
    const matches =
      typeof aud === "string"
        ? aud === options.audience
        : Array.isArray(aud) && aud.includes(options.audience);
    if (!matches) {
      return { ok: false, reason: "audience_mismatch" };
    }
  }

  return { ok: true, payload: parsed as T };
}
