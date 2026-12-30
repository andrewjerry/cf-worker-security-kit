export interface VerifyTurnstileOptions {
  readonly secret: string | undefined;
  readonly token: string | undefined;
  readonly allowedHostnames: string | readonly string[] | ReadonlySet<string> | undefined;
  readonly remoteIp?: string;
  readonly expectedAction?: string;
  readonly expectedCdata?: string;
  readonly timeoutMs?: number;
  readonly fetchFn?: typeof fetch;
}

export type VerifyTurnstileResult =
  | { readonly ok: true; readonly hostname: string; readonly action?: string }
  | { readonly ok: false; readonly reason: string; readonly errorCodes?: readonly string[] };

interface SiteverifyResponse {
  success?: boolean;
  action?: string;
  cdata?: string;
  hostname?: string;
  "error-codes"?: string[];
}

const DEFAULT_TIMEOUT_MS = 10_000;
const TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

export function parseAllowedHostnames(
  raw: string | readonly string[] | ReadonlySet<string> | undefined,
): Set<string> {
  const out = new Set<string>();
  if (!raw) return out;
  const entries = typeof raw === "string" ? raw.split(",") : raw;
  for (const entry of entries) {
    const normalized = entry.trim().toLowerCase();
    if (normalized) {
      out.add(normalized);
    }
  }
  return out;
}

/**
 * Resolves a Turnstile secret key for a specific site key from a JSON map,
 * falling back to `defaultSecret`.
 */
export function resolveTurnstileSecret(opts: {
  readonly defaultSecret: string | undefined;
  readonly widgetSecretsJson: string | undefined;
  readonly siteKey: string | null | undefined;
}): string | undefined {
  const siteKey = opts.siteKey?.trim();
  if (siteKey && opts.widgetSecretsJson) {
    try {
      const parsed: unknown = JSON.parse(opts.widgetSecretsJson);
      if (
        typeof parsed === "object" &&
        parsed !== null &&
        !Array.isArray(parsed) &&
        Object.hasOwn(parsed, siteKey)
      ) {
        const candidate = (parsed as Record<string, unknown>)[siteKey];
        if (typeof candidate === "string" && candidate.trim().length > 0) {
          return candidate.trim();
        }
      }
    } catch {
      // Fall back to defaultSecret if JSON configuration is malformed.
    }
  }
  return opts.defaultSecret;
}

/**
 * Verifies a Cloudflare Turnstile token against the siteverify API with timeout,
 * hostname allowlist, and optional action/cdata binding checks.
 */
export async function verifyTurnstileToken(
  opts: VerifyTurnstileOptions,
): Promise<VerifyTurnstileResult> {
  const allowed = parseAllowedHostnames(opts.allowedHostnames);

  if (
    !opts.secret ||
    typeof opts.token !== "string" ||
    opts.token.length === 0 ||
    opts.token.length > 2048 ||
    allowed.size === 0
  ) {
    return { ok: false, reason: "invalid_config_or_token" };
  }

  const body = new URLSearchParams({
    secret: opts.secret,
    response: opts.token,
  });
  if (opts.remoteIp && opts.remoteIp !== "unknown") {
    body.set("remoteip", opts.remoteIp);
  }

  const doFetch = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  let data: SiteverifyResponse;
  try {
    const res = await doFetch(TURNSTILE_SITEVERIFY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      signal: AbortSignal.timeout(timeoutMs),
      body,
    });
    if (!res.ok) {
      return { ok: false, reason: `siteverify_http_${res.status}` };
    }
    data = (await res.json()) as SiteverifyResponse;
  } catch {
    return { ok: false, reason: "siteverify_network_error" };
  }

  if (data.success !== true) {
    return data["error-codes"]
      ? { ok: false, reason: "siteverify_rejected", errorCodes: data["error-codes"] }
      : { ok: false, reason: "siteverify_rejected" };
  }

  if (opts.expectedAction !== undefined && data.action !== opts.expectedAction) {
    return { ok: false, reason: "action_mismatch" };
  }

  if (opts.expectedCdata !== undefined && data.cdata !== opts.expectedCdata) {
    return { ok: false, reason: "cdata_mismatch" };
  }

  const hostname = typeof data.hostname === "string" ? data.hostname.toLowerCase() : "";
  if (!hostname || !allowed.has(hostname)) {
    return { ok: false, reason: "hostname_mismatch" };
  }

  return data.action !== undefined
    ? { ok: true, hostname, action: data.action }
    : { ok: true, hostname };
}
