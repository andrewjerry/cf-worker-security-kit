export interface TenantCorsOptions {
  /** Exact allowed origins (scheme + host + optional non-default port). */
  readonly allowedOrigins: ReadonlySet<string> | readonly string[] | string;
  readonly allowCredentials?: boolean;
  readonly allowMethods?: readonly string[];
  readonly allowHeaders?: readonly string[];
  readonly exposeHeaders?: readonly string[];
  readonly maxAgeSec?: number;
}

export function normalizeOrigin(raw: string | undefined | null): string | null {
  const trimmed = raw?.trim();
  if (!trimmed || trimmed === "*" || trimmed.toLowerCase() === "null") {
    return null;
  }
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      return null;
    }
    if (url.username || url.password) {
      return null;
    }
    return url.origin.toLowerCase();
  } catch {
    return null;
  }
}

export function parseAllowedOrigins(
  raw: string | readonly string[] | ReadonlySet<string> | undefined | null,
): Set<string> {
  const origins = new Set<string>();
  if (!raw) return origins;
  const items = typeof raw === "string" ? raw.split(",") : raw;
  for (const part of items) {
    const normalized = normalizeOrigin(part);
    if (normalized) {
      origins.add(normalized);
    }
  }
  return origins;
}

export function extractHostnamesFromOrigins(origins: ReadonlySet<string>): string[] {
  const hostnames = new Set<string>();
  for (const origin of origins) {
    try {
      hostnames.add(new URL(origin).hostname.toLowerCase());
    } catch {
      // Ignore malformed origins.
    }
  }
  return Array.from(hostnames);
}

/**
 * Checks whether a request Origin strictly matches one of the configured origins.
 * Rejects wildcard, `null`, scheme downgrades, port mismatches, and suffix bypasses.
 */
export function isAllowedOrigin(
  origin: string | null | undefined,
  allowedOrigins: ReadonlySet<string> | readonly string[] | string,
): boolean {
  const normalized = normalizeOrigin(origin);
  if (!normalized) return false;
  const allowlist =
    allowedOrigins instanceof Set ? normalizeSet(allowedOrigins) : parseAllowedOrigins(allowedOrigins);
  return allowlist.has(normalized);
}

function normalizeSet(input: ReadonlySet<string>): Set<string> {
  const out = new Set<string>();
  for (const entry of input) {
    const normalized = normalizeOrigin(entry);
    if (normalized) out.add(normalized);
  }
  return out;
}

/**
 * Builds CORS response headers for a single request.
 * Always emits `Vary: Origin` and never reflects an untrusted Origin header.
 */
export function createTenantCorsHeaders(
  requestOrigin: string | null | undefined,
  options: TenantCorsOptions,
): Headers {
  const headers = new Headers();
  headers.set("Vary", "Origin");

  const normalizedOrigin = normalizeOrigin(requestOrigin);
  const allowlist =
    options.allowedOrigins instanceof Set
      ? normalizeSet(options.allowedOrigins)
      : parseAllowedOrigins(options.allowedOrigins);

  if (!normalizedOrigin || !allowlist.has(normalizedOrigin)) {
    return headers;
  }

  headers.set("Access-Control-Allow-Origin", normalizedOrigin);
  if (options.allowCredentials) {
    headers.set("Access-Control-Allow-Credentials", "true");
  }
  if (options.allowMethods && options.allowMethods.length > 0) {
    headers.set("Access-Control-Allow-Methods", options.allowMethods.join(", "));
  }
  if (options.allowHeaders && options.allowHeaders.length > 0) {
    headers.set("Access-Control-Allow-Headers", options.allowHeaders.join(", "));
  }
  if (options.exposeHeaders && options.exposeHeaders.length > 0) {
    headers.set("Access-Control-Expose-Headers", options.exposeHeaders.join(", "));
  }
  if (options.maxAgeSec !== undefined && Number.isFinite(options.maxAgeSec) && options.maxAgeSec >= 0) {
    headers.set("Access-Control-Max-Age", String(Math.floor(options.maxAgeSec)));
  }

  return headers;
}
