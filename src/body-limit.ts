export class BodyTooLargeError extends Error {
  readonly maxBytes: number;

  constructor(maxBytes: number, message = `Request body exceeds maximum size of ${maxBytes} bytes`) {
    super(message);
    this.name = "BodyTooLargeError";
    this.maxBytes = maxBytes;
  }
}

export class BodyReadTimeoutError extends Error {
  readonly timeoutMs: number;

  constructor(timeoutMs: number, message = `Timed out reading body after ${timeoutMs}ms`) {
    super(message);
    this.name = "BodyReadTimeoutError";
    this.timeoutMs = timeoutMs;
  }
}

export interface ReadBodyWithLimitOptions {
  /** Absolute epoch timestamp in milliseconds after which reading aborts. */
  readonly deadlineAt?: number;
  /** Relative timeout in milliseconds from invocation start. */
  readonly timeoutMs?: number;
}

function resolveDeadline(deadlineAtOrOptions?: number | ReadBodyWithLimitOptions): {
  deadlineAt: number;
  timeoutMs: number;
} {
  const now = Date.now();
  if (typeof deadlineAtOrOptions === "number") {
    return {
      deadlineAt: deadlineAtOrOptions,
      timeoutMs: Number.isFinite(deadlineAtOrOptions) ? Math.max(0, deadlineAtOrOptions - now) : 0,
    };
  }
  if (!deadlineAtOrOptions) {
    return { deadlineAt: Number.POSITIVE_INFINITY, timeoutMs: 0 };
  }
  const hasDeadline = typeof deadlineAtOrOptions.deadlineAt === "number";
  const hasTimeout = typeof deadlineAtOrOptions.timeoutMs === "number";
  if (hasDeadline && hasTimeout) {
    const deadlineAt = Math.min(deadlineAtOrOptions.deadlineAt!, now + deadlineAtOrOptions.timeoutMs!);
    return { deadlineAt, timeoutMs: Math.max(0, deadlineAt - now) };
  }
  if (hasDeadline) {
    return {
      deadlineAt: deadlineAtOrOptions.deadlineAt!,
      timeoutMs: Number.isFinite(deadlineAtOrOptions.deadlineAt!)
        ? Math.max(0, deadlineAtOrOptions.deadlineAt! - now)
        : 0,
    };
  }
  if (hasTimeout) {
    const timeoutMs = Math.max(0, deadlineAtOrOptions.timeoutMs!);
    return { deadlineAt: now + timeoutMs, timeoutMs };
  }
  return { deadlineAt: Number.POSITIVE_INFINITY, timeoutMs: 0 };
}

/**
 * Reads a ReadableStream while enforcing an actual byte cap and optional deadline.
 * Never trusts Content-Length; cancels the underlying stream on limit or timeout breach.
 */
export async function readBodyWithLimit(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
  deadlineAtOrOptions?: number | ReadBodyWithLimitOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new RangeError("maxBytes must be a non-negative safe integer");
  }
  if (body === null) {
    return new Uint8Array(new ArrayBuffer(0));
  }

  const { deadlineAt, timeoutMs } = resolveDeadline(deadlineAtOrOptions);
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let expired: Promise<never> | undefined;
  let timedOut = false;

  if (Number.isFinite(deadlineAt)) {
    expired = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        // Reject before canceling because reader.cancel() resolves pending read() with { done: true }.
        reject(new BodyReadTimeoutError(timeoutMs));
        void reader.cancel().catch(() => undefined);
      }, Math.max(0, deadlineAt - Date.now()));
    });
  }

  try {
    while (true) {
      if (timedOut || Date.now() >= deadlineAt) {
        timedOut = true;
        void reader.cancel().catch(() => undefined);
        throw new BodyReadTimeoutError(timeoutMs);
      }
      const reading = reader.read();
      const { done, value } = await (expired ? Promise.race([reading, expired]) : reading);
      if (timedOut) {
        throw new BodyReadTimeoutError(timeoutMs);
      }
      if (done) break;
      if (value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        void reader.cancel().catch(() => undefined);
        throw new BodyTooLargeError(maxBytes);
      }
      chunks.push(value);
    }

    const combined = new Uint8Array(new ArrayBuffer(total));
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return combined;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    reader.releaseLock();
  }
}

export async function readRequestBodyWithLimit(
  request: Request,
  maxBytes: number,
  deadlineAtOrOptions?: number | ReadBodyWithLimitOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  return readBodyWithLimit(request.body, maxBytes, deadlineAtOrOptions);
}
