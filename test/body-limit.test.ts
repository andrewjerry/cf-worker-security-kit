import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  BodyReadTimeoutError,
  BodyTooLargeError,
  readBodyWithLimit,
  readRequestBodyWithLimit,
} from "../src/body-limit.js";

function streamFromChunks(chunks: Uint8Array[]): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
      controller.close();
    },
  });
}

describe("body-limit", () => {
  it("reads null body as empty Uint8Array", async () => {
    const result = await readBodyWithLimit(null, 16);
    assert.equal(result.byteLength, 0);
  });

  it("reads stream within byte limit", async () => {
    const encoder = new TextEncoder();
    const stream = streamFromChunks([encoder.encode("hello "), encoder.encode("world")]);
    const result = await readBodyWithLimit(stream, 11);
    assert.equal(new TextDecoder().decode(result), "hello world");
  });

  it("rejects oversized stream even when Content-Length is spoofed small", async () => {
    let canceled = false;
    const payload = new Uint8Array(256).fill(65);
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(payload.subarray(0, 100));
        controller.enqueue(payload.subarray(100));
        controller.close();
      },
      cancel() {
        canceled = true;
      },
    });
    const req = new Request("https://api.example.com/upload", {
      method: "POST",
      headers: { "Content-Length": "4" },
      body: stream,
      duplex: "half",
    } as RequestInit & { duplex: "half" });

    await assert.rejects(
      () => readRequestBodyWithLimit(req, 64),
      (err: unknown) => err instanceof BodyTooLargeError && err.maxBytes === 64,
    );
    assert.equal(canceled, true);
  });

  it("aborts and cancels stalled stream on timeout", async () => {
    let canceled = false;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([1, 2, 3]));
        // Never close or enqueue again.
      },
      cancel() {
        canceled = true;
      },
    });

    await assert.rejects(
      () => readBodyWithLimit(stream, 1024, { timeoutMs: 40 }),
      (err: unknown) => err instanceof BodyReadTimeoutError,
    );
    assert.equal(canceled, true);
  });

  it("rejects invalid maxBytes", async () => {
    await assert.rejects(() => readBodyWithLimit(null, -1), RangeError);
    await assert.rejects(() => readBodyWithLimit(null, 1.5), RangeError);
  });
});
