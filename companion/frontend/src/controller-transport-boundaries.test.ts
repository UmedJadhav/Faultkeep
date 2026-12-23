import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { controllerAdapter } from "./controller-data";

const requestId = "transport-boundary-request";
const credential = "test-only-secret-token";
const read = (signal = new AbortController().signal) =>
  controllerAdapter.read({ kind: "session" }, credential, signal);
const envelope = (overrides: Record<string, unknown> = {}) => ({
  schema_version: 1,
  request_id: requestId,
  served_at_ms: 1_790_954_000_000,
  source: "authenticated_controller",
  result: { actor: "viewer-a", platform_admin: false },
  ...overrides,
});

beforeEach(() => {
  vi.stubGlobal("location", { protocol: "https:" });
  vi.stubGlobal("crypto", { randomUUID: () => requestId });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("authenticated controller transport boundaries", () => {
  it("refuses plaintext before sending a credential", async () => {
    vi.stubGlobal("location", { protocol: "http:" });
    const fetcher = vi.fn();
    vi.stubGlobal("fetch", fetcher);
    await expect(read()).rejects.toMatchObject({ kind: "transport" });
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("uses a same-origin non-cacheable request and refuses redirects", async () => {
    const fetcher = vi.fn().mockResolvedValue(Response.json(envelope()));
    vi.stubGlobal("fetch", fetcher);
    await expect(read()).resolves.toEqual(envelope().result);
    expect(fetcher).toHaveBeenCalledWith(
      "/v1/companion",
      expect.objectContaining({
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        redirect: "error",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${credential}`,
        },
      }),
    );
    const body = JSON.parse(fetcher.mock.calls[0][1].body);
    expect(body).toEqual({
      schema_version: 1,
      request_id: requestId,
      query: { kind: "session" },
    });
    expect(JSON.stringify(body)).not.toContain(credential);
  });

  it.each([401, 403])(
    "classifies HTTP %i as credential denial",
    async (status) => {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(new Response(credential, { status })),
      );
      const error = await read().catch((value: unknown) => value);
      expect(error).toMatchObject({ kind: "denied" });
      expect(String(error)).not.toContain(credential);
    },
  );

  it.each([
    { request_id: "another-request" },
    { schema_version: 2 },
    { source: "demo" },
  ])("rejects an uncorrelated or unsupported envelope %j", async (override) => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(Response.json(envelope(override))),
    );
    await expect(read()).rejects.toBeInstanceOf(Error);
  });

  it("cancels an oversized streaming response", async () => {
    const cancel = vi.fn();
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(256 * 1024 + 1));
      },
      cancel,
    });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(body, {
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );
    await expect(read()).rejects.toMatchObject({ kind: "invalid" });
    expect(cancel).toHaveBeenCalledOnce();
  });

  it("does not echo fetch exception details containing credentials", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(new Error(`upstream ${credential}`)),
    );
    const error = await read().catch((value: unknown) => value);
    expect(error).toMatchObject({ kind: "transport" });
    expect(String(error)).not.toContain(credential);
  });

  it("aborts a pending request at its absolute deadline", async () => {
    vi.useFakeTimers();
    let transportSignal: AbortSignal | undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init: RequestInit) => {
        transportSignal = init.signal as AbortSignal;
        return new Promise<Response>((_resolve, reject) => {
          transportSignal!.addEventListener(
            "abort",
            () => reject(new Error("aborted")),
            { once: true },
          );
        });
      }),
    );
    const result = read().catch((value: unknown) => value);
    await vi.advanceTimersByTimeAsync(9_999);
    expect(transportSignal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(transportSignal?.aborted).toBe(true);
    expect(await result).toMatchObject({ kind: "transport" });
    expect(vi.getTimerCount()).toBe(0);
  });

  it("propagates caller cancellation and releases its deadline timer", async () => {
    vi.useFakeTimers();
    const caller = new AbortController();
    let transportSignal: AbortSignal | undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn((_url: string, init: RequestInit) => {
        transportSignal = init.signal as AbortSignal;
        return new Promise<Response>((_resolve, reject) => {
          transportSignal!.addEventListener(
            "abort",
            () => reject(new Error("aborted")),
            { once: true },
          );
        });
      }),
    );
    const result = read(caller.signal).catch((value: unknown) => value);
    caller.abort();
    expect(await result).toMatchObject({ kind: "transport" });
    expect(transportSignal?.aborted).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });
});
