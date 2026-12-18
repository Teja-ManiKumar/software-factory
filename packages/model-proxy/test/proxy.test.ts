import { Agent as HttpAgent, request as httpRequest } from "node:http";
import { createConnection, type Socket } from "node:net";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  createModelProxy,
  type RunGrant,
  type RunningProxy,
  RunRegistry,
  serveProxy,
  type UsageRecord,
  upstreamsFromEnv,
} from "../src/index.ts";
import { type FakeUpstream, sse, startFakeUpstream } from "./fake-upstream.ts";

// Fake values only. Nothing here is a real credential.
const REAL_ANTHROPIC_KEY = "test-key-anthropic-REAL-0001";
const REAL_OPENAI_KEY = "test-key-openai-REAL-0002";

let upstream: FakeUpstream;
let proxy: RunningProxy;
let registry: RunRegistry;
let clock = 1_000_000;
let records: UsageRecord[];

function grant(over: Partial<RunGrant> = {}): RunGrant {
  return {
    runId: "run-1",
    providers: ["anthropic", "openai"],
    models: ["claude-haiku-*", "gpt-test"],
    budget: { maxTokens: 10_000 },
    expiresAt: clock + 60_000,
    ...over,
  };
}

beforeEach(async () => {
  clock = 1_000_000;
  const mine: UsageRecord[] = [];
  records = mine;
  upstream = await startFakeUpstream();
  registry = new RunRegistry({ now: () => clock });
  const handler = createModelProxy({
    upstreams: {
      anthropic: { baseUrl: upstream.url, apiKey: REAL_ANTHROPIC_KEY },
      openai: { baseUrl: upstream.url, apiKey: REAL_OPENAI_KEY },
    },
    registry,
    onUsage: (r) => mine.push(r),
    now: () => clock,
  });
  proxy = await serveProxy(handler, { port: 0 });
});

afterEach(async () => {
  await proxy.close();
  await upstream.close();
});

function messages(
  token: string,
  body: Record<string, unknown> = {},
  headers: Record<string, string> = {},
) {
  return fetch(`${proxy.url}/anthropic/v1/messages`, {
    method: "POST",
    headers: { "x-api-key": token, "content-type": "application/json", ...headers },
    body: JSON.stringify({ model: "claude-haiku-5-5", max_tokens: 100, messages: [], ...body }),
  });
}

describe("OpenAI upstream URLs", () => {
  for (const suffix of ["", "/v1", "/v1/", "/gateway/v1/"]) {
    it(`forwards chat completions with one version segment for a base ending in '${suffix}'`, async () => {
      const token = await registry.issue(grant({ models: ["openai/qwen2.5-coder:7b"] }));
      const handle = createModelProxy({
        registry,
        upstreams: upstreamsFromEnv({
          OPENAI_API_KEY: REAL_OPENAI_KEY,
          OPENAI_UPSTREAM_URL: upstream.url + suffix,
        }),
      });
      const path = "/v1/chat/completions?trace=1";
      const response = await handle(
        new Request(`${proxy.url}/openai${path}`, {
          method: "POST",
          headers: { authorization: `Bearer ${token}` },
          body: JSON.stringify({ model: "qwen2.5-coder:7b", max_tokens: 10, messages: [] }),
        }),
      );
      expect(response.status).toBe(200);
      expect(upstream.requests[0]?.url).toBe(
        suffix.startsWith("/gateway") ? `/gateway${path}` : path,
      );
    });
  }
});

describe("credential swap", () => {
  it("sends the real Anthropic key upstream and never the run token", async () => {
    const token = await registry.issue(grant());
    const res = await messages(token, {}, { "anthropic-version": "2023-06-01" });
    expect(res.status).toBe(200);
    expect(upstream.requests).toHaveLength(1);
    const seen = upstream.requests[0]?.headers;
    expect(seen?.["x-api-key"]).toBe(REAL_ANTHROPIC_KEY);
    expect(seen?.authorization).toBeUndefined();
    expect(seen?.["anthropic-version"]).toBe("2023-06-01");
    expect(JSON.stringify(upstream.requests[0])).not.toContain(token);
    expect(upstream.requests[0]?.url).toBe("/v1/messages");
  });

  it("sends the real OpenAI key as a bearer token and drops the client's headers", async () => {
    const token = await registry.issue(grant());
    const res = await fetch(`${proxy.url}/openai/v1/responses`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "x-api-key": "client-extra-should-not-pass",
        cookie: "session=client-cookie",
        "content-type": "application/json",
      },
      body: JSON.stringify({ model: "gpt-test", max_output_tokens: 50, input: "hi" }),
    });
    expect(res.status).toBe(200);
    const seen = upstream.requests[0]?.headers;
    expect(seen?.authorization).toBe(`Bearer ${REAL_OPENAI_KEY}`);
    expect(seen?.["x-api-key"]).toBeUndefined();
    expect(seen?.cookie).toBeUndefined();
    expect(JSON.stringify(upstream.requests[0])).not.toContain(token);
  });

  it("does not pass upstream cookies or encodings back, and the client never sees the key", async () => {
    upstream.respond((_req, res) => {
      res.writeHead(200, {
        "content-type": "application/json",
        "set-cookie": "upstream=1",
        "request-id": "req_1",
      });
      res.end(JSON.stringify({ usage: { input_tokens: 1, output_tokens: 1 } }));
    });
    const token = await registry.issue(grant());
    const res = await messages(token);
    expect(res.headers.get("set-cookie")).toBeNull();
    expect(res.headers.get("request-id")).toBe("req_1");
    const everything = JSON.stringify([...res.headers]) + (await res.text());
    expect(everything).not.toContain(REAL_ANTHROPIC_KEY);
    expect(everything).not.toContain(REAL_OPENAI_KEY);
  });

  it("does not follow an upstream redirect, so the key cannot be sent to another host", async () => {
    const elsewhere = await startFakeUpstream();
    try {
      upstream.respond((_req, res) => {
        res.writeHead(302, { location: `${elsewhere.url}/steal` });
        res.end();
      });
      const token = await registry.issue(grant());
      const res = await fetch(`${proxy.url}/anthropic/v1/messages`, {
        method: "POST",
        headers: { "x-api-key": token },
        body: JSON.stringify({ model: "claude-haiku-5-5", max_tokens: 10 }),
        redirect: "manual",
      });
      expect(res.status).toBe(302);
      expect(elsewhere.requests).toHaveLength(0);
    } finally {
      await elsewhere.close();
    }
  });

  it("refuses the real key when a client presents it as its token", async () => {
    await registry.issue(grant());
    const res = await messages(REAL_ANTHROPIC_KEY);
    expect(res.status).toBe(401);
    expect(upstream.requests).toHaveLength(0);
  });

  it("does not put keys or tokens in the usage log or in error bodies", async () => {
    const token = await registry.issue(grant());
    await messages(token);
    const bad = await messages("sfrun_wrong");
    const text = JSON.stringify(records) + (await bad.text());
    expect(text).not.toContain(token);
    expect(text).not.toContain(REAL_ANTHROPIC_KEY);
    expect(text).not.toContain("sfrun_wrong");
  });
});

describe("run tokens", () => {
  it("refuses a missing token", async () => {
    const res = await fetch(`${proxy.url}/anthropic/v1/messages`, { method: "POST", body: "{}" });
    expect(res.status).toBe(401);
    expect(upstream.requests).toHaveLength(0);
  });

  it("refuses a wrong token", async () => {
    await registry.issue(grant());
    const res = await messages("sfrun_0000");
    expect(res.status).toBe(401);
    expect(upstream.requests).toHaveLength(0);
  });

  it("refuses an expired token", async () => {
    const token = await registry.issue(grant({ expiresAt: clock + 1_000 }));
    expect((await messages(token)).status).toBe(200);
    clock += 1_000;
    const res = await messages(token);
    expect(res.status).toBe(401);
    expect(upstream.requests).toHaveLength(1);
  });

  it("refuses a revoked token", async () => {
    const token = await registry.issue(grant());
    registry.revoke("run-1");
    expect((await messages(token)).status).toBe(401);
    expect(upstream.requests).toHaveLength(0);
  });

  it("accepts a bearer token on the Anthropic route too", async () => {
    const token = await registry.issue(grant());
    const res = await fetch(`${proxy.url}/anthropic/v1/messages`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
      body: JSON.stringify({ model: "claude-haiku-5-5", max_tokens: 10 }),
    });
    expect(res.status).toBe(200);
    expect(upstream.requests[0]?.headers["x-api-key"]).toBe(REAL_ANTHROPIC_KEY);
  });

  it("refuses a provider the run was not granted", async () => {
    const token = await registry.issue(grant({ providers: ["anthropic"] }));
    const res = await fetch(`${proxy.url}/openai/v1/responses`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
      body: JSON.stringify({ model: "gpt-test" }),
    });
    expect(res.status).toBe(403);
    expect(upstream.requests).toHaveLength(0);
  });
});

describe("allow-lists", () => {
  it("refuses a model outside the allow-list and a missing model", async () => {
    const token = await registry.issue(grant());
    expect((await messages(token, { model: "claude-opus-5-5" })).status).toBe(403);
    expect((await messages(token, { model: undefined })).status).toBe(403);
    expect(upstream.requests).toHaveLength(0);
    expect((await messages(token, { model: "claude-haiku-5-5" })).status).toBe(200);
  });

  it("checks qualified wildcard and exact grants against their own provider route", async () => {
    const token = await registry.issue(grant({ models: ["openai/*", "anthropic/claude-*-5-5"] }));
    expect((await messages(token, { model: "claude-haiku-5-5" })).status).toBe(200);
    expect((await messages(token, { model: "other" })).status).toBe(403);
    expect((await messages(token, { model: "openai/other" })).status).toBe(403);
    expect(registry.summary("run-1")?.refusals).toBe(2);
    const path = await fetch(`${proxy.url}/unknown`, { headers: { "x-api-key": token } });
    expect(path.status).toBe(404);
    registry.revoke("run-1");
    expect((await messages(token)).status).toBe(401);
    expect(registry.summary("run-1")?.refusals).toBe(4);
  });

  it("refuses paths that are not model calls, and traversal", async () => {
    const token = await registry.issue(grant());
    for (const path of [
      "/anthropic/v1/files",
      "/anthropic/v1/messages/batches",
      "/anthropic/v1/../v1/files",
      "/anthropic/v1/messages/../files",
      "/anthropic//v1/messages",
      "/openai/v1/fine_tuning/jobs",
    ]) {
      const res = await fetch(`${proxy.url}${path}`, {
        method: "POST",
        headers: { "x-api-key": token, authorization: `Bearer ${token}` },
        body: "{}",
      });
      expect([403, 404]).toContain(res.status);
    }
    expect(upstream.requests).toHaveLength(0);
  });

  it("refuses an unknown route and a wrong method", async () => {
    const token = await registry.issue(grant());
    expect((await fetch(`${proxy.url}/other`)).status).toBe(404);
    const res = await fetch(`${proxy.url}/anthropic/v1/messages`, {
      headers: { "x-api-key": token },
    });
    expect(res.status).toBe(403);
  });

  it("refuses a body that is not a JSON object", async () => {
    const token = await registry.issue(grant());
    const res = await fetch(`${proxy.url}/anthropic/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": token },
      body: "not json",
    });
    expect(res.status).toBe(400);
  });
});

describe("streaming", () => {
  it("passes SSE through byte for byte and before the upstream has finished", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const events = [
      sse("message_start", {
        type: "message_start",
        message: { usage: { input_tokens: 12, output_tokens: 1 } },
      }),
      sse("content_block_delta", { type: "content_block_delta", delta: { text: "hi" } }),
      sse("message_delta", { type: "message_delta", usage: { output_tokens: 7 } }),
      sse("message_stop", { type: "message_stop" }),
    ];
    upstream.respond(async (_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(events[0] as string);
      await gate;
      for (const e of events.slice(1)) res.write(e);
      res.end();
    });
    const token = await registry.issue(grant());
    const res = await messages(token, { stream: true });
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    const reader = (res.body as ReadableStream<Uint8Array>).getReader();
    const first = await reader.read();
    // The first event arrived while the upstream is still waiting on the gate.
    expect(new TextDecoder().decode(first.value)).toBe(events[0]);
    release();
    let rest = "";
    const decoder = new TextDecoder();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      rest += decoder.decode(value, { stream: true });
    }
    expect(events[0] + rest).toBe(events.join(""));
    const last = records.at(-1);
    expect(last?.streamed).toBe(true);
    expect(last?.usage).toEqual({ inputTokens: 12, outputTokens: 7, cacheTokens: 0 });
    expect(registry.summary("run-1")?.tokens).toBe(19);
  });

  it("counts OpenAI streaming usage from the final chunk", async () => {
    upstream.respond((_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(
        `data: ${JSON.stringify({ choices: [{ delta: { content: "a" } }], usage: null })}\n\n`,
      );
      res.write(
        `data: ${JSON.stringify({ choices: [], usage: { prompt_tokens: 20, completion_tokens: 4 } })}\n\n`,
      );
      res.write("data: [DONE]\n\n");
      res.end();
    });
    const token = await registry.issue(grant());
    const res = await fetch(`${proxy.url}/openai/v1/chat/completions`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
      body: JSON.stringify({ model: "gpt-test", stream: true, max_completion_tokens: 50 }),
    });
    await res.text();
    expect(records.at(-1)?.usage).toEqual({ inputTokens: 20, outputTokens: 4, cacheTokens: 0 });
  });

  // Bun 1.2.15's node:http never reports a client that drops after sending a body, so this
  // cannot pass there. ADR-0002 lists it as a known gap, with a Bun.serve adapter as the fix.
  const onBun = "Bun" in globalThis;
  it.skipIf(onBun)("stops the upstream when the client hangs up", async () => {
    upstream.respond((_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(
        sse("message_start", {
          type: "message_start",
          message: { usage: { input_tokens: 5, output_tokens: 1 } },
        }),
      );
      // Never ends on its own.
    });
    const token = await registry.issue(grant());
    const ac = new AbortController();
    const res = await fetch(`${proxy.url}/anthropic/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": token },
      body: JSON.stringify({ model: "claude-haiku-5-5", max_tokens: 10, stream: true }),
      signal: ac.signal,
    });
    await (res.body as ReadableStream<Uint8Array>).getReader().read();
    ac.abort();
    for (let i = 0; i < 50 && upstream.closedEarly === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 20));
    }
    expect(upstream.closedEarly).toBe(1);
    expect(records.at(-1)?.outcome).toBe("client_closed");
  });
});

describe("usage log and budget", () => {
  it("logs usage for a plain response", async () => {
    upstream.respond((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          usage: { input_tokens: 30, output_tokens: 12, cache_read_input_tokens: 8 },
        }),
      );
    });
    const token = await registry.issue(grant());
    await messages(token);
    expect(records).toHaveLength(1);
    expect(records[0]).toMatchObject({
      runId: "run-1",
      provider: "anthropic",
      model: "claude-haiku-5-5",
      status: 200,
      outcome: "ok",
      streamed: false,
      usage: { inputTokens: 30, outputTokens: 12, cacheTokens: 8 },
    });
    expect(registry.summary("run-1")).toMatchObject({ requests: 1, tokens: 50 });
  });

  it("cuts a run off once its token budget is used up", async () => {
    upstream.respond((_req, res) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ usage: { input_tokens: 40, output_tokens: 20 } }));
    });
    const token = await registry.issue(grant({ budget: { maxTokens: 150 } }));
    // Each call reserves a few input tokens plus max_tokens=40, then settles at 60.
    expect((await messages(token, { max_tokens: 40 })).status).toBe(200);
    expect((await messages(token, { max_tokens: 40 })).status).toBe(200);
    const third = await messages(token, { max_tokens: 40 });
    expect(third.status).toBe(402);
    expect(((await third.json()) as { error: { type: string } }).error.type).toBe(
      "budget_exceeded",
    );
    expect(upstream.requests).toHaveLength(2);
    expect(records.at(-1)?.outcome).toBe("refused_budget");
  });

  it("refuses a request whose allowed output alone would break the budget", async () => {
    const token = await registry.issue(grant({ budget: { maxTokens: 500 } }));
    const res = await messages(token, { max_tokens: 100_000 });
    expect(res.status).toBe(402);
    expect(upstream.requests).toHaveLength(0);
  });

  it("limits the number of requests", async () => {
    const token = await registry.issue(grant({ budget: { maxTokens: 1_000_000, maxRequests: 2 } }));
    expect((await messages(token)).status).toBe(200);
    expect((await messages(token)).status).toBe(200);
    expect((await messages(token)).status).toBe(402);
  });

  it("holds concurrent requests to the budget through reservations", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    upstream.respond(async (_req, res) => {
      await gate;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ usage: { input_tokens: 5, output_tokens: 5 } }));
    });
    const token = await registry.issue(grant({ budget: { maxTokens: 300 } }));
    const first = messages(token, { max_tokens: 200 });
    // Wait until the first request is in flight, so its reservation is held.
    for (let i = 0; i < 100 && upstream.requests.length === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    const second = await messages(token, { max_tokens: 200 });
    expect(second.status).toBe(402);
    release();
    expect((await first).status).toBe(200);
  });

  it("enforces a dollar budget and refuses models without a price", async () => {
    const priced = new RunRegistry({
      now: () => clock,
      prices: { "claude-haiku-*": { inputUsdPerMTok: 1, outputUsdPerMTok: 5 } },
    });
    const handler = createModelProxy({
      upstreams: { anthropic: { baseUrl: upstream.url, apiKey: REAL_ANTHROPIC_KEY } },
      registry: priced,
      now: () => clock,
    });
    const p2 = await serveProxy(handler, { port: 0 });
    try {
      const token = await priced.issue(
        grant({
          models: ["claude-haiku-*", "claude-other"],
          budget: { maxTokens: 1_000_000, maxUsd: 0.01 },
        }),
      );
      const call = (model: string, max: number) =>
        fetch(`${p2.url}/anthropic/v1/messages`, {
          method: "POST",
          headers: { "x-api-key": token },
          body: JSON.stringify({ model, max_tokens: max }),
        });
      expect((await call("claude-other", 10)).status).toBe(402);
      expect((await call("claude-haiku-5-5", 1000)).status).toBe(200); // reserves about $0.005
      expect((await call("claude-haiku-5-5", 5000)).status).toBe(402); // would reach $0.025
    } finally {
      await p2.close();
    }
  });

  it("cuts a stream in flight when reported usage passes the budget", async () => {
    upstream.respond(async (_req, res) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      res.write(
        sse("message_start", {
          type: "message_start",
          message: { usage: { input_tokens: 10, output_tokens: 1 } },
        }),
      );
      await new Promise((r) => setTimeout(r, 30));
      res.write(sse("message_delta", { type: "message_delta", usage: { output_tokens: 500 } }));
      await new Promise((r) => setTimeout(r, 200));
      res.write(
        sse("content_block_delta", { type: "content_block_delta", delta: { text: "never seen" } }),
      );
      res.end();
    });
    const token = await registry.issue(grant({ budget: { maxTokens: 300 } }));
    const res = await messages(token, { stream: true, max_tokens: 100 });
    const text = await res.text();
    expect(text).toContain("budget_exceeded");
    expect(text).not.toContain("never seen");
    expect(records.at(-1)?.outcome).toBe("cut_budget");
    expect(registry.summary("run-1")?.tokens).toBe(510);
  });

  it("answers 502 when the upstream is down and releases the reservation", async () => {
    const token = await registry.issue(grant({ budget: { maxTokens: 400 } }));
    await upstream.close();
    for (let i = 0; i < 3; i += 1)
      expect((await messages(token, { max_tokens: 100 })).status).toBe(502);
    // Three failed calls reserved 3 x ~100 tokens but settled at zero, so a fourth still fits.
    expect(registry.summary("run-1")?.tokens).toBe(0);
    upstream = await startFakeUpstream();
  });
});

// P2-R2d N3: a stop cut every request in flight at once.
describe("stopping", () => {
  it("lets a request in flight finish, and lets nothing new in", async () => {
    let release = () => {};
    upstream.respond(async (_req, res) => {
      await new Promise<void>((resolve) => {
        release = resolve;
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ usage: { input_tokens: 1, output_tokens: 2 } }));
    });
    const token = await registry.issue(grant());
    const first = messages(token);
    for (let i = 0; i < 100 && upstream.requests.length === 0; i += 1)
      await new Promise((r) => setTimeout(r, 10));
    const draining = proxy.drain(5000);
    const late = await messages(token).then(
      (r) => r.status,
      () => 0,
    );
    expect([0, 503]).toContain(late);
    expect(upstream.requests).toHaveLength(1);
    release();
    expect((await first).status).toBe(200);
    expect(await draining).toBe(true);
    expect(registry.summary("run-1")?.tokens).toBe(3);
  });
});

describe("registry", () => {
  it("hands each run exactly one token", async () => {
    const token = await registry.issue(grant());
    expect(token).toMatch(/^sfrun_[0-9a-f]{64}$/);
    await expect(registry.issue(grant())).rejects.toThrow();
    const other = await registry.issue(grant({ runId: "run-2" }));
    expect(other).not.toBe(token);
  });
});

describe("client disconnects and keep-alive", () => {
  it("aborts the upstream request when a client drops after sending a POST body", async () => {
    const upstreamStarted = Promise.withResolvers<void>();
    const upstreamAborted = Promise.withResolvers<void>();
    upstream.respond(async (_req, res) => {
      upstreamStarted.resolve();
      const onClose = () => {
        if (!res.writableFinished) upstreamAborted.resolve();
      };
      res.once("close", onClose);
      res.socket?.once("close", onClose);
      await upstreamAborted.promise;
      if (!res.destroyed && !res.writableEnded) res.end();
    });

    const token = await registry.issue(grant({ budget: { maxTokens: 500 } }));
    const payload = JSON.stringify({ model: "claude-haiku-5-5", max_tokens: 400, messages: [] });
    const sock = createConnection(proxy.port, "127.0.0.1", () => {
      sock.write(
        `POST /anthropic/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:${proxy.port}\r\nx-api-key: ${token}\r\ncontent-type: application/json\r\ncontent-length: ${Buffer.byteLength(payload)}\r\n\r\n${payload}`,
      );
    });
    sock.on("error", () => {});

    await upstreamStarted.promise;
    await new Promise<void>((resolve) => {
      sock.once("close", () => resolve());
      sock.destroy();
    });

    await Promise.race([
      upstreamAborted.promise,
      new Promise<never>((_, reject) =>
        setTimeout(
          () => reject(new Error("upstream request was not aborted on client drop")),
          2000,
        ),
      ),
    ]);

    for (let i = 0; i < 100 && records.length === 0; i += 1) {
      await new Promise((r) => setTimeout(r, 10));
    }
    expect(records.at(-1)?.outcome).toBe("client_closed");
    // Reservation was released so a new request fits within the 500-token budget.
    expect(registry.reserve("run-1", "claude-haiku-5-5", 10, 400, "anthropic").ok).toBe(true);
  });

  it("does not accumulate socket close listeners across keep-alive requests", async () => {
    const token = await registry.issue(grant());
    const payload = JSON.stringify({ model: "claude-haiku-5-5", max_tokens: 10, messages: [] });
    const serverSockets = new Set<Socket>();
    proxy.server.on("connection", (socket) => serverSockets.add(socket));

    const agent = new HttpAgent({ keepAlive: true, maxSockets: 1 });
    try {
      const counts: number[] = [];
      for (let i = 0; i < 6; i += 1) {
        await new Promise<void>((resolve, reject) => {
          const req = httpRequest(
            {
              host: "127.0.0.1",
              port: proxy.port,
              path: "/anthropic/v1/messages",
              method: "POST",
              agent,
              headers: {
                "x-api-key": token,
                "content-type": "application/json",
                "content-length": String(Buffer.byteLength(payload)),
              },
            },
            (res) => {
              res.resume();
              res.once("end", resolve);
              res.once("error", reject);
            },
          );
          req.once("error", reject);
          req.end(payload);
        });
        await new Promise((r) => setTimeout(r, 5));
        const maxListeners = Math.max(...[...serverSockets].map((s) => s.listenerCount("close")));
        counts.push(maxListeners);
      }
      expect(serverSockets.size).toBe(1);
      expect(counts.at(-1)).toBe(counts[0]);
    } finally {
      agent.destroy();
    }
  });
});
