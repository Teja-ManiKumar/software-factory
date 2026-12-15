import { API_ROUTES, type ApiError } from "@agentrail/contracts";
import { describe, expect, it } from "vitest";
import { SECURITY_HEADERS } from "../src/index.ts";
import { demoApp, ORIGIN, PORT } from "./helpers.ts";

const actions = async () => ({ ok: true }) as const;
const actionPath = API_ROUTES.runActions.replace(":id", "r_demo913");
const post = (headers: Record<string, string>) => ({
  method: "POST",
  headers: { "content-type": "application/json", ...headers },
  body: JSON.stringify({ kind: "rerun_gate" }),
});

describe("Host header (DNS rebinding)", () => {
  it("accepts 127.0.0.1:<port> and localhost:<port>", async () => {
    const { request } = demoApp();
    for (const host of [`127.0.0.1:${PORT}`, `localhost:${PORT}`])
      expect((await request(API_ROUTES.health, { host })).status, host).toBe(200);
  });

  it("rejects any other host, on API and static paths", async () => {
    const { request } = demoApp();
    for (const host of [
      `evil.example:${PORT}`,
      "127.0.0.1",
      "localhost",
      `127.0.0.1:${PORT + 1}`,
      `[::1]:${PORT}`,
      `0.0.0.0:${PORT}`,
      `127.0.0.1:${PORT}.evil.example`,
      `LOCALHOST:${PORT}`,
    ]) {
      for (const path of [API_ROUTES.runs, "/", "/runs/r_demo913"]) {
        const res = await request(path, { host });
        expect(res.status, `${host} ${path}`).toBe(403);
        const body = (await res.json()) as ApiError;
        expect(body).toEqual({ ok: false, error: expect.stringMatching(/host not allowed/) });
      }
    }
  });
});

describe("Origin header (CSRF) on non-GET", () => {
  it("accepts the server's own origin, for either host name", async () => {
    const { request } = demoApp({ actions });
    expect((await request(actionPath, post({ origin: ORIGIN }))).status).toBe(202);
    const local = `localhost:${PORT}`;
    const res = await request(actionPath, { ...post({ origin: `http://${local}` }), host: local });
    expect(res.status).toBe(202);
  });

  it("rejects a missing, foreign or mismatched origin", async () => {
    const { request } = demoApp({ actions });
    for (const origin of [
      undefined,
      "null",
      "http://evil.example",
      `https://127.0.0.1:${PORT}`,
      `http://127.0.0.1:${PORT + 1}`,
      `http://localhost:${PORT}`, // the request's Host is 127.0.0.1
    ]) {
      const res = await request(actionPath, post(origin === undefined ? {} : { origin }));
      expect(res.status, String(origin)).toBe(403);
      expect(((await res.json()) as ApiError).error).toMatch(/origin not allowed/);
    }
  });

  it("checks Origin before the route, so unknown routes and methods are refused too", async () => {
    const { request } = demoApp({ actions });
    expect((await request("/api/v0/nope", post({}))).status).toBe(403);
    expect((await request(API_ROUTES.runs, { method: "PUT" })).status).toBe(403);
  });

  it("does not require Origin on GET", async () => {
    const { request } = demoApp();
    const res = await request(API_ROUTES.runs, { headers: { origin: "http://evil.example" } });
    expect(res.status).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBeNull();
  });
});

describe("security headers", () => {
  it("are on API, static, error and SSE responses", async () => {
    const { request, api } = demoApp();
    const responses = [
      await request(API_ROUTES.runs),
      await request("/"),
      await request("/api/v0/nope"),
      await request(API_ROUTES.runs, { host: "evil.example" }),
      await request(API_ROUTES.events),
    ];
    for (const res of responses) {
      for (const [name, value] of Object.entries(SECURITY_HEADERS))
        expect(res.headers.get(name), `${res.url} ${name}`).toBe(value);
      expect(res.headers.get("strict-transport-security")).toBeNull();
    }
    api.closeStreams();
    await responses.at(-1)?.body?.cancel();
  });

  it("the CSP forbids framing and foreign scripts", () => {
    const csp = SECURITY_HEADERS["content-security-policy"] ?? "";
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).not.toMatch(/script-src[^;]*unsafe/);
    expect(SECURITY_HEADERS["x-content-type-options"]).toBe("nosniff");
  });
});
