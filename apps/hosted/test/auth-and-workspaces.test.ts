import type { RunDetailResponse } from "@agentrail/contracts";
import { HSTS_HEADER } from "@agentrail/server";
import { afterEach, beforeEach, expect, it } from "vitest";
import { createHostedApp } from "../src/index.ts";
import { dummyPasswordHash, matchesPassword, passwordHash, security } from "../src/security.ts";
import { type Fixture, fixture, model, repo } from "./fixture.ts";

let f: Fixture;
beforeEach(async () => {
  f = await fixture();
});
afterEach(async () => {
  await f.close();
});
it("requires a signed session and same-origin writes, and revokes sessions at logout", async () => {
  const c = f.client(),
    base = "/api/hosted/auth/",
    params = { email: "owner@example.test", name: "Owner", password: "test-password" };
  expect((await c.json<{ user: unknown }>("GET", "/api/hosted/session")).user).toBeNull();
  expect((await c.request("GET", "/healthz")).status).toBe(200);
  expect((await c.json<{ components: unknown }>("GET", "/status")).components).toBeDefined();
  expect(
    (await c.request("POST", `${base}register`, params, { origin: "https://outside.example" }))
      .status,
  ).toBe(403);
  await c.json("POST", `${base}register`, { ...params, password: "short" }, 400);
  await c.register();
  await c.json("POST", `${base}register`, params, 409);
  expect((await c.json<{ code: string }>("GET", "/api/v0/runs", undefined, 409)).code).toBe(
    "no_workspace",
  );
  const w = await c.workspace();
  const token = c.jar.get("sf_hosted_session")!;
  await c.json("POST", `${base}logout`, {});
  c.jar.set("sf_hosted_session", token);
  await c.json("GET", "/api/v0/runs", undefined, 401);
  await c.json("POST", `${base}login`, { ...params, password: "incorrect" }, 401);
  const r = await c.request("POST", `${base}login`, params);
  expect(r.headers.getSetCookie()[0]).toContain("HttpOnly");
  expect(r.headers.get("cache-control")).toBe("no-store");
  expect(
    ((await r.json()) as { session: { activeWorkspace: { id: string } } }).session.activeWorkspace
      .id,
  ).toBe(w.id);
  c.jar.set("sf_hosted_session", `${c.jar.get("sf_hosted_session")!}x`);
  expect((await c.json<{ user: unknown }>("GET", "/api/hosted/session")).user).toBeNull();
});
it("throttles repeated web login failures and answers unknown accounts identically", async () => {
  const c = f.client(),
    base = "/api/hosted/auth/";
  await c.register("victim@example.test");
  // Unknown account: same 401 as a wrong password (dummy-hash verification),
  // never a 500 or a distinguishable response.
  expect(
    (
      await c.request("POST", `${base}login`, {
        email: "ghost@example.test",
        password: "incorrect",
      })
    ).status,
  ).toBe(401);
  expect(
    (
      await c.request("POST", `${base}login`, {
        email: "victim@example.test",
        password: "incorrect",
      })
    ).status,
  ).toBe(401);
  // Repeated failures from one client are throttled with 429.
  const statuses: number[] = [];
  for (let i = 0; i < 12; i++) {
    statuses.push(
      (
        await c.request("POST", `${base}login`, {
          email: "victim@example.test",
          password: "incorrect",
        })
      ).status,
    );
  }
  expect(statuses.slice(0, 6)).toEqual(Array(6).fill(401));
  expect(statuses).toContain(429);
  expect(statuses.at(-1)).toBe(429);
});
it("rotates the presented session on login", async () => {
  const c = f.client(),
    base = "/api/hosted/auth/",
    params = { email: "owner@example.test", name: "Owner", password: "test-password" };
  await c.register();
  const first = c.jar.get("sf_hosted_session")!;
  await c.json("POST", `${base}login`, params);
  const second = c.jar.get("sf_hosted_session")!;
  expect(second).not.toBe(first);
  c.jar.set("sf_hosted_session", first);
  expect((await c.json<{ user: unknown }>("GET", "/api/hosted/session")).user).toBeNull();
  c.jar.set("sf_hosted_session", second);
  expect((await c.json<{ user: unknown }>("GET", "/api/hosted/session")).user).not.toBeNull();
});
it("password verification rejects malformed stored hashes instead of throwing", () => {
  const real = passwordHash("correct horse battery staple");
  expect(matchesPassword("correct horse battery staple", real)).toBe(true);
  expect(matchesPassword("wrong", real)).toBe(false);
  expect(matchesPassword("correct horse battery staple", dummyPasswordHash)).toBe(false);
  for (const malformed of [
    "",
    "nodot",
    "abc.def",
    "abc.",
    ".def",
    `${"0".repeat(32)}.${"0".repeat(10)}`,
    `${"0".repeat(32)}.${"g".repeat(128)}`,
    `${"0".repeat(32)}.${"0".repeat(127)}g`,
  ]) {
    expect(matchesPassword("anything", malformed)).toBe(false);
  }
});
it("isolates workspaces and enforces member roles", async () => {
  const a = f.client(),
    b = f.client();
  await a.register();
  const w = await a.workspace(),
    root = `/api/hosted/workspaces/${w.id}`;
  await b.register("viewer@example.test");
  await b.workspace("B");
  for (const route of ["/members", "/model-keys", "/repos"])
    await b.json("GET", root + route, undefined, 404);
  await b.json("POST", `${root}/select`, {}, 404);
  b.jar.set("sf_hosted_workspace", a.jar.get("sf_hosted_workspace")!);
  await b.json("GET", "/api/v0/runs", undefined, 409);
  await a.json("POST", `${root}/members`, { email: "viewer@example.test", role: "viewer" }, 201);
  await b.json("POST", `${root}/select`, {});
  expect((await b.json<{ members: unknown[] }>("GET", `${root}/members`)).members.length).toBe(2);
  await b.json("PUT", `${root}/model-keys`, {}, 403);
  await b.json("POST", `${root}/repos`, {}, 403);
  await b.json("POST", `${root}/members`, { email: "z@example.test", role: "owner" }, 403);
  await b.json("POST", "/api/v0/work-items", { title: "Task" }, 403);
  await a.json("POST", `${root}/members`, { email: "invited@example.test", role: "reviewer" }, 201);
  const candidate = f.client();
  await candidate.register("invited@example.test");
  await candidate.json("POST", `${root}/select`, {}, 404);
  await a.json("POST", `${root}/members`, { email: "invited@example.test", role: "reviewer" }, 201);
  expect(
    (await candidate.json<{ workspace: { role: string } }>("POST", `${root}/select`, {})).workspace
      .role,
  ).toBe("reviewer");
});

it("uses Render's public origin and trusts internal hosts only for the probe", async () => {
  const req = (path: string, method: string, headers: Record<string, string>, data?: unknown) =>
    f.app.fetch(
      new Request(`http://127.0.0.1${path}`, {
        method,
        headers,
        ...(data !== undefined && { body: JSON.stringify(data) }),
      }),
    );
  for (const host of [
    "10.10.20.5:7347",
    "100.64.1.20:7347",
    "software-factory-hosted:7347",
    "untrusted.example",
  ]) {
    expect((await req("/healthz", "GET", { host })).status).toBe(200);
    expect((await req("/healthz", "POST", { host })).status).toBe(403);
    expect((await req("/status", "GET", { host })).status).toBe(403);
    expect((await req("/api/hosted/session", "GET", { host })).status).toBe(403);
  }
  const prior = process.env.TRUST_PROXY;
  try {
    process.env.TRUST_PROXY = "1";
    const r = await req(
      "/api/hosted/auth/register",
      "POST",
      { host: "localhost:7347", origin: "https://localhost:7347", "x-forwarded-proto": "https" },
      { email: "proxy@example.test", name: "Render", password: "test-password" },
    );
    expect(r.status).toBe(201);
    expect(r.headers.getSetCookie()[0]).toContain("Secure");
    expect(r.headers.get("strict-transport-security")).toBe(HSTS_HEADER);
  } finally {
    if (prior === undefined) delete process.env.TRUST_PROXY;
    else process.env.TRUST_PROXY = prior;
  }
});

it("emits HSTS only on HTTPS responses and forces Secure cookies in production", async () => {
  const plain = await f.client().request("GET", "/healthz", undefined, {
    "x-forwarded-proto": "https",
  });
  expect(plain.headers.get("strict-transport-security")).toBeNull();

  const directHttps = await f.app.fetch(
    new Request("https://127.0.0.1/api/hosted/session", { headers: { host: "127.0.0.1" } }),
  );
  expect(directHttps.headers.get("strict-transport-security")).toBe(HSTS_HEADER);

  const oldNodeEnv = process.env.NODE_ENV;
  const oldSecret = process.env.HOSTED_SESSION_SECRET;
  const oldOrigin = process.env.HOSTED_PUBLIC_ORIGIN;
  const oldKms = process.env.HOSTED_KMS_MASTER_KEY;
  try {
    process.env.NODE_ENV = "production";
    process.env.HOSTED_SESSION_SECRET = "test-production-session-secret";
    const prodGuard = security();
    expect(prodGuard.cookie("sf_hosted_session", "tok_1", "http://127.0.0.1:7347")).toContain(
      "; Secure",
    );
    expect(prodGuard.cookie("sf_hosted_session", "", "http://127.0.0.1:7347")).toContain(
      "; Secure",
    );

    const prodReg = await f.client().request("POST", "/api/hosted/auth/register", {
      email: "prod-cookie@example.test",
      name: "Prod",
      password: "test-password",
    });
    expect(prodReg.status).toBe(201);
    const cookies = prodReg.headers.getSetCookie();
    expect(cookies.length).toBeGreaterThan(0);
    expect(cookies.every((c) => c.includes("; Secure"))).toBe(true);

    process.env.HOSTED_PUBLIC_ORIGIN = "https://factory.example.test";
    process.env.HOSTED_KMS_MASTER_KEY = "a".repeat(64);
    const configured = await fixture();
    try {
      const res = await configured.app.fetch(
        new Request("http://127.0.0.1/api/hosted/session", {
          headers: { host: "factory.example.test" },
        }),
      );
      expect(res.status).toBe(200);
      expect(res.headers.get("strict-transport-security")).toBe(HSTS_HEADER);
      const rejected = await configured.app.fetch(
        new Request("http://127.0.0.1/api/hosted/session", {
          headers: { host: "wrong.example.test" },
        }),
      );
      expect(rejected.status).toBe(403);
      expect(rejected.headers.get("strict-transport-security")).toBe(HSTS_HEADER);
    } finally {
      await configured.close();
    }
  } finally {
    for (const [key, value] of Object.entries({
      NODE_ENV: oldNodeEnv,
      HOSTED_SESSION_SECRET: oldSecret,
      HOSTED_PUBLIC_ORIGIN: oldOrigin,
      HOSTED_KMS_MASTER_KEY: oldKms,
    })) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

it("honors explicit SQLite selection and requires restricted Postgres URLs", async () => {
  const oldMode = process.env.HOSTED_STORAGE,
    oldDb = process.env.DATABASE_URL,
    oldApp = process.env.HOSTED_DATABASE_URL;
  try {
    process.env.HOSTED_STORAGE = "sqlite";
    process.env.DATABASE_URL = "postgres://invalid.example.test/db";
    const sqlite = await fixture();
    try {
      expect(
        (await sqlite.client().json<{ storageMode: string }>("GET", "/healthz")).storageMode,
      ).toBe("sqlite");
    } finally {
      await sqlite.close();
    }
    process.env.HOSTED_STORAGE = "postgres";
    delete process.env.HOSTED_DATABASE_URL;
    await expect(createHostedApp({ dataDir: f.dir })).rejects.toThrow("HOSTED_DATABASE_URL");
  } finally {
    for (const [key, value] of Object.entries({
      HOSTED_STORAGE: oldMode,
      DATABASE_URL: oldDb,
      HOSTED_DATABASE_URL: oldApp,
    })) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

it("withholds restricted transcripts and blobs from viewers in hosted forwarding", async () => {
  const owner = f.client(),
    viewer = f.client();
  await owner.register();
  const w = await owner.workspace(),
    root = `/api/hosted/workspaces/${w.id}`;
  await viewer.register("v@example.test");
  await owner.json("POST", `${root}/members`, { email: "v@example.test", role: "viewer" }, 201);
  await viewer.json("POST", `${root}/select`, {});
  await owner.json("PUT", `${root}/model-keys`, model);
  await owner.json("POST", `${root}/repos`, repo, 201);
  const { runId } = await owner.json<{ runId: string }>(
    "POST",
    "/api/v0/work-items",
    { title: "Check restricted content", workflow: "dev.issue-to-pr", repo: repo.fullName },
    202,
  );
  let ownerDetail: RunDetailResponse | undefined;
  for (let i = 0; i < 150; i++) {
    const r = await owner.json<RunDetailResponse>("GET", `/api/v0/runs/${runId}`);
    if (r.run.status === "awaiting_approval") {
      ownerDetail = r;
      break;
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  expect(ownerDetail).toBeDefined();
  const transcriptHash = ownerDetail!.transcripts?.[0]?.hash;
  expect(transcriptHash).toBeTruthy();
  expect((await owner.request("GET", `/api/v0/blobs/${transcriptHash}`)).status).toBe(200);
  const viewerDetail = await viewer.json<RunDetailResponse>("GET", `/api/v0/runs/${runId}`);
  expect(viewerDetail.transcripts ?? []).toEqual([]);
  expect((await viewer.request("GET", `/api/v0/blobs/${transcriptHash}`)).status).toBe(404);
});
