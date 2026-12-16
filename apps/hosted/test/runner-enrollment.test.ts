import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { memoryScimStore } from "@agentrail/directory";
import { afterEach, expect, it, vi } from "vitest";
import type { LocalRunnerView } from "../src/model.ts";
import { digest } from "../src/storage.ts";
import { type Fixture, fixture } from "./fixture.ts";

type Client = ReturnType<Fixture["client"]>;
type Created = {
  runner: LocalRunnerView;
  token: string;
  setupCommand: string;
  enrollToken: string;
  enrollExpiresAt: string;
};
type Delivered = {
  status?: string;
  runner: LocalRunnerView;
  workspaceId: string;
  workspaceName: string;
  token: string;
};
type Started = {
  deviceCode: string;
  userCode: string;
  verificationUrl: string;
  expiresIn: number;
  interval: number;
};

const contexts: Fixture[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  for (const f of contexts.splice(0)) await f.close();
});
async function open(options: Parameters<typeof fixture>[0] = {}) {
  const f = await fixture(options);
  contexts.push(f);
  return f;
}
/** What the CLI sends: JSON, no Origin header, no cookies. */
function post(f: Fixture, path: string, body: unknown, headers: Record<string, string> = {}) {
  return fetch(`${f.origin}/api/hosted/runner/${path}`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
}
const heartbeat = (f: Fixture, token: string) =>
  post(f, "heartbeat", {}, { authorization: `Bearer ${token}` });
function create(c: Client, id: string, name = "laptop") {
  return c.json<Created>("POST", `/api/hosted/workspaces/${id}/runners`, { name }, 201);
}
function later(ms: number) {
  const at = Date.now() + ms;
  return vi.spyOn(Date, "now").mockImplementation(() => at);
}

it("spends a single-use enrollment token once and rotates the runner token", async () => {
  const f = await open();
  const c = f.client();
  await c.register();
  const w = await c.workspace("Acme");
  const created = await create(c, w.id);
  expect(created.enrollToken).toMatch(/^sfe_[\w-]{43}$/);
  expect(created.token).toMatch(/^sfr_[\w-]{43}$/);
  const ttl = Date.parse(created.enrollExpiresAt) - Date.now();
  expect(ttl).toBeGreaterThan(9 * 60_000);
  expect(ttl).toBeLessThanOrEqual(10 * 60_000);
  const list = JSON.stringify(await c.json("GET", `/api/hosted/workspaces/${w.id}/runners`));
  expect(list).not.toContain("sfe_");
  expect(list).not.toContain("enroll");
  const db = await readFile(join(f.dir, "catalog.sqlite"));
  expect(db.includes(created.enrollToken)).toBe(false);
  expect(db.includes(digest(created.enrollToken))).toBe(true);

  expect((await post(f, "enroll", { token: "sfe_short" })).status).toBe(401);
  const first = await post(f, "enroll", { token: created.enrollToken, name: "  build-box  " });
  expect(first.status).toBe(200);
  const delivered = (await first.json()) as Delivered;
  expect(delivered).toMatchObject({
    runner: { id: created.runner.id, name: "build-box", status: "pending" },
    workspaceId: w.id,
    workspaceName: "Acme",
  });
  expect(delivered.token).toMatch(/^sfr_[\w-]{43}$/);
  expect(delivered.token).not.toBe(created.token);
  expect((await heartbeat(f, delivered.token)).status).toBe(200);
  expect((await heartbeat(f, created.token)).status).toBe(401);
  expect((await post(f, "enroll", { token: created.enrollToken })).status).toBe(401);
  const after = await readFile(join(f.dir, "catalog.sqlite"));
  expect(after.includes(digest(created.enrollToken))).toBe(false);
  expect(after.includes(delivered.token)).toBe(false);

  const stale = await create(c, w.id, "stale");
  const clock = later(10 * 60_000 + 1);
  expect((await post(f, "enroll", { token: stale.enrollToken })).status).toBe(401);
  clock.mockRestore();
  // Refused tokens are spent too.
  expect((await post(f, "enroll", { token: stale.enrollToken })).status).toBe(401);
  expect((await heartbeat(f, stale.token)).status).toBe(200);

  const foreignHost = await f.app.fetch(
    new Request(`${f.origin}/api/hosted/runner/enroll`, {
      method: "POST",
      headers: { host: "other.test", "content-type": "application/json" },
      body: JSON.stringify({ token: (await create(c, w.id, "host")).enrollToken }),
    }),
  );
  expect(foreignHost.status).toBe(403);
});

it("rate-limits failed enrollments by client", async () => {
  const f = await open();
  const bogus = `sfe_${"A".repeat(43)}`;
  for (let i = 0; i < 10; i++) expect((await post(f, "enroll", { token: bogus })).status).toBe(401);
  expect((await post(f, "enroll", { token: bogus })).status).toBe(429);
});

it("refuses an enrollment token whose owner was deprovisioned", async () => {
  const links = new Map<string, { tenantId: string; scimId: string }>();
  const scimToken = "test-token-scim";
  const f = await open({
    scim: {
      store: memoryScimStore(),
      authenticate: (value: string) =>
        value === scimToken ? { tenantId: "one", connectionId: "idp" } : undefined,
      principalFor: (id: string) => links.get(id),
    },
  });
  const c = f.client(),
    idp = f.client();
  const email = "owner@example.test";
  const account = (await c.register(email)) as { user: { id: string } };
  const headers = { authorization: `Bearer ${scimToken}` };
  const scim = await idp.request("POST", "/api/hosted/scim/v2/Users", { userName: email }, headers);
  expect(scim.status).toBe(201);
  const { id: scimId } = (await scim.json()) as { id: string };
  links.set(account.user.id, { tenantId: "one", scimId });
  await c.json("POST", "/api/hosted/auth/login", { email, password: "test-password" });
  const w = await c.workspace();
  const created = await create(c, w.id);
  const disabled = await idp.request(
    "PUT",
    `/api/hosted/scim/v2/Users/${scimId}`,
    { userName: email, active: false },
    headers,
  );
  expect(disabled.status).toBe(200);
  expect((await post(f, "enroll", { token: created.enrollToken })).status).toBe(401);
});

it("approves a browser device login once, by role, and delivers the token once", async () => {
  const f = await open();
  const c = f.client();
  await c.register();
  const w = await c.workspace("Acme");
  const approve = `/api/hosted/workspaces/${w.id}/runners/device/approve`;
  const start = async () => {
    const res = await post(f, "device/start", { name: "ci-box", os: "linux", arch: "arm64" });
    expect(res.status).toBe(200);
    return (await res.json()) as Started;
  };
  const poll = (deviceCode: string) => post(f, "device/poll", { deviceCode });

  const login = await start();
  expect(login.deviceCode).toMatch(/^sfd_[\w-]{43}$/);
  expect(login.userCode).toMatch(/^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$/);
  expect(login).toMatchObject({
    verificationUrl: `${f.origin}/runner/approve?code=${login.userCode}`,
    expiresIn: 600,
    interval: 2,
  });
  const db = await readFile(join(f.dir, "catalog.sqlite"));
  expect(db.includes(login.deviceCode)).toBe(false);
  expect(db.includes(login.userCode)).toBe(false);
  expect(db.includes(login.userCode.replace("-", ""))).toBe(false);
  const pending = await poll(login.deviceCode);
  expect(pending.status).toBe(202);
  expect(await pending.json()).toEqual({ status: "pending" });
  expect((await poll(`sfd_${"B".repeat(43)}`)).status).toBe(404);

  const member = async (role: string) => {
    const other = f.client(),
      email = `${role}@example.test`;
    await other.register(email);
    await c.json("POST", `/api/hosted/workspaces/${w.id}/members`, { email, role }, 201);
    return other;
  };
  for (const role of ["viewer", "reviewer"])
    await (await member(role)).json("POST", approve, { userCode: login.userCode }, 403);
  const maintainer = await member("maintainer");
  expect(
    (await c.request("POST", approve, { userCode: login.userCode }, { origin: "https://x.test" }))
      .status,
  ).toBe(403);
  await c.json("POST", approve, { userCode: "ZZZZ-ZZZZ" }, 404);
  await c.json("POST", approve, { userCode: "not a code" }, 400);
  expect((await poll(login.deviceCode)).status).toBe(202);

  const approved = await maintainer.json<{ runner: LocalRunnerView }>("POST", approve, {
    userCode: login.userCode.toLowerCase().replace("-", " "),
  });
  expect(approved.runner).toMatchObject({
    name: "ci-box",
    status: "pending",
    capabilities: { os: "linux", arch: "arm64" },
  });
  expect(JSON.stringify(approved)).not.toContain("sfr_");
  await c.json("POST", approve, { userCode: login.userCode }, 404);

  const done = await poll(login.deviceCode);
  expect(done.status).toBe(200);
  const delivered = (await done.json()) as Delivered;
  expect(delivered).toMatchObject({
    status: "approved",
    runner: { id: approved.runner.id, name: "ci-box" },
    workspaceId: w.id,
    workspaceName: "Acme",
  });
  expect(delivered.token).toMatch(/^sfr_[\w-]{43}$/);
  expect((await heartbeat(f, delivered.token)).status).toBe(200);
  expect([404, 410]).toContain((await poll(login.deviceCode)).status);
  const stored = await readFile(join(f.dir, "catalog.sqlite"));
  expect(stored.includes(delivered.token)).toBe(false);

  const second = await start();
  const byOwner = await c.json<{ runner: LocalRunnerView }>("POST", approve, {
    userCode: second.userCode,
    name: "renamed",
  });
  expect(byOwner.runner.name).toBe("renamed");
  const secondToken = ((await (await poll(second.deviceCode)).json()) as Delivered).token;
  expect((await heartbeat(f, secondToken)).status).toBe(200);
});

it("expires device logins and drops runners that were approved but never collected", async () => {
  const f = await open();
  const c = f.client();
  await c.register();
  const w = await c.workspace();
  const path = `/api/hosted/workspaces/${w.id}/runners`;
  const start = async () =>
    (await (await post(f, "device/start", {})).json()) as Started & { deviceCode: string };
  const idle = await start();
  const abandoned = await start();
  await c.json("POST", `${path}/device/approve`, { userCode: abandoned.userCode });
  expect((await c.json<{ runners: unknown[] }>("GET", path)).runners).toHaveLength(1);
  const clock = later(600_001);
  expect((await post(f, "device/poll", { deviceCode: idle.deviceCode })).status).toBe(410);
  await c.json("POST", `${path}/device/approve`, { userCode: idle.userCode }, 404);
  clock.mockRestore();
  expect((await c.json<{ runners: unknown[] }>("GET", path)).runners).toHaveLength(0);
  expect((await post(f, "device/poll", { deviceCode: abandoned.deviceCode })).status).toBe(404);
});

it("rate-limits device login starts by client", async () => {
  const f = await open();
  for (let i = 0; i < 10; i++) expect((await post(f, "device/start", {})).status).toBe(200);
  expect((await post(f, "device/start", {})).status).toBe(429);
});

it("lets a runner revoke itself", async () => {
  const f = await open();
  const c = f.client();
  await c.register();
  const w = await c.workspace();
  const { token } = await create(c, w.id);
  const other = await create(c, w.id, "other");
  const auth = { authorization: `Bearer ${token}` };
  expect((await post(f, "logout", {})).status).toBe(401);
  expect((await heartbeat(f, token)).status).toBe(200);
  const out = await post(f, "logout", {}, auth);
  expect(out.status).toBe(200);
  expect(await out.json()).toEqual({ ok: true });
  expect((await heartbeat(f, token)).status).toBe(401);
  expect((await post(f, "logout", {}, auth)).status).toBe(401);
  expect((await heartbeat(f, other.token)).status).toBe(200);
  const { runners } = await c.json<{ runners: LocalRunnerView[] }>(
    "GET",
    `/api/hosted/workspaces/${w.id}/runners`,
  );
  expect(runners.map((r) => r.name)).toEqual(["other"]);
});

it("rate-limits failed device approvals per client and user", async () => {
  const f = await open();
  const c = f.client();
  await c.register();
  const w = await c.workspace("Acme");
  const approve = `/api/hosted/workspaces/${w.id}/runners/device/approve`;
  const started = (await (await post(f, "device/start", {})).json()) as Started;

  const other = f.client();
  await other.register("other@example.test");
  await c.json(
    "POST",
    `/api/hosted/workspaces/${w.id}/members`,
    { email: "other@example.test", role: "maintainer" },
    201,
  );

  const cookieOf = (client: ReturnType<Fixture["client"]>) =>
    [...client.jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const attempt = (client: ReturnType<Fixture["client"]>, userCode: string, ip: string) =>
    f.app.fetch(
      new Request(f.origin + approve, {
        method: "POST",
        headers: {
          origin: f.origin,
          "content-type": "application/json",
          cookie: cookieOf(client),
        },
        body: JSON.stringify({ userCode }),
      }),
      { incoming: { socket: { remoteAddress: ip } } },
    );

  // 10 failed guesses from the same user/IP trigger a 429 throttle.
  for (let i = 0; i < 10; i++)
    expect((await attempt(c, "ZZZZ-ZZZZ", "198.51.100.20")).status).toBe(404);
  expect((await attempt(c, started.userCode, "198.51.100.20")).status).toBe(429);
  // Switching IP does not bypass the user throttle.
  expect((await attempt(c, started.userCode, "198.51.100.21")).status).toBe(429);
  // Another user sharing the throttled IP is also blocked.
  expect((await attempt(other, started.userCode, "198.51.100.20")).status).toBe(429);
  // Another maintainer from a fresh IP can still approve the genuine code.
  expect((await attempt(other, started.userCode, "198.51.100.22")).status).toBe(200);
});
