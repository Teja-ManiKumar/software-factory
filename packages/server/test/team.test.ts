// Synthetic directory and catalog events follow ADR-0015 and schemas/v1beta1/user.schema.json.
// Tailnet replies are the factory-net WhoIs wire goldens, shared with the sync authenticator.

import { mkdir, mkdtemp, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { createServer } from "node:net";
import { join } from "node:path";
import {
  API_ROUTES,
  type FactoryEvent,
  type Role,
  type RunActionRequest,
  TEAM_API_ROUTES,
} from "@agentrail/contracts";
import { type DirectorySnapshot, identityPrincipal } from "@agentrail/directory";
import { isWhoIs, REMOTE_ADDR_HEADER, type WhoIs } from "@agentrail/net";
import { replicaReads } from "@agentrail/sync";
import type { Coordinator } from "@agentrail/workflow";
import { hashBytes } from "@agentrail/workflow";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createApp,
  eventDisclosure,
  HEAD_HEADER,
  HSTS_HEADER,
  memorySource,
  OWNER_SNAPSHOT_ROUTE,
  startServer,
  type TeamOptions,
  toEvents,
} from "../src/index.ts";
import { ownerListener } from "../src/listeners.ts";
import { serveBun } from "../src/serve-bun.ts";
import { serveNode } from "../src/serve-node.ts";
import { loginSessions } from "../src/team.ts";
import { demoEvents, ORIGIN, OWNER, PORT, readFrames } from "./helpers.ts";

const host = "factory.test";
const addr = "100.64.0.1:1234";
const owner = "sam.owner";
const alice = "alice.viewer";
const identity = { kind: "tailnet", id: "2", login: "alice" } as const;
function directory(role: Role = "viewer"): DirectorySnapshot {
  return {
    owner,
    users: [
      { id: owner, status: "active", roles: ["admin"], identities: [] },
      { id: alice, status: "active", roles: [role], identities: [identity] },
    ],
    bindings: [],
    groups: [],
  };
}
async function whois(kind: "user" | "tagged"): Promise<WhoIs> {
  const value: unknown = JSON.parse(
    await readFile(
      new URL(`../../../go/factory-net/internal/api/testdata/whois-${kind}.json`, import.meta.url),
      "utf8",
    ),
  );
  if (!isWhoIs(value)) throw new Error("invalid WhoIs golden");
  return value;
}
function wire(path: string, method = "GET", body?: unknown, tail = true) {
  const origin = tail ? `https://${host}` : ORIGIN;
  return new Request(origin + path, {
    method,
    headers: {
      host: new URL(origin).host,
      origin,
      [REMOTE_ADDR_HEADER]: addr,
      "content-type": "application/json",
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}
const cleanup: (() => Promise<void>)[] = [];
afterEach(async () => {
  while (cleanup.length) await cleanup.pop()?.();
});
async function setup() {
  let who = await whois("user");
  let snapshot: DirectorySnapshot | null = directory();
  let socket = "";
  const tailnet: NonNullable<TeamOptions["tailnet"]> = {
    stateDir: "/tmp",
    hosts: [host],
    port: 443,
    tls: "tailnet-cert",
    net: {
      whois: vi.fn(async (requested: string) => {
        expect(requested).toBe(addr);
        return { ok: true as const, value: who };
      }),
      expose: async (req) => {
        socket = req.target.slice("unix:".length);
        return { ok: true, value: { ...req, tls: "tailnet-cert" } };
      },
      unexpose: async () => ({ ok: true, value: undefined }),
    },
  };
  const team: TeamOptions = {
    node: "factory",
    directory: () => snapshot,
    tailnet,
    changeDirectory: vi.fn(async () => ({ ok: true as const })),
  };
  const coordinator = {
    act: vi.fn<Coordinator["act"]>(async () => ({ ok: true, value: undefined })),
    estimate: vi.fn<Coordinator["estimate"]>(),
    submitWorkItem: vi.fn<Coordinator["submitWorkItem"]>(),
  };
  const source = memorySource(demoEvents());
  const options = { source, version: "test", me: OWNER, team, coordinator };
  const app = createApp({ ...options, port: () => PORT });
  cleanup.push(async () => app.closeStreams());
  return {
    app,
    options,
    tailnet,
    team,
    source,
    coordinator,
    socket: () => socket,
    role: (r: Role) => {
      snapshot = directory(r);
    },
    snapshot: (s: DirectorySnapshot | null) => {
      snapshot = s;
    },
    tagged: async () => {
      who = await whois("tagged");
    },
    peer: (path: string, method = "GET", body?: unknown) =>
      app.fetchOn("tailnet")(wire(path, method, body)),
  };
}
function unix(
  socketPath: string,
  path: string,
  method = "GET",
  headers: Record<string, string> = {},
) {
  return new Promise<{ status: number; body: string; cookie: string }>((resolve, reject) => {
    const req = request(
      {
        socketPath,
        path,
        method,
        headers: { host: "localhost", origin: "http://localhost", ...headers },
      },
      (res) => {
        let body = "";
        res
          .setEncoding("utf8")
          .on("data", (part) => {
            body += part;
          })
          .on("end", () =>
            resolve({
              status: res.statusCode ?? 0,
              body,
              cookie: res.headers["set-cookie"]?.[0] ?? "",
            }),
          )
          .on("error", reject);
      },
    );
    req.once("error", reject);
    req.end();
  });
}

describe("team transports", () => {
  it("can restart on a stale socket and preserves another live listener", async () => {
    const dir = await mkdtemp("/tmp/sf21-");
    cleanup.push(() => rm(dir, { recursive: true, force: true }));
    const socket = join(dir, "owner.sock");
    const original = join(dir, "original.sock");
    const stale = createServer();
    await new Promise<void>((resolve, reject) => {
      stale.once("error", reject);
      stale.listen(original, resolve);
    });
    // Keep a socket inode after closing its listener, as after an unclean stop.
    await rename(original, socket);
    await new Promise<void>((resolve) => stale.close(() => resolve()));
    const handle = () => new Response("owner");
    const listening = await ownerListener(socket, handle);
    cleanup.push(() => listening.close());
    await expect(ownerListener(socket, handle)).rejects.toThrow();
    expect((await unix(socket, "/")).body).toBe("owner");
  });
  it("accepts owner credentials on a private socket; loopback cannot assert a peer or mint a code", async () => {
    const h = await setup();
    const dir = await mkdtemp("/tmp/sf21-");
    cleanup.push(() => rm(dir, { recursive: true, force: true }));
    const socket = join(dir, "owner.sock");
    let now = 1_800_000_000_000;
    const server = await startServer({
      ...h.options,
      team: { ...h.team, now: () => now, tailnet: { ...h.tailnet, stateDir: dir } },
      ownerSocket: socket,
      port: 0,
      serve: process.versions.bun ? serveBun : serveNode,
    });
    cleanup.push(() => server.close());
    expect((await stat(socket)).mode & 0o777).toBe(0o600);
    expect((await stat(h.socket())).mode & 0o777).toBe(0o600);
    const remote = await unix(h.socket(), API_ROUTES.me, "GET", {
      host,
      [REMOTE_ADDR_HEADER]: addr,
    });
    expect(JSON.parse(remote.body)).toMatchObject({ id: alice, identity, via: "tailnet" });
    expect((await unix(h.socket(), API_ROUTES.me)).status).toBe(403);
    expect(JSON.parse((await unix(socket, API_ROUTES.me)).body)).toMatchObject({
      id: owner,
      via: "owner_socket",
    });
    const forged = await fetch(server.url + API_ROUTES.me, {
      headers: { [REMOTE_ADDR_HEADER]: addr },
    });
    expect(forged.status).toBe(401);
    expect(
      (
        await fetch(server.url + TEAM_API_ROUTES.loginCode, {
          method: "POST",
          headers: { origin: server.url },
        })
      ).status,
    ).toBe(403);
    async function code() {
      const response = await unix(socket, TEAM_API_ROUTES.loginCode, "POST");
      expect(response.status).toBe(200);
      return JSON.parse(response.body) as { code: string; url: string; expiresAt: string };
    }
    const issued = await code();
    expect(Buffer.from(issued.code, "base64url").length >= 16).toBe(true);
    expect(Date.parse(issued.expiresAt) - now).toBe(120000);
    const exchanges = await Promise.all(
      [0, 1].map(() => fetch(issued.url, { redirect: "manual" })),
    );
    expect(exchanges.map((r) => r.status).sort()).toEqual([303, 401]);
    const exchange = exchanges.find((r) => r.status === 303);
    const cookie = exchange?.headers.get("set-cookie") ?? "";
    expect(
      cookie.includes("HttpOnly") &&
        cookie.includes("SameSite=Strict") &&
        !cookie.includes("Secure"),
    ).toBe(true);
    const headers = { cookie: cookie.split(";")[0] ?? "" };
    expect(await (await fetch(server.url + API_ROUTES.me, { headers })).json()).toMatchObject({
      via: "owner_session",
      id: owner,
    });
    const stale = await code();
    now += 120000;
    expect((await fetch(stale.url, { redirect: "manual" })).status).toBe(401);
    // A login code opens a session only in the host's browser, never over the tailnet.
    const remoteCode = await code();
    const tailnetLogin = await unix(
      h.socket(),
      `${TEAM_API_ROUTES.login}?code=${remoteCode.code}`,
      "GET",
      { host },
    );
    expect(tailnetLogin.status).toBe(404);
    expect(tailnetLogin.cookie).toBe("");
    expect((await fetch(server.url + OWNER_SNAPSHOT_ROUTE, { headers })).status).toBe(404);
    await server.close();
    await expect(stat(socket)).rejects.toThrow();
  });

  it("uses stable WhoIs subjects, public/full users and the current permission table", async () => {
    const h = await setup();
    const users = () => h.peer(TEAM_API_ROUTES.users);
    expect(await (await users()).json()).toMatchObject({
      view: "public",
      users: [{ id: owner }, { id: alice }],
    });
    expect((await (await users()).text()).includes("identities")).toBe(false);
    expect((await h.peer(TEAM_API_ROUTES.nodes)).status).toBe(403);
    const me = await (await h.peer(API_ROUTES.me)).json();
    expect(me).toMatchObject({
      via: "tailnet",
      id: alice,
      roles: ["viewer"],
      can: ["read"],
      identity,
    });
    h.role("maintainer");
    expect(await (await users()).json()).toMatchObject({
      view: "full",
      users: [{ id: owner }, { identities: [identity] }],
    });
    expect((await h.peer(TEAM_API_ROUTES.nodes)).status).toBe(200);
    await h.tagged();
    expect(await (await h.peer(API_ROUTES.me)).json()).toMatchObject({ code: "not_a_person" });
    expect((await h.peer(API_ROUTES.health)).status).toBe(200);
  });

  it("checks each mutation and passes only server-proved identity into the decision", async () => {
    const h = await setup();
    const path = API_ROUTES.runActions.replace(":id", "r_demo913");
    const action = (a: RunActionRequest) => h.peer(path, "POST", a);
    for (const path of [API_ROUTES.workItems, API_ROUTES.estimate, TEAM_API_ROUTES.users])
      expect((await h.peer(path, "POST", {})).status).toBe(403);
    h.role("requester");
    expect(
      await (await action({ kind: "guide", message: "inspect the log" })).json(),
    ).toMatchObject({ code: "not_own_run" });
    const decide = {
      kind: "decide",
      approvalId: "approval",
      decision: "approve",
      bindsTo: [{ name: "change", hash: `sha256:${"a".repeat(64)}` }],
    } as const;
    expect(await (await h.peer(path, "POST", decide)).json()).toMatchObject({
      code: "role_required",
      needs: ["approver"],
    });
    h.role("approver");
    expect((await h.peer(path, "POST", decide)).status).toBe(202);
    expect(h.coordinator.act.mock.calls[0]?.slice(2)).toEqual([
      { kind: "user", id: alice },
      expect.any(String),
      { channel: "web", authenticatedBy: identity },
    ]);
    expect(
      (await h.peer(path, "POST", { ...decide, authenticatedBy: { kind: "owner_socket" } })).status,
    ).toBe(400);
    expect((await action({ kind: "rerun_gate" })).status).toBe(403);
    h.role("maintainer");
    expect((await action({ kind: "rerun_gate" })).status).toBe(202);
    h.role("admin");
    const cmd = { kind: "set_roles", id: alice, roles: ["viewer"] };
    expect((await h.peer(TEAM_API_ROUTES.users, "POST", cmd)).status).toBe(202);
    expect(h.team.changeDirectory).toHaveBeenCalledWith(
      { ...cmd, authenticatedBy: identity },
      { kind: "user", id: alice },
      expect.any(String),
    );
    expect((await h.peer(TEAM_API_ROUTES.users, "POST", { ...cmd, roles: ["bogus"] })).status).toBe(
      400,
    );
  });

  it("bootstraps a solo coordinator only on the owner socket", async () => {
    const h = await setup();
    h.snapshot(null);
    const cmd = { kind: "initialize", id: owner, github: { kind: "github", login: "sam", id: 42 } };
    const init = () => wire(TEAM_API_ROUTES.users, "POST", cmd, false);
    expect((await h.app.fetch(init())).status).toBe(403);
    expect((await h.peer(TEAM_API_ROUTES.users, "POST", cmd)).status).toBe(403);
    expect(
      (
        await h.app.fetchOn("owner_socket")(
          wire(
            TEAM_API_ROUTES.users,
            "POST",
            { kind: "set_roles", id: owner, roles: ["admin"] },
            false,
          ),
        )
      ).status,
    ).toBe(404);
    expect(
      (await h.app.fetchOn("owner_socket")(wire(TEAM_API_ROUTES.loginCode, "POST", {}, false)))
        .status,
    ).toBe(404);
    expect((await h.app.fetchOn("owner_socket")(init())).status).toBe(202);
    expect(h.team.changeDirectory).toHaveBeenCalledWith(
      { ...cmd, authenticatedBy: { kind: "owner_socket" } },
      { kind: "user", id: owner },
      expect.any(String),
    );
    h.snapshot(directory());
    const duplicate = await h.app.fetchOn("owner_socket")(init());
    expect(duplicate.status).toBe(409);
    expect(await duplicate.json()).toMatchObject({ code: "duplicate", ok: false });
    // Team mode: loopback proves nothing, so it is unauthenticated.
    expect((await h.app.fetch(init())).status).toBe(401);
    expect(h.team.changeDirectory).toHaveBeenCalledTimes(1);
  });

  it("serves a read replica only to its own owner, through baseline and login", async () => {
    const h = await setup();
    let complete = false;
    const reads = replicaReads({
      node: "laptop",
      status: () => ({ state: "copying", coordinator: "factory" }),
      log: {
        baseline: async () => complete,
        authority: async () => ({ state: "replica" }),
      },
      disclosure: eventDisclosure,
    });
    const team: TeamOptions = {
      node: "laptop",
      directory: () => directory(),
      replica: { reads, owner: { kind: "user", id: alice }, blobs: { get: async () => null } },
    };
    const app = createApp({ ...h.options, team, port: () => PORT });
    const get = (path: string, method = "GET") =>
      app.fetchOn("owner_socket")(wire(path, method, undefined, false));
    expect((await app.fetch(wire(API_ROUTES.health, "GET", undefined, false))).status).toBe(401);
    expect(await (await get(API_ROUTES.health)).json()).toMatchObject({
      node: { baseline: "copying", role: "replica" },
    });
    expect(await (await get(API_ROUTES.me)).json()).toMatchObject({
      code: "replica_syncing",
      coordinator: { node: "factory" },
    });
    complete = true;
    expect(await (await get(API_ROUTES.me)).json()).toMatchObject({
      via: "owner_socket",
      id: alice,
      roles: ["viewer"],
    });
    expect(await (await get(API_ROUTES.workItems, "POST")).json()).toMatchObject({
      code: "read_only_replica",
    });
    for (const path of [API_ROUTES.nodeTokens, API_ROUTES.nodeForget.replace(":id", "node-1")]) {
      const denied = await get(path, "POST");
      expect(denied.status).toBe(403);
      expect(await denied.json()).toMatchObject({ code: "read_only_replica" });
    }
    const { url } = (await (await get(TEAM_API_ROUTES.loginCode, "POST")).json()) as {
      url: string;
    };
    const ex = await app.fetch(
      wire(new URL(url).pathname + new URL(url).search, "GET", undefined, false),
    );
    const req = wire(API_ROUTES.me, "GET", undefined, false);
    req.headers.set("cookie", ex.headers.get("set-cookie")?.split(";")[0] ?? "");
    expect(await (await app.fetch(req)).json()).toMatchObject({ via: "owner_session", id: alice });
  });
});

describe("event disclosure", () => {
  for (const stream of [API_ROUTES.events, API_ROUTES.runEvents.replace(":id", "r_demo913")]) {
    it(`re-evaluates every row for an open ${stream} stream and closes on loss of read`, async () => {
      const h = await setup();
      h.role("maintainer");
      const head = await h.source.head();
      const response = await h.peer(`${stream}?lastEventId=${head}`);
      if (!response.body) throw new Error("missing SSE stream");
      const user = directory().users[1];
      const payloads = {
        "team_policy.set": {
          version: 1,
          digest: `sha256:${"1".repeat(64)}`,
          policy: { apiVersion: "factory/v1beta1", kind: "TeamPolicy", spec: {} },
        },
        "directory.identity_bound": {
          id: "alice.chen",
          identity: {
            kind: "saml",
            connectionId: "sso",
            issuer: "test-idp",
            spEntityId: "factory",
            subject: { kind: "nameId", format: "persistent", value: "subject-2" },
          },
          provedBy: "saml",
        },
        "directory.identity_unbound": {
          id: "alice.chen",
          identity: { kind: "gitlab", origin: "https://gitlab.example", userId: "123" },
        },
        "directory.users_merged": {
          from: "carol.dev",
          into: "alice.chen",
          identity: {
            kind: "oidc",
            connectionId: "corp",
            issuer: "https://idp.example",
            sub: "subject-1",
          },
        },
        "directory.sso_provisioned": {
          id: "carol.dev",
          identity: {
            kind: "oidc",
            connectionId: "corp",
            issuer: "https://idp.example",
            sub: "subject-1",
          },
        },
        "directory.org_materialized": {
          tenantId: "tenant",
          orgId: "org",
          teamId: "team",
          projects: ["compiler"],
          revision: 1,
          journalRef: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          grants: [],
        },
        "directory.forge_group_set": {
          forge: { kind: "bitbucket" },
          handle: "build",
          groupId: "builders",
          repositoryIds: ["repo"],
        },
        "user.identity_bound": { id: alice, identity, provedBy: "admin" },
        "user.identity_unbound": { id: alice, identity },
        "user.added": { user },
        "directory.initialized": { owner: alice, user },
      };
      const rows = eventDisclosure.map((row) => ({
        type: row.type,
        typeVersion: 1,
        actor: { kind: "user" as const, id: owner },
        stream: row.type === "team_policy.set" ? "team_policy" : "directory",
        payload: payloads[row.type],
      }));
      h.role("viewer");
      const batch = toEvents(rows, "disclosure");
      h.source.append(batch);
      const expected = eventDisclosure
        .filter((row) => row.withoutRestricted !== "omitted")
        .map((row) => row.type);
      if (stream === API_ROUTES.events) {
        const frames = await readFrames(response.body, expected.length);
        expect(frames.events.map((e) => e.data.type)).toEqual(expected);
        for (const { data } of frames.events)
          if (data.type === "team_policy.set") expect(data.payload).toEqual(payloads[data.type]);
          else expect(data.payload).toMatchObject({ user: { identities: [] } });
      }
      // Exercise a read model that includes related directory events in a cached detail.
      const original = h.source.getRun;
      h.source.getRun = async (...args) => {
        const detail = await original(...args);
        return detail && { ...detail, events: [...detail.events, ...batch] };
      };
      const detail = (await (await h.peer(API_ROUTES.run.replace(":id", "r_demo913"))).json()) as {
        events: FactoryEvent[];
      };
      const visible = detail.events.filter((e) => e.node === "disclosure");
      expect(visible.map((e) => e.type)).toEqual(expected);
      for (const event of visible)
        if (event.type === "team_policy.set") expect(event.payload).toEqual(payloads[event.type]);
        else expect(event.payload).toMatchObject({ user: { identities: [] } });
      const deactivated = directory();
      deactivated.users = deactivated.users.filter((u) => u.id !== alice);
      h.snapshot(deactivated);
      // Directory-only append also wakes a stream scoped to a run.
      h.source.append(
        toEvents(
          [
            {
              type: "user.deactivated",
              typeVersion: 1,
              stream: "directory",
              actor: { kind: "user", id: owner },
              payload: { id: alice, reason: "left" },
            },
          ],
          "revoke",
        ),
      );
      expect((await readFrames(response.body, 1)).done).toBe(true);
    });
  }
  it("protects restricted content even when a normal manifest also names the same hash", async () => {
    const h = await setup();
    const fact = demoEvents().find((e) => e.type === "artifact.recorded" && e.typeVersion === 1);
    if (fact?.type !== "artifact.recorded" || fact.typeVersion !== 1)
      throw new Error("missing demo artifact");
    const manifest = { ...fact.payload.manifest, hash: hashBytes("fixture") };
    h.source.append(
      toEvents(
        ["restricted", "normal"].map((sensitivity) => ({
          type: "artifact.recorded",
          typeVersion: 1,
          actor: fact.actor,
          stream: fact.stream,
          payload: { manifest: { ...manifest, sensitivity } },
        })),
        "sensitive",
      ),
    );
    const get = vi.fn(async () => ({
      mediaType: "text/plain",
      content: new TextEncoder().encode("fixture"),
    }));
    const app = createApp({ ...h.options, blobs: { get }, port: () => PORT });
    const blob = () =>
      app.fetchOn("tailnet")(wire(API_ROUTES.blob.replace(":hash", manifest.hash)));
    expect(await (await blob()).json()).toEqual({ ok: false, error: { code: "not_found" } });
    expect(get).not.toHaveBeenCalled();
    h.role("maintainer");
    expect(await (await blob()).text()).toBe("fixture");
  });
});

describe("review P2-R2b fixes", () => {
  const local = (path: string, method = "GET", body?: unknown) => wire(path, method, body, false);
  async function loginCode(h: Awaited<ReturnType<typeof setup>>) {
    const issued = await h.app.fetchOn("owner_socket")(
      local(TEAM_API_ROUTES.loginCode, "POST", {}),
    );
    expect(issued.status).toBe(200);
    const { url } = (await issued.json()) as { url: string };
    return new URL(url).pathname + new URL(url).search;
  }
  async function ownerCookie(h: Awaited<ReturnType<typeof setup>>) {
    const exchange = await h.app.fetch(local(await loginCode(h)));
    expect(exchange.status).toBe(303);
    return exchange.headers.get("set-cookie") ?? "";
  }

  it("H1: redeems a login code only from a browser on the host, never on the tailnet", async () => {
    for (const tls of ["none", "tailnet-cert"] as const) {
      const h = await setup();
      h.tailnet.tls = tls;
      const path = await loginCode(h);
      const remote = await h.app.fetchOn("tailnet")(wire(path));
      expect(remote.status).toBe(404);
      expect(remote.headers.get("set-cookie")).toBeNull();
      expect(remote.headers.get("strict-transport-security")).toBe(
        tls === "tailnet-cert" ? HSTS_HEADER : null,
      );
      // The refused attempt did not spend the code; the host's browser still can.
      const exchange = await h.app.fetch(local(path));
      expect(exchange.status).toBe(303);
      expect(exchange.headers.get("strict-transport-security")).toBeNull();
      const cookie = exchange.headers.get("set-cookie") ?? "";
      expect(cookie).toContain("HttpOnly");
      // Loopback is plain HTTP: a Secure cookie would never come back.
      expect(cookie).not.toContain("Secure");
    }
  });

  it("H1: a session cookie never stands in for WhoIs on the tailnet", async () => {
    const h = await setup();
    const cookie = (await ownerCookie(h)).split(";")[0] ?? "";
    const withCookie = (path: string) => {
      const req = wire(path);
      req.headers.set("cookie", cookie);
      return h.app.fetchOn("tailnet")(req);
    };
    expect(await (await withCookie(API_ROUTES.me)).json()).toMatchObject({
      id: alice,
      via: "tailnet",
      roles: ["viewer"],
      identity,
    });
    expect((await withCookie(TEAM_API_ROUTES.nodes)).status).toBe(403);
    // A tailnet user the directory doesn't know gets nothing, cookie or not.
    const stranger = directory();
    stranger.users = stranger.users.filter((u) => u.id !== alice);
    h.snapshot(stranger);
    expect(await (await withCookie(API_ROUTES.me)).json()).toMatchObject({
      code: "unauthenticated",
    });
    // The same cookie still opens the owner's session on loopback.
    const req = local(API_ROUTES.me);
    req.headers.set("cookie", cookie);
    expect(await (await h.app.fetch(req)).json()).toMatchObject({
      id: owner,
      via: "owner_session",
    });
  });

  it("H2: a requester withdraws their own request; approving still needs the approver role", async () => {
    const h = await setup();
    h.role("requester");
    const original = h.source.getRun;
    let requester = alice;
    h.source.getRun = async (...args) => {
      const detail = await original(...args);
      return (
        detail && { ...detail, run: { ...detail.run, requester: { kind: "user", id: requester } } }
      );
    };
    const path = API_ROUTES.runActions.replace(":id", "r_demo913");
    const bindsTo = [{ name: "change", hash: `sha256:${"a".repeat(64)}` }];
    const reject = {
      kind: "decide",
      approvalId: "approval",
      decision: "reject",
      comment: "withdrawing this request",
      bindsTo,
    } as const;
    const withdrawn = await h.peer(path, "POST", reject);
    expect(withdrawn.status).toBe(202);
    expect(h.coordinator.act.mock.calls[0]?.[1]).toEqual(reject);
    expect(h.coordinator.act.mock.calls[0]?.slice(2)).toEqual([
      { kind: "user", id: alice },
      expect.any(String),
      { channel: "web", authenticatedBy: identity },
    ]);
    expect(
      await (await h.peer(path, "POST", { ...reject, decision: "approve" })).json(),
    ).toMatchObject({ code: "role_required", needs: ["approver"] });
    // Someone else's run: rejecting is a decision, and needs the approver role.
    requester = owner;
    expect(await (await h.peer(path, "POST", reject)).json()).toMatchObject({
      code: "role_required",
      needs: ["approver"],
    });
    // A viewer who requested the run (before losing the role) can't act on it.
    requester = alice;
    h.role("viewer");
    expect((await h.peer(path, "POST", reject)).status).toBe(403);
    expect(h.coordinator.act).toHaveBeenCalledTimes(1);
  });

  it("H3: a team coordinator's health and web app need nothing; its data still does", async () => {
    const dir = await mkdtemp("/tmp/sf21-web-");
    cleanup.push(() => rm(dir, { recursive: true, force: true }));
    await writeFile(join(dir, "index.html"), "<!doctype html><title>factory app</title>");
    const h = await setup();
    const app = createApp({ ...h.options, webDir: dir, port: () => PORT });
    const health = await app.fetch(local(API_ROUTES.health));
    expect(health.status).toBe(200);
    expect(await health.json()).toMatchObject({
      ok: true,
      version: "test",
      mode: "local",
      node: { id: "factory", role: "coordinator" },
    });
    // It says what the node is, not how far its log runs.
    expect(health.headers.get(HEAD_HEADER)).toBeNull();
    expect((await app.fetch(local(API_ROUTES.health, "HEAD"))).status).toBe(200);
    const index = await app.fetch(local("/"));
    expect(index.status).toBe(200);
    expect(await index.text()).toContain("factory app");
    expect((await app.fetch(local("/runs/r_demo913"))).status).toBe(200);
    for (const path of [API_ROUTES.me, API_ROUTES.runs, "/api/v0/nope"])
      expect((await app.fetch(local(path))).status).toBe(401);
    // A tagged node is never a person, but may ask what the node is.
    await h.tagged();
    const tagged = await h.app.fetchOn("tailnet")(wire(API_ROUTES.health));
    expect(await tagged.json()).toMatchObject({ ok: true, node: { role: "coordinator" } });
    expect(await (await h.peer(API_ROUTES.me)).json()).toMatchObject({ code: "not_a_person" });
    // Someone the directory admits still gets the full answer, head included.
    h.tailnet.net.whois = async () => ({ ok: true, value: await whois("user") });
    const known = await h.peer(API_ROUTES.health);
    expect(known.headers.get(HEAD_HEADER)).toBe(await h.source.head());
    // Solo mode is unchanged: health carries no node and keeps its head.
    h.snapshot(null);
    const solo = await app.fetch(local(API_ROUTES.health));
    expect(solo.headers.get(HEAD_HEADER)).toBe(await h.source.head());
    expect(await solo.json()).not.toHaveProperty("node");
  });

  it("H3: a replica serves only its owner, and tells anyone else how to sign in", async () => {
    const dir = await mkdtemp("/tmp/sf21-web-");
    cleanup.push(() => rm(dir, { recursive: true, force: true }));
    await writeFile(join(dir, "index.html"), "<!doctype html><title>factory app</title>");
    const h = await setup();
    await mkdir(join(dir, "assets"));
    await writeFile(join(dir, "assets", "app.js"), "console.log(1)");
    const reads = replicaReads({
      node: "laptop",
      status: () => ({ state: "copying", coordinator: "factory" }),
      // Still copying the coordinator's history.
      log: { baseline: async () => false, authority: async () => ({ state: "replica" }) },
      disclosure: eventDisclosure,
    });
    const team: TeamOptions = {
      node: "laptop",
      directory: () => directory(),
      replica: { reads, owner: { kind: "user", id: alice }, blobs: { get: async () => null } },
    };
    const app = createApp({ ...h.options, team, webDir: dir, port: () => PORT });
    // Without the owner's session: a page saying how to sign in, and none of the app.
    for (const path of ["/", "/runs/r_demo913", "/assets/app.js"]) {
      const page = await app.fetch(local(path));
      expect(page.status).toBe(401);
      expect(page.headers.get("content-type")).toContain("text/html");
      expect(page.headers.get("cache-control")).toBe("no-store");
      const text = await page.text();
      expect(text).toContain("factory login");
      expect(text).not.toContain("factory app");
    }
    for (const path of [API_ROUTES.health, API_ROUTES.me])
      expect(await (await app.fetch(local(path))).json()).toMatchObject({
        code: "unauthenticated",
      });
    // The replica never serves the tailnet, not even its sign-in page.
    const tailnet = await app.fetchOn("tailnet")(wire("/"));
    expect(tailnet.status).toBe(403);
    expect(await tailnet.text()).not.toContain("factory login");
    // The owner's browser loads the app while history copies, and the API says it is copying.
    const issued = await app.fetchOn("owner_socket")(local(TEAM_API_ROUTES.loginCode, "POST", {}));
    const { url } = (await issued.json()) as { url: string };
    const exchange = await app.fetch(local(new URL(url).pathname + new URL(url).search));
    const cookie = exchange.headers.get("set-cookie")?.split(";")[0] ?? "";
    const signedIn = (path: string) => {
      const req = local(path);
      req.headers.set("cookie", cookie);
      return app.fetch(req);
    };
    expect(await (await signedIn("/")).text()).toContain("factory app");
    expect((await signedIn("/assets/app.js")).status).toBe(200);
    expect(await (await signedIn(API_ROUTES.me)).json()).toMatchObject({ code: "replica_syncing" });
    expect(await (await signedIn(API_ROUTES.health)).json()).toMatchObject({
      node: { role: "replica", baseline: "copying" },
    });
  });

  it("L2: GET nodes needs runs.act_any (maintainers)", async () => {
    const h = await setup();
    for (const role of ["viewer", "requester", "approver"] as const) {
      h.role(role);
      expect(await (await h.peer(TEAM_API_ROUTES.nodes)).json()).toMatchObject({
        code: "role_required",
        needs: ["maintainer"],
      });
    }
    h.role("maintainer");
    expect((await h.peer(TEAM_API_ROUTES.nodes)).status).toBe(200);
  });

  it("L3: in team mode an unauthenticated initialize is 401, and an initialized directory is 409", async () => {
    const h = await setup();
    const cmd = { kind: "initialize", id: owner, github: { kind: "github", login: "sam", id: 42 } };
    const loopback = await h.app.fetch(local(TEAM_API_ROUTES.users, "POST", cmd));
    expect(loopback.status).toBe(401);
    expect(await loopback.json()).toMatchObject({ code: "unauthenticated" });
    expect(await (await h.peer(TEAM_API_ROUTES.users, "POST", cmd)).json()).toMatchObject({
      code: "role_required",
      needs: ["admin"],
    });
    h.role("admin");
    expect(await (await h.peer(TEAM_API_ROUTES.users, "POST", cmd)).json()).toMatchObject({
      code: "duplicate",
    });
    expect(
      (await h.app.fetchOn("owner_socket")(local(TEAM_API_ROUTES.users, "POST", cmd))).status,
    ).toBe(409);
    expect(h.team.changeDirectory).not.toHaveBeenCalled();
  });
});

it("accepts a valid owner session among duplicate cookies", () => {
  const sessions = loginSessions(() => 100);
  const cookie = sessions.exchange(sessions.issue(7080).code, false)?.split(";")[0];
  expect(cookie).toBeDefined();
  expect(sessions.valid(`factory_owner=test-token-invalid; ${cookie}`)).toBe(true);
  expect(sessions.valid(`${cookie}; factory_owner=test-token-invalid`)).toBe(true);
});

it("allows node administration only for admins and keeps the token response uncached", async () => {
  const h = await setup();
  const mint = vi.fn(async () => "test-token-example");
  const forget = vi.fn(async () => {});
  h.team.nodeAdmin = { mint, forget };
  const tokens = "/api/v0/nodes/tokens";
  const forgotten = "/api/v0/nodes/laptop/forget";
  const grant = { role: "replica", pools: ["general"], tags: ["linux"] };
  for (const role of ["viewer", "requester", "approver", "maintainer"] as const) {
    h.role(role);
    expect((await h.peer(tokens, "POST", grant)).status).toBe(403);
    expect((await h.peer(forgotten, "POST")).status).toBe(403);
  }
  h.role("admin");
  expect((await h.peer(tokens, "POST", { ...grant, role: "worker" })).status).toBe(400);
  const token = await h.peer(tokens, "POST", grant);
  expect(token.status).toBe(200);
  expect(token.headers.get("cache-control")).toBe("no-store");
  expect(await token.json()).toEqual({ token: "test-token-example" });
  expect((await h.peer(forgotten, "POST")).status).toBe(200);
  const admin = { actor: { kind: "user", id: alice }, authenticatedBy: identity };
  expect(mint.mock.calls).toEqual([[admin, grant]]);
  expect(forget.mock.calls).toEqual([[admin, "laptop"]]);
  h.team.nodeAdmin.workerReady = async () => true;
  expect((await h.peer(tokens, "POST", { ...grant, role: "worker" })).status).toBe(200);
});

it("checks hosted self-approval and SSO grant freshness on the HTTP action", async () => {
  const h = await setup();
  let clock = 1_000_000,
    author = "alice";
  const sso = {
    kind: "oidc",
    issuer: "https://idp.test",
    sub: "alice",
    connectionId: "c",
  } as const;
  const s = directory();
  s.bindings.push(
    { id: alice, identity: sso, from: "test" },
    { id: alice, identity: { kind: "github", id: 1, login: "alice" }, from: "test" },
  );
  s.org = {
    tenantId: "t",
    teamId: "a",
    orgId: "o",
    revision: 1,
    journalRef: "0".repeat(64),
    projects: [],
    grants: [
      {
        source: "sso",
        subject: identityPrincipal(sso).id,
        connectionId: "c",
        checkedAt: clock,
        expiresAt: clock + 3600_000,
        userId: alice,
        role: "approver",
        scope: { kind: "team", id: "a" },
      },
    ],
  };
  h.snapshot(s);
  h.team.now = () => clock;
  h.team.hostedScope = () => ({
    tenantId: "t",
    teamId: "a",
    revision: 1,
    forge: { kind: "github" },
  });
  const original = h.source.getRun;
  h.source.getRun = async (...args) => {
    const detail = await original(...args);
    return detail && { ...detail, run: { ...detail.run, requester: { kind: "user", id: author } } };
  };
  const action = () =>
    h.peer(API_ROUTES.runActions.replace(":id", "r_demo913"), "POST", {
      kind: "decide",
      decision: "approve",
      approvalId: "approval",
      bindsTo: [{ name: "change", hash: "sha256:" + "a".repeat(64) }],
    });
  expect((await action()).status).toBe(403);
  author = "other.user";
  expect((await action()).status).toBe(202);
  clock += 900_000;
  expect((await action()).status).toBe(403);
  expect(h.coordinator.act).toHaveBeenCalledTimes(1);
});
