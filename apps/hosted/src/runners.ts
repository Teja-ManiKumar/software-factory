import { randomBytes, timingSafeEqual } from "node:crypto";
import { isIsolationMode } from "@agentrail/hosted-runner";
import {
  type Catalog,
  fail,
  field,
  id,
  type LocalRunnerView,
  now,
  type Role,
  type RunnerRecord,
  runnerStatus,
  type Workspace,
} from "./model.ts";
import type { HostedDirectory } from "./scim.ts";
import { sameHash } from "./security.ts";
import { digest } from "./storage.ts";

export function runnerView(r: RunnerRecord): LocalRunnerView {
  const {
    tokenHash: _,
    ownerId: _owner,
    generation: _generation,
    enrollTokenHash: _enroll,
    enrollExpiresAt: _expires,
    ...view
  } = r;
  return { ...view, status: runnerStatus(r) };
}

export function manageRunners(
  w: Workspace,
  role: Role,
  path: string[],
  method: string,
  b: Record<string, unknown>,
  origin: string,
  ownerId: string,
  directory?: HostedDirectory,
) {
  w.runners ??= [];
  const runners = w.runners;
  if (method === "GET" && !path.length) return Response.json({ runners: runners.map(runnerView) });
  if (!["owner", "admin", "maintainer"].includes(role)) fail(403, "Role required");
  if (method === "POST" && !path.length) {
    const name = field({ name: typeof b.name === "string" && b.name.trim() }, "name", 64);
    const token = runnerToken();
    const enroll = enrollmentToken();
    const runner: RunnerRecord = {
      id: id(),
      name,
      tokenHash: digest(token),
      ownerId,
      generation: directory?.capture(ownerId),
      createdAt: now(),
      capabilities: { docker: false, claude: false, codex: false },
      enrollTokenHash: enroll.hash,
      enrollExpiresAt: enroll.expiresAt,
    };
    runners.push(runner);
    const setupCommands = runnerSetupCommands(origin, enroll.token);
    return Response.json(
      {
        runner: runnerView(runner),
        token,
        enrollToken: enroll.token,
        enrollExpiresAt: enroll.expiresAt,
        setupCommand: setupCommands.unix,
        setupCommands,
      },
      { status: 201 },
    );
  }
  if (method === "DELETE" && path.length === 1) {
    const i = runners.findIndex((r) => r.id === path[0]);
    if (i < 0) fail(404, "Unknown runner");
    runners.splice(i, 1);
    return Response.json({ ok: true });
  }
  return fail(404, "Unknown runner route");
}

function runnerSetupCommands(origin: string, token: string) {
  // Quote IPv6 literals and any hostname characters interpreted by a shell.
  const safe = /^https?:\/\/[a-z0-9.-]+(?::\d+)?$/i.test(origin);
  const posix = safe ? origin : `'${origin.replaceAll("'", "'\\''")}'`;
  const powershell = safe ? origin : `'${origin.replaceAll("'", "''")}'`;
  return {
    unix: `factory runner enroll --url ${posix} --token ${token} && factory runner run --url ${posix}`,
    windows: `factory runner enroll --url ${powershell} --token ${token} && factory runner run --url ${powershell}`,
    docker: `docker run --pull=never -d --restart unless-stopped -e FACTORY_URL=${posix} -e FACTORY_ENROLL_TOKEN=${token} agentrail-factory-runner:local`,
    macAppUrl: `agentrail://connect-runner?url=${encodeURIComponent(origin)}&token=${encodeURIComponent(token)}`,
  };
}

/** A durable runner bearer token. */
export const runnerToken = () => `sfr_${randomBytes(32).toString("base64url")}`;
export const ENROLL_TOKEN_TTL_MS = 10 * 60_000;
/** A single-use enrollment token, valid for ten minutes. Only its hash is stored. */
export function enrollmentToken(at = Date.now()) {
  const token = `sfe_${randomBytes(32).toString("base64url")}`;
  return {
    token,
    hash: digest(token),
    expiresAt: new Date(at + ENROLL_TOKEN_TTL_MS).toISOString(),
  };
}
export { sameHash };

export function runnerEligible(runner: RunnerRecord, directory?: HostedDirectory) {
  return !directory || (!!runner.ownerId && directory.eligible(runner.ownerId, runner.generation));
}
export function identifyRunner(s: Catalog, auth: string | null, directory?: HostedDirectory) {
  const token = /^Bearer (sfr_[A-Za-z0-9_-]{43})$/.exec(auth ?? "")?.[1];
  if (!token) fail(401, "Invalid runner token");
  const hash = Buffer.from(digest(token));
  for (const w of s.workspaces) {
    const runner = w.runners?.find((r) => {
      const stored = Buffer.from(r.tokenHash);
      return stored.length === hash.length && timingSafeEqual(hash, stored);
    });
    if (runner && runnerEligible(runner, directory)) return { w, runner };
  }
  return fail(401, "Invalid runner token");
}

export function updateCapabilities(r: RunnerRecord, input: unknown) {
  if (input === undefined) return;
  if (!input || typeof input !== "object" || Array.isArray(input))
    fail(400, "Invalid capabilities");
  const values = input as Record<string, unknown>;
  const capabilities = { ...r.capabilities };
  for (const name of ["docker", "claude", "codex"] as const) {
    const value = values[name];
    if (value === undefined) continue;
    if (typeof value !== "boolean") fail(400, "Invalid capability");
    capabilities[name] = value;
  }
  for (const name of ["os", "version", "arch", "libc"] as const) {
    if (values[name] !== undefined) {
      capabilities[name] = field(values, name, name === "version" ? 64 : 40).trim();
    }
  }
  if (values.isolation !== undefined) {
    if (typeof values.isolation !== "string" || !isIsolationMode(values.isolation))
      fail(400, "Invalid isolation");
    capabilities.isolation = values.isolation;
  }
  r.capabilities = capabilities;
}

/** A native worker consumes its reservation for the lifetime of the prepared job. */
export function nativeExecutor(
  w: Workspace,
  provider: import("@agentrail/runner-native").NativeProvider,
  driver: import("./executor.ts").PoolDriver,
): import("./executor.ts").HostedExecutor {
  return {
    apply: driver.apply,
    ...(driver.reconcile && { reconcile: driver.reconcile }),
    async prepare(task, signal) {
      signal?.throwIfAborted();
      const reservation = await provider.reserve({
        ...provider.placement,
        tenantId: w.tenantId,
        tenancy: "hosted-multi-tenant",
      });
      const sandbox = await reservation.create({
        ttlMs: 300000,
        network: { mode: "deny-all" },
        labels: { runId: task.runId },
      });
      try {
        signal?.throwIfAborted();
        return await driver.prepare(task, sandbox, signal);
      } finally {
        await sandbox.destroy();
      }
    },
  };
}
