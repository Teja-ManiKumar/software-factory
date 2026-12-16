import { randomBytes } from "node:crypto";
import {
  type Catalog,
  fail,
  field,
  id,
  now,
  type Role,
  type RunnerDeviceAuth,
  type RunnerRecord,
  type Workspace,
} from "./model.ts";
import {
  identifyRunner,
  runnerEligible,
  runnerToken,
  runnerView,
  sameHash,
  updateCapabilities,
} from "./runners.ts";
import type { HostedDirectory } from "./scim.ts";
import { digest } from "./storage.ts";

/**
 * Secure runner enrollment (ADR-0028 PR-3).
 *
 * - `POST /api/hosted/runner/enroll` spends a single-use `sfe_` token for a fresh `sfr_` token.
 * - `POST /api/hosted/runner/device/start` and `.../device/poll` drive `factory runner login`:
 *   a person approves the short user code in the browser, through
 *   `POST /api/hosted/workspaces/:id/runners/device/approve`.
 * - `POST /api/hosted/runner/logout` lets a runner revoke itself.
 *
 * The catalog never holds a usable plaintext token: only hashes of the enrollment token, device
 * code, and user code are stored, and the device flow mints the runner token on the poll that delivers it.
 */
export type RunnerPublicRoute = "enroll" | "logout" | "device/start" | "device/poll";

export const DEVICE_TTL_SECONDS = 600;
export const DEVICE_INTERVAL_SECONDS = 2;
const MAX_PENDING_DEVICES = 1000;
// No 0/O or 1/I: codes are read off one screen and typed or checked on another.
const USER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const ENROLL_TOKEN = /^sfe_[A-Za-z0-9_-]{43}$/;
const DEVICE_CODE = /^sfd_[A-Za-z0-9_-]{43}$/;

export function runnerPublicRoute(method: string, path: string): RunnerPublicRoute | undefined {
  if (method !== "POST") return;
  const match = /^\/api\/hosted\/runner\/(enroll|logout|device\/start|device\/poll)$/.exec(path);
  return match?.[1] as RunnerPublicRoute | undefined;
}

function userCode() {
  // 256 is a multiple of 32, so each byte maps uniformly onto the alphabet.
  const chars = [...randomBytes(8)].map((b) => USER_CODE_ALPHABET[b % 32]).join("");
  return `${chars.slice(0, 4)}-${chars.slice(4)}`;
}

function normalizeUserCode(raw: unknown) {
  if (typeof raw !== "string" || raw.length > 32) return;
  const code = raw.toUpperCase().replace(/[\s-]/g, "");
  if (code.length !== 8 || [...code].some((c) => !USER_CODE_ALPHABET.includes(c))) return;
  return `${code.slice(0, 4)}-${code.slice(4)}`;
}

function optional(b: Record<string, unknown>, key: string, max: number) {
  if (b[key] === undefined) return;
  return field(b, key, max).trim();
}

const expired = (record: { expiresAt: string }, at: number) => Date.parse(record.expiresAt) <= at;

/** Drops expired device approvals, and any runner approved for one that was never collected. */
export function pruneRunnerDevices(s: Catalog, at = Date.now()) {
  if (!s.runnerDevices) return;
  const keep: RunnerDeviceAuth[] = [];
  for (const record of s.runnerDevices) {
    if (!expired(record, at)) keep.push(record);
    else if (record.approved) dropUndelivered(s, record.approved);
  }
  s.runnerDevices = keep;
}

function dropUndelivered(s: Catalog, approved: NonNullable<RunnerDeviceAuth["approved"]>) {
  const runners = s.workspaces.find((w) => w.id === approved.workspaceId)?.runners;
  const i = runners?.findIndex((r) => r.id === approved.runnerId) ?? -1;
  if (runners && i >= 0) runners.splice(i, 1);
}

const unauthorized = (error: string) => Response.json({ error }, { status: 401 });

/** Exchanges a single-use `sfe_` token. The token is spent even when the exchange is refused. */
export function enrollRunner(s: Catalog, b: Record<string, unknown>, directory?: HostedDirectory) {
  const token = typeof b.token === "string" && ENROLL_TOKEN.test(b.token) ? b.token : undefined;
  if (!token) return unauthorized("Invalid enrollment token");
  const name = optional(b, "name", 64);
  const hash = digest(token);
  for (const w of s.workspaces) {
    const runner = w.runners?.find((r) => r.enrollTokenHash && sameHash(hash, r.enrollTokenHash));
    if (!runner) continue;
    const expiresAt = runner.enrollExpiresAt;
    delete runner.enrollTokenHash;
    delete runner.enrollExpiresAt;
    if (!expiresAt || expired({ expiresAt }, Date.now()) || !runnerEligible(runner, directory))
      return unauthorized("Invalid enrollment token");
    if (name) runner.name = name;
    return Response.json(delivered(w, runner));
  }
  return unauthorized("Invalid enrollment token");
}

/** Rotates the runner's durable token; the caller returns it once. */
function delivered(w: Workspace, runner: RunnerRecord) {
  const token = runnerToken();
  runner.tokenHash = digest(token);
  return { runner: runnerView(runner), workspaceId: w.id, workspaceName: w.name, token };
}

export function startRunnerDevice(s: Catalog, b: Record<string, unknown>, origin: string) {
  const name = optional(b, "name", 64);
  const os = optional(b, "os", 40);
  const arch = optional(b, "arch", 40);
  pruneRunnerDevices(s);
  s.runnerDevices ??= [];
  if (s.runnerDevices.length >= MAX_PENDING_DEVICES) fail(429, "Too many pending runner logins");
  const deviceCode = `sfd_${randomBytes(32).toString("base64url")}`;
  let code = userCode();
  let codeHash = digest(code);
  while (s.runnerDevices.some((r) => r.userCodeHash && sameHash(codeHash, r.userCodeHash))) {
    code = userCode();
    codeHash = digest(code);
  }
  const createdAt = Date.now();
  s.runnerDevices.push({
    deviceCodeHash: digest(deviceCode),
    userCodeHash: codeHash,
    ...(name && { name }),
    ...(os && { os }),
    ...(arch && { arch }),
    createdAt: new Date(createdAt).toISOString(),
    expiresAt: new Date(createdAt + DEVICE_TTL_SECONDS * 1000).toISOString(),
  });
  return Response.json({
    deviceCode,
    userCode: code,
    verificationUrl: `${origin}/runner/approve?code=${code}`,
    expiresIn: DEVICE_TTL_SECONDS,
    interval: DEVICE_INTERVAL_SECONDS,
  });
}

/** A workspace maintainer approves a pending login by its user code. */
export function approveRunnerDevice(
  s: Catalog,
  w: Workspace,
  role: Role,
  b: Record<string, unknown>,
  ownerId: string,
  directory?: HostedDirectory,
) {
  if (!["owner", "admin", "maintainer"].includes(role)) fail(403, "Role required");
  const code = normalizeUserCode(b.userCode);
  if (!code) fail(400, "Invalid userCode");
  const rename = optional(b, "name", 64);
  pruneRunnerDevices(s);
  const codeHash = digest(code);
  const record = s.runnerDevices?.find(
    (r) => !r.approved && !!r.userCodeHash && sameHash(codeHash, r.userCodeHash),
  );
  if (!record) fail(404, "Unknown or expired code");
  // The token stays unissued until the login polls: nothing presents this placeholder hash.
  const runner: RunnerRecord = {
    id: id(),
    name: rename ?? record.name ?? "runner",
    tokenHash: digest(`unissued:${randomBytes(32).toString("base64url")}`),
    ownerId,
    generation: directory?.capture(ownerId),
    createdAt: now(),
    capabilities: { docker: false, claude: false, codex: false },
  };
  updateCapabilities(runner, {
    ...(record.os && { os: record.os }),
    ...(record.arch && { arch: record.arch }),
  });
  w.runners ??= [];
  w.runners.push(runner);
  record.approved = { workspaceId: w.id, runnerId: runner.id };
  return Response.json({ runner: runnerView(runner), workspaceName: w.name });
}

/** Delivers the runner token once, after approval, then burns the device code. */
export function pollRunnerDevice(
  s: Catalog,
  b: Record<string, unknown>,
  directory?: HostedDirectory,
) {
  const code = typeof b.deviceCode === "string" && DEVICE_CODE.test(b.deviceCode);
  const hash = code ? digest(b.deviceCode as string) : undefined;
  const devices = s.runnerDevices ?? [];
  const i = hash ? devices.findIndex((r) => sameHash(hash, r.deviceCodeHash)) : -1;
  const record = devices[i];
  if (!record) return Response.json({ error: "Unknown device code" }, { status: 404 });
  if (expired(record, Date.now())) {
    pruneRunnerDevices(s);
    return Response.json({ error: "Device code expired" }, { status: 410 });
  }
  if (!record.approved) return Response.json({ status: "pending" }, { status: 202 });
  devices.splice(i, 1);
  const { workspaceId, runnerId } = record.approved;
  const w = s.workspaces.find((row) => row.id === workspaceId);
  const runner = w?.runners?.find((r) => r.id === runnerId);
  if (!w || !runner || !runnerEligible(runner, directory)) {
    dropUndelivered(s, record.approved);
    return Response.json({ error: "Device code expired" }, { status: 410 });
  }
  return Response.json({ status: "approved", ...delivered(w, runner) });
}

/** A runner removes itself with its own bearer token. */
export function logoutRunner(s: Catalog, auth: string | null, directory?: HostedDirectory) {
  const { w, runner } = identifyRunner(s, auth, directory);
  w.runners = (w.runners ?? []).filter((r) => r !== runner);
  return Response.json({ ok: true });
}

/** Counts failed attempts per client and blocks a client after `limit` failures in the window. */
export function failureThrottle(limit = 10, windowMs = 15 * 60_000, maxBuckets = 10_000) {
  const buckets = new Map<string, { count: number; until: number }>();
  const current = (key: string, at: number) => {
    const bucket = buckets.get(key);
    if (bucket && bucket.until <= at) buckets.delete(key);
    return bucket && bucket.until > at ? bucket : undefined;
  };
  return {
    blocked: (key: string, at = Date.now()) => (current(key, at)?.count ?? 0) >= limit,
    fail(key: string, at = Date.now()) {
      const bucket = current(key, at);
      if (bucket) bucket.count++;
      else {
        if (buckets.size >= maxBuckets) buckets.delete(buckets.keys().next().value as string);
        buckets.set(key, { count: 1, until: at + windowMs });
      }
    },
  };
}
