import { createHmac, randomBytes } from "node:crypto";
import {
  type MobileAuthResponse,
  type MobileLoginRequest,
  type MobileSessionSummary,
  type MobileSessionsResponse,
  parseMobileLoginRequest,
  parseMobileRefreshRequest,
  HOSTED_MOBILE_ROUTES as routes,
} from "@agentrail/contracts";
import type { MobileDeviceTokenStore } from "@agentrail/notify";
import type { StoreTransaction } from "@agentrail/store";
import { type Catalog, fail, id, publicUser, type User } from "./model.ts";
import type { HostedDirectory } from "./scim.ts";
import { dummyPasswordHash, matchesPassword, sameHash } from "./security.ts";
import { digest } from "./storage.ts";

const accessLifetime = 15 * 60_000;
const familyLifetime = 30 * 86_400_000;
const retryGrace = 30_000;
const MAX_THROTTLE_BUCKETS = 10_000;
const THROTTLE_LIMIT = 10;
const nonce = () => randomBytes(32).toString("base64url");
const unauthorized = () => Response.json({ error: "Invalid credentials" }, { status: 401 });

/** Canonicalizes IPv6 addresses to their /64 prefix so rotating addresses within a /64 share one bucket. */
function normalizeThrottleIp(raw: string): string {
  const ip =
    raw
      .trim()
      .toLowerCase()
      .replace(/^\[|\]$/g, "")
      .split("%")[0] ?? "";
  if (ip.startsWith("::ffff:")) return ip.slice("::ffff:".length);
  if (!ip.includes(":")) return ip;
  const parts = ip.split("::");
  if (parts.length > 2) return ip;
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts[1] ? parts[1].split(":") : [];
  const missing = 8 - (head.length + tail.length);
  if (missing < 0) return ip;
  const full = [...head, ...Array<string>(missing).fill("0"), ...tail].map((g) =>
    g.padStart(4, "0"),
  );
  if (full.length !== 8) return ip;
  return `${full.slice(0, 4).join(":")}::/64`;
}

export type MobileLoginThrottle = {
  checkAndCount(email: string, ip: string, now?: number): boolean;
  checkAndCountIp(ip: string, now?: number): boolean;
  clearEmail(email: string): void;
};

export function createMobileLoginThrottle(maxBuckets = MAX_THROTTLE_BUCKETS): MobileLoginThrottle {
  const buckets = new Map<string, { until: number; count: number }>();
  function evictOneUnlocked(reserved: string[]): boolean {
    for (const [key, bucket] of buckets) {
      if (bucket.count < THROTTLE_LIMIT && !reserved.includes(key)) {
        buckets.delete(key);
        return true;
      }
    }
    return false;
  }
  function countKeys(keys: string[], now: number): boolean {
    for (const [key, bucket] of buckets) {
      if (bucket.until <= now) buckets.delete(key);
    }
    if (keys.some((k) => (buckets.get(k)?.count ?? 0) >= THROTTLE_LIMIT)) return true;
    const missingCount = keys.filter((k) => !buckets.has(k)).length;
    while (buckets.size + missingCount > maxBuckets) {
      if (!evictOneUnlocked(keys)) return true;
    }
    for (const k of keys) {
      const existing = buckets.get(k);
      if (existing) {
        existing.count++;
        // Refresh insertion order for oldest-first eviction.
        buckets.delete(k);
        buckets.set(k, existing);
      } else {
        buckets.set(k, { until: now + accessLifetime, count: 1 });
      }
    }
    return false;
  }
  return {
    checkAndCount(email, ip, now = Date.now()) {
      return countKeys([digest(`email/${email}`), digest(`ip/${normalizeThrottleIp(ip)}`)], now);
    },
    checkAndCountIp(ip, now = Date.now()) {
      return countKeys([digest(`ip/${normalizeThrottleIp(ip)}`)], now);
    },
    clearEmail(email) {
      buckets.delete(digest(`email/${email}`));
    },
  };
}

export type DeviceFamily = {
  device: MobileSessionSummary;
  userId: string;
  until: number;
  generation?: string | undefined;
  accessUntil: number;
  access: string;
  refresh: string;
  lastSpent?: string;
  rotationNonce?: string;
  retryUntil?: number;
};

export function mobileIdentity(
  s: Catalog,
  bearer: string,
  selected: string | null,
  directory?: HostedDirectory,
): { family?: DeviceFamily | undefined; user?: User; activeId?: string } {
  const hash = digest(bearer);
  const now = Date.now();
  const family = s.deviceFamilies?.find(
    (f) => sameHash(f.access, hash) && f.accessUntil > now && f.until > now,
  );
  const user = family && s.users.find((u) => u.id === family.userId);
  if (user && directory && !directory.eligible(user.id, family.generation)) return {};
  const activeId =
    selected &&
    user &&
    s.workspaces.some((w) => w.id === selected && w.members.some((m) => m.userId === user.id))
      ? selected
      : undefined;
  return { family, ...(user && { user }), ...(activeId && { activeId }) };
}

function tokens(
  f: DeviceFamily,
  accessToken: string,
  refreshToken: string,
  s: Catalog,
  user: User,
  directory?: HostedDirectory,
) {
  const workspaces = s.workspaces.flatMap((w) => {
    const { id, name, slug, members } = w;
    const member = members.find((m) => m.userId === user.id);
    return member
      ? [{ id, name, slug, role: directory?.role(w, user.id, member.role) ?? member.role }]
      : [];
  });
  return Response.json({
    deviceSessionId: f.device.deviceSessionId,
    accessToken,
    refreshToken,
    expiresAt: new Date(f.accessUntil).toISOString(),
    user: publicUser(user),
    workspaces,
    activeWorkspace: workspaces[0] ?? null,
  } satisfies MobileAuthResponse);
}

export function issueMobileSession(
  s: Catalog,
  user: User,
  login: Pick<MobileLoginRequest, "deviceId" | "deviceName" | "platform">,
  now = Date.now(),
  directory?: HostedDirectory,
) {
  const access = nonce(),
    refresh = nonce(),
    stamp = new Date(now).toISOString();
  const f: DeviceFamily = {
    device: {
      deviceSessionId: id(),
      deviceId: login.deviceId,
      deviceName: login.deviceName,
      platform: login.platform,
      createdAt: stamp,
      lastUsedAt: stamp,
    },
    ...(directory && { generation: directory.capture(user.id) }),
    userId: user.id,
    until: now + familyLifetime,
    accessUntil: now + accessLifetime,
    access: digest(access),
    refresh: digest(refresh),
  };
  s.deviceFamilies ??= [];
  s.deviceFamilies.push(f);
  return tokens(f, access, refresh, s, user, directory);
}

export type VerifiedMobileLogin = { userId: string; passwordHash: string };

export function verifyMobileLoginPassword(
  login: { email: string; password: string },
  users: readonly User[],
): VerifiedMobileLogin | undefined {
  const user = users.find((u) => u.email === login.email && u.passwordHash);
  const hash = user?.passwordHash;
  const ok = matchesPassword(login.password, hash ?? dummyPasswordHash);
  return ok && user && hash ? { userId: user.id, passwordHash: hash } : undefined;
}

// Only possession of the predecessor permits reconstructing the pair during grace.
// The persisted nonce is fresh for each rotation and cannot itself produce either token.
function successor(predecessor: string, rotationNonce: string, purpose: "refresh" | "access") {
  return createHmac("sha256", predecessor)
    .update(`${purpose}/${rotationNonce}`)
    .digest("base64url");
}

const spentKey = (hash: string) => `mobile-spent/${hash}`;

// The caller commits the catalog on error responses too (replay revocation).
export async function mobileAuth(
  s: Catalog,
  tx: StoreTransaction,
  req: Request,
  path: string,
  input: unknown,
  ip: string,
  registrations: MobileDeviceTokenStore,
  throttle: MobileLoginThrottle,
  family?: DeviceFamily,
  verifiedLogin?: VerifiedMobileLogin,
  handleSso?: () => Promise<Response>,
  directory?: HostedDirectory,
) {
  const now = Date.now();
  if (path === routes.sessions && req.method === "GET" && family)
    return Response.json({
      sessions: (s.deviceFamilies ?? [])
        .filter((f) => f.until > now && f.userId === family.userId)
        .map((f) => f.device),
    } satisfies MobileSessionsResponse);
  const indexKey = "mobile-spent-index";
  const maxSpentPerFamily = 32;
  const rawIndex = await tx.get("checkpoint", indexKey);
  const spent: Record<string, { familyId: string; until: number }> = JSON.parse(rawIndex || "{}");
  async function saveSpent() {
    const liveFamilies = new Map(
      (s.deviceFamilies ?? []).map((f) => [f.device.deviceSessionId, f]),
    );
    const byFamily = new Map<string, string[]>();
    for (const [key, record] of Object.entries(spent)) {
      if (record.until <= now || !liveFamilies.has(record.familyId)) {
        delete spent[key];
      } else {
        const list = byFamily.get(record.familyId) ?? [];
        list.push(key);
        byFamily.set(record.familyId, list);
      }
    }
    for (const [familyId, keys] of byFamily) {
      if (keys.length <= maxSpentPerFamily) continue;
      const lastSpent = liveFamilies.get(familyId)?.lastSpent;
      let drop = keys.length - maxSpentPerFamily;
      for (const key of keys) {
        if (drop <= 0) break;
        if (key === lastSpent) continue;
        delete spent[key];
        drop--;
      }
    }
    const next = JSON.stringify(spent);
    if (next !== (rawIndex ?? "{}")) await tx.put("checkpoint", indexKey, next);
  }
  // A token-store failure must never restore a revoked access/refresh family.
  function unregister(sessionId: string) {
    try {
      registrations.removeBySession(sessionId);
    } catch {
      s.pendingPushRemovals ??= [];
      s.pendingPushRemovals.push(sessionId);
    }
  }
  const pending = s.pendingPushRemovals;
  delete s.pendingPushRemovals;
  for (const sessionId of pending ?? []) unregister(sessionId);
  const families = (s.deviceFamilies ?? []).filter((f) => {
    if (f.until > now) return true;
    unregister(f.device.deviceSessionId);
    return false;
  });
  function revoke(target: DeviceFamily) {
    unregister(target.device.deviceSessionId);
    s.deviceFamilies = families.filter((row) => row !== target);
  }
  s.deviceFamilies = families;
  try {
    if (handleSso) return await handleSso();
    if (path === routes.login && req.method === "POST") {
      const login = parseMobileLoginRequest(input);
      if (!login) fail(400, "Invalid login request");
      if (verifiedLogin === undefined && throttle.checkAndCount(login.email, ip, now))
        return Response.json({ error: "Too many login attempts" }, { status: 429 });
      const verified = verifiedLogin ?? verifyMobileLoginPassword(login, s.users);
      const user = verified
        ? s.users.find(
            (u) =>
              u.id === verified.userId &&
              u.passwordHash !== undefined &&
              sameHash(u.passwordHash, verified.passwordHash),
          )
        : undefined;
      if (!user || (directory && !directory.active(user.id))) return unauthorized();
      throttle.clearEmail(login.email);
      return issueMobileSession(s, user, login, now, directory);
    }
    if (path === routes.refresh && req.method === "POST") {
      const refresh = parseMobileRefreshRequest(input);
      if (!refresh) fail(400, "Invalid refresh request");
      const hash = digest(refresh.refreshToken);
      let f = families.find(
        (row) =>
          sameHash(row.refresh, hash) ||
          (row.lastSpent !== undefined && sameHash(row.lastSpent, hash)),
      );
      let record = spent[hash];
      if (!record) {
        const legacy = await tx.get("checkpoint", spentKey(hash));
        if (legacy) {
          record = JSON.parse(legacy) as { familyId: string; until: number };
          spent[hash] = record;
          await tx.put("checkpoint", spentKey(hash), "");
        }
      }
      if (!f && record && record.until > now)
        f = families.find((row) => row.device.deviceSessionId === record.familyId);
      const user = f && s.users.find((u) => u.id === f.userId);
      if (!f || !user || (directory && !directory.eligible(user.id, f.generation)))
        return unauthorized();
      const current = sameHash(f.refresh, hash);
      if (current) {
        f.lastSpent = hash;
        spent[hash] = { familyId: f.device.deviceSessionId, until: f.until };
        f.rotationNonce = nonce();
        f.retryUntil = now + retryGrace;
        f.accessUntil = Math.min(now + accessLifetime, f.until);
        f.device.lastUsedAt = new Date(now).toISOString();
      } else if (!f.lastSpent || !sameHash(hash, f.lastSpent) || now >= (f.retryUntil ?? 0)) {
        revoke(f);
        return unauthorized();
      }
      const access = successor(refresh.refreshToken, f.rotationNonce!, "access");
      const next = successor(refresh.refreshToken, f.rotationNonce!, "refresh");
      f.access = digest(access);
      f.refresh = digest(next);
      return tokens(f, access, next, s, user, directory);
    }
    if (!family) fail(401, "Device session required");
    let target = family;
    if (path.startsWith(`${routes.sessions}/`) && req.method === "DELETE") {
      const selected = families.find(
        (f) =>
          f.device.deviceSessionId === path.slice(routes.sessions.length + 1) &&
          f.userId === family.userId,
      );
      if (!selected) fail(404, "Unknown device session");
      target = selected;
    } else if (path !== routes.logout || req.method !== "POST") fail(404, "Unknown mobile route");
    revoke(target);
    return new Response(null, { status: 204 });
  } finally {
    await saveSpent();
  }
}

export const credentialExchange = (method: string, path: string) =>
  method === "POST" &&
  (path === routes.login ||
    path === routes.refresh ||
    path === routes.ssoStart ||
    path === routes.ssoExchange);

export function bearerAllowed(method: string, path: string) {
  if (credentialExchange(method, path)) return true;
  if (
    method === "GET" &&
    [routes.sessions, "/api/hosted/session", "/api/hosted/workspaces"].includes(path)
  )
    return true;
  if (method === "POST" && (path === routes.logout || path === routes.pushDevices)) return true;
  if (
    method === "DELETE" &&
    [routes.sessions, routes.pushDevices].some(
      (base) => path.startsWith(base + "/") && /^[\w-]+$/.test(path.slice(base.length + 1)),
    )
  )
    return true;
  if (method === "GET" || method === "HEAD") return path.startsWith("/api/v0/");
  return method === "POST" && /^\/api\/v0\/runs\/r_\w+\/actions$/.test(path);
}
