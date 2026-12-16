import { randomUUID } from "node:crypto";
import { readLimited } from "@agentrail/server";
import type { DeviceFamily } from "./mobile-auth.ts";
export const id = () => randomUUID();
export const now = () => new Date().toISOString();
export const roles = ["owner", "admin", "maintainer", "reviewer", "viewer"] as const;
export type Role = (typeof roles)[number];
export const providers = ["anthropic", "openai", "gemini"] as const;
export const forges = ["github", "gitlab", "bitbucket"] as const;
export interface User {
  id: string;
  email: string;
  name: string;
  createdAt: string;
  passwordHash?: string;
}
export function publicUser({ id, email, name, createdAt }: User) {
  return { id, email, name, createdAt };
}
export interface ModelKey {
  id: string;
  provider: (typeof providers)[number];
  authKind: "api_key" | "subscription";
  label: string;
  maskedKey: string;
  billingOrigin: "byo";
  status: "active" | "verified";
  updatedAt: string;
  verifiedAt?: string;
}
export interface Repo {
  id: string;
  forge: (typeof forges)[number];
  fullName: string;
  defaultBranch: string;
  authMode: "pat" | "github_app" | "oauth";
  maskedToken?: string;
  installationId?: string;
  webhookUrl: string;
  status: "connected" | "verified";
  connectedAt: string;
}
export type RunnerCapabilities = {
  docker: boolean;
  claude: boolean;
  codex: boolean;
  os?: string;
  version?: string;
  arch?: string;
  libc?: string;
  isolation?: import("@agentrail/hosted-runner").IsolationMode;
};
export type LocalRunnerView = {
  id: string;
  name: string;
  status: "pending" | "online" | "offline";
  capabilities: RunnerCapabilities;
  createdAt: string;
  lastSeenAt?: string;
};
export type RunnerRecord = Omit<LocalRunnerView, "status"> & {
  tokenHash: string;
  ownerId?: string;
  generation?: string | undefined;
  /** SHA-256 of the single-use `sfe_` enrollment token, cleared once it is spent. */
  enrollTokenHash?: string;
  enrollExpiresAt?: string;
};
/** A pending `factory runner login` browser approval. Only hashes of the device code and user code are stored. */
export type RunnerDeviceAuth = {
  deviceCodeHash: string;
  userCodeHash: string;
  name?: string;
  os?: string;
  arch?: string;
  createdAt: string;
  expiresAt: string;
  /** Set when a maintainer approves; the runner's token is minted on the first poll after. */
  approved?: { workspaceId: string; runnerId: string };
};
export function runnerStatus(r: RunnerRecord): LocalRunnerView["status"] {
  if (r.lastSeenAt === undefined) return "pending";
  return Date.now() - Date.parse(r.lastSeenAt) <= 45_000 ? "online" : "offline";
}
export interface Workspace {
  appReviewDemo?: true;
  runners?: RunnerRecord[];
  id: string;
  tenantId: string;
  teamId: string;
  name: string;
  slug: string;
  createdAt: string;
  members: { userId: string; role: Role; joinedAt: string }[];
  invitations?: { id: string; email: string; name: string; role: Role; invitedAt: string }[];
  keys: ModelKey[];
  repos: Repo[];
}
export interface Catalog {
  deviceFamilies?: DeviceFamily[];
  pendingPushRemovals?: string[];
  mobileLoginAttempts?: Record<string, { count: number; until: number }>;
  runnerDevices?: RunnerDeviceAuth[];
  users: User[];
  workspaces: Workspace[];
}
export function summary(
  { members, invitations, keys, repos, runners = [], ...info }: Workspace,
  role: Role,
) {
  return {
    ...info,
    role,
    onlineRunnerCount: runners.filter((r) => runnerStatus(r) === "online").length,
    modelKeyCount: keys.length,
    repoCount: repos.length,
  };
}
export class HttpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}
export function fail(status: number, message: string): never {
  throw new HttpError(status, message);
}
export async function body(req: Request, limit = 65536): Promise<Record<string, unknown>> {
  const text = await readLimited(req, limit);
  if (text === undefined) fail(413, "Request too large");
  try {
    const v = JSON.parse(text);
    if (v && typeof v === "object" && !Array.isArray(v)) return v;
  } catch {}
  return fail(400, "Expected a JSON object");
}
export function field(b: Record<string, unknown>, k: string, max = 256) {
  const v = b[k];
  if (typeof v !== "string" || !v.trim() || v.length > max) fail(400, `Invalid ${k}`);
  return v;
}
export function choice<const T extends string>(v: unknown, options: readonly T[]): T {
  if (!options.includes(v as T)) fail(400, "Unsupported option");
  return v as T;
}
export function emailOf(b: Record<string, unknown>) {
  const email = field(b, "email").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail(400, "Invalid email");
  return email;
}
