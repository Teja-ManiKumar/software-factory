import { spawn } from "node:child_process";
import {
  constants,
  type FileHandle,
  mkdir,
  open,
  readdir,
  rename,
  stat,
  unlink,
} from "node:fs/promises";
import { homedir } from "node:os";
import { join, posix, win32 } from "node:path";
import type { AppCredentials, AppSummary } from "./credentials.ts";
import { summarize } from "./credentials.ts";
import { randomHex } from "./random.ts";
import { appError, fail, type GitHubAppError, ok, type Result } from "./result.ts";
import { secret } from "./secret.ts";

/** Names one stored app. Slugs are unique per GitHub host, not across hosts. */
export interface AppRef {
  /** `github.com`, or a GHES hostname[:port]. */
  readonly host: string;
  readonly slug: string;
}

export interface ListedApps {
  readonly apps: AppSummary[];
  /** Files that were skipped, and why (wider permissions, not ours). */
  readonly problems: { readonly file: string; readonly error: GitHubAppError }[];
}

/**
 * Where the factory keeps its GitHub App credentials: `fileCredentialStore`
 * (everything in one private JSON file per app), or on macOS
 * `keychainCredentialStore` (the same files without the secrets, which go to
 * the Keychain). `platformCredentialStore` picks one for this machine.
 */
export interface CredentialStore {
  /** Creates or replaces the app's entry. */
  put(credentials: AppCredentials): Promise<Result<void, GitHubAppError>>;
  get(ref: AppRef): Promise<Result<AppCredentials, GitHubAppError>>;
  list(): Promise<Result<ListedApps, GitHubAppError>>;
  /** `true` if something was deleted. */
  delete(ref: AppRef): Promise<Result<boolean, GitHubAppError>>;
}

export interface FileStoreOptions {
  /** Default: `defaultCredentialDir()`. */
  readonly dir?: string;
  /** Skip the POSIX mode checks. Default: on for Windows, where modes mean nothing. */
  readonly skipModeChecks?: boolean;
  /**
   * Keep the three secrets here instead of in the files, which then hold
   * only the metadata. Default: none (the secrets are in the files).
   */
  readonly secrets?: SecretVault;
}

/**
 * Somewhere outside the credential files that holds each app's secrets, as
 * one opaque string. A long string may be stored in several parts; the file
 * records how many.
 */
export interface SecretVault {
  /** Recorded in the file, such as `macos-keychain`. */
  readonly kind: string;
  /** Where the app's secrets live in the vault (recorded in the file; not secret). */
  location(ref: AppRef): string;
  /**
   * Creates or replaces the app's secrets. `previousParts` is how many parts
   * an earlier write left (to remove the extra ones). Returns the part count.
   */
  write(ref: AppRef, value: string, previousParts: number): Promise<Result<number, GitHubAppError>>;
  read(ref: AppRef, parts: number): Promise<Result<string, GitHubAppError>>;
  /** `true` if something was removed. Removing what isn't there is not an error. */
  remove(ref: AppRef, parts: number): Promise<Result<boolean, GitHubAppError>>;
}

/**
 * `$XDG_CONFIG_HOME/agentrail/github-apps`, else `~/.config/agentrail/github-apps`;
 * on Windows `%APPDATA%\agentrail\github-apps`.
 */
export function defaultCredentialDir(
  env: Readonly<Record<string, string | undefined>> = process.env,
  home: string = homedir(),
  platform: string = process.platform,
): string {
  if (platform === "win32") {
    return win32.join(
      env.APPDATA ?? win32.join(home, "AppData", "Roaming"),
      "agentrail",
      "github-apps",
    );
  }
  const xdg = env.XDG_CONFIG_HOME;
  const base = xdg?.startsWith("/") ? xdg : posix.join(home, ".config");
  return posix.join(base, "agentrail", "github-apps");
}

const SLUG = /^[a-z0-9][a-z0-9-]{0,99}$/;
const HOST = /^[a-z0-9][a-z0-9.-]{0,252}(:[0-9]{1,5})?$/;
/** Version 1 holds the secrets; version 2 holds metadata and names the vault that has them. */
const FILE_VERSION = 1;
const FILE_VERSION_VAULT = 2;

/** What a credential file holds: the whole entry, or the metadata and where the secrets are. */
type Entry =
  | { readonly kind: "full"; readonly credentials: AppCredentials }
  | {
      readonly kind: "vault";
      readonly summary: AppSummary;
      readonly vault: { readonly kind: string; readonly location: string; readonly parts: number };
    };

function entrySummary(entry: Entry): AppSummary {
  return entry.kind === "full" ? summarize(entry.credentials) : entry.summary;
}

/** `<slug>@<host>.json`, with the port's `:` as `_` so the name is portable. */
export function credentialFileName(ref: AppRef): Result<string, GitHubAppError> {
  if (!SLUG.test(ref.slug)) return fail(appError("invalid_options", "not a GitHub App slug"));
  if (!HOST.test(ref.host) || ref.host.includes("..")) {
    return fail(appError("invalid_options", "not a GitHub host name"));
  }
  return ok(`${ref.slug}@${ref.host.replace(":", "_")}.json`);
}

/**
 * One JSON file per app in a directory only the owner can enter (0700), each
 * file readable only by the owner (0600), written atomically (temp file,
 * fsync, rename). Reads refuse a file or directory that group or others can
 * access, or that another user owns, rather than trusting it.
 */
export function fileCredentialStore(options: FileStoreOptions = {}): CredentialStore {
  const dir = options.dir ?? defaultCredentialDir();
  const checkModes = !(options.skipModeChecks ?? process.platform === "win32");
  const vault = options.secrets;

  async function checkDir(): Promise<Result<boolean, GitHubAppError>> {
    let info: Awaited<ReturnType<typeof stat>>;
    try {
      info = await stat(dir);
    } catch (error) {
      if (errno(error) === "ENOENT") return ok(false);
      return fail(ioError("read the credential directory", error));
    }
    if (!info.isDirectory()) return fail(appError("io_error", `${dir} is not a directory`));
    if (checkModes) {
      if ((info.mode & 0o077) !== 0) {
        return fail(
          appError(
            "insecure_permissions",
            `${dir} is open to other users (mode ${octal(info.mode)}); run: chmod 700 ${dir}`,
          ),
        );
      }
      if (!ownedByMe(info.uid)) {
        return fail(appError("insecure_permissions", `${dir} belongs to another user`));
      }
    }
    return ok(true);
  }

  async function readEntry(file: string): Promise<Result<Entry, GitHubAppError>> {
    const path = join(dir, file);
    let handle: FileHandle;
    try {
      // O_NOFOLLOW: a symlink planted in the directory is refused, not followed.
      handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    } catch (error) {
      if (errno(error) === "ENOENT") return fail(appError("not_found", `no stored app in ${file}`));
      if (errno(error) === "ELOOP")
        return fail(appError("insecure_permissions", `${path} is a symlink`));
      return fail(ioError(`read ${path}`, error));
    }
    try {
      // fstat on the open handle: the file checked is the file read.
      const info = await handle.stat();
      if (!info.isFile()) return fail(appError("invalid_file", `${path} is not a regular file`));
      if (checkModes && (info.mode & 0o077) !== 0) {
        return fail(
          appError(
            "insecure_permissions",
            `${path} is readable by other users (mode ${octal(info.mode)}); refusing to read it. Run: chmod 600 ${path}`,
          ),
        );
      }
      if (checkModes && !ownedByMe(info.uid)) {
        return fail(appError("insecure_permissions", `${path} belongs to another user`));
      }
      const text = await handle.readFile({ encoding: "utf8" });
      return parseEntry(text, path);
    } catch (error) {
      return fail(ioError(`read ${path}`, error));
    } finally {
      await handle.close();
    }
  }

  const store: CredentialStore = {
    async put(credentials) {
      const name = credentialFileName(credentials);
      if (!name.ok) return name;
      try {
        const created = await mkdir(dir, { recursive: true, mode: 0o700 });
        // mkdir's mode is filtered by the umask; set it outright on a directory we made.
        if (created !== undefined) await chmodDir(dir);
      } catch (error) {
        return fail(ioError("create the credential directory", error));
      }
      const ready = await checkDir();
      if (!ready.ok) return ready;

      // With a vault: the secrets first, so a file never names secrets that aren't there.
      let text: string;
      if (vault) {
        const previous = await readEntry(name.value);
        const previousParts =
          previous.ok && previous.value.kind === "vault" ? previous.value.vault.parts : 0;
        const parts = await vault.write(credentials, serializeSecrets(credentials), previousParts);
        if (!parts.ok) return parts;
        text = serializeMetadata(credentials, {
          kind: vault.kind,
          location: vault.location(credentials),
          parts: parts.value,
        });
      } else {
        text = serializeEntry(credentials);
      }

      const finalPath = join(dir, name.value);
      const tempPath = join(dir, `.${name.value}.${randomHex(8)}.tmp`);
      let handle: FileHandle | undefined;
      try {
        handle = await open(tempPath, "wx", 0o600);
        await handle.chmod(0o600);
        await handle.writeFile(text, { encoding: "utf8" });
        await handle.sync();
        await handle.close();
        handle = undefined;
        await rename(tempPath, finalPath);
      } catch (error) {
        await handle?.close().catch(() => undefined);
        await unlink(tempPath).catch(() => undefined);
        return fail(ioError(`write ${finalPath}`, error));
      }
      await syncDir(dir);
      return ok(undefined);
    },

    async get(ref) {
      const name = credentialFileName(ref);
      if (!name.ok) return name;
      const ready = await checkDir();
      if (!ready.ok) return ready;
      if (!ready.value)
        return fail(appError("not_found", `no stored app ${ref.slug} on ${ref.host}`));
      const entry = await readEntry(name.value);
      if (!entry.ok) return entry;
      if (entry.value.kind === "full") {
        // A file from before the vault: move its secrets into the vault now. Best effort: the
        // credentials are returned either way, and the next put tries again.
        if (vault) await store.put(entry.value.credentials);
        return ok(entry.value.credentials);
      }
      const where = entry.value.vault;
      if (!vault || vault.kind !== where.kind) {
        return fail(
          appError(
            "invalid_file",
            `the secrets of ${ref.slug} on ${ref.host} are in the ${where.kind} store, which this store can't read`,
          ),
        );
      }
      const text = await vault.read(ref, where.parts);
      if (!text.ok) return text;
      const secrets = parseSecrets(text.value);
      if (!secrets) {
        return fail(
          appError(
            "invalid_file",
            `the ${where.kind} entry for ${ref.slug} on ${ref.host} is not one this package wrote`,
          ),
        );
      }
      return ok({ ...entry.value.summary, ...secrets });
    },

    async list() {
      const ready = await checkDir();
      if (!ready.ok) return ready;
      if (!ready.value) return ok({ apps: [], problems: [] });
      let files: string[];
      try {
        files = await readdir(dir);
      } catch (error) {
        return fail(ioError("list the credential directory", error));
      }
      const apps: AppSummary[] = [];
      const problems: { file: string; error: GitHubAppError }[] = [];
      for (const file of files.sort()) {
        if (file.startsWith(".") || !file.endsWith(".json")) continue;
        // The files alone: listing never touches the vault.
        const entry = await readEntry(file);
        if (entry.ok) apps.push(entrySummary(entry.value));
        else problems.push({ file, error: entry.error });
      }
      return ok({ apps, problems });
    },

    async delete(ref) {
      const name = credentialFileName(ref);
      if (!name.ok) return name;
      let parts = 0;
      if (vault) {
        const entry = await readEntry(name.value);
        if (entry.ok && entry.value.kind === "vault") parts = entry.value.vault.parts;
      }
      let deleted = true;
      try {
        await unlink(join(dir, name.value));
      } catch (error) {
        if (errno(error) !== "ENOENT") return fail(ioError(`delete ${name.value}`, error));
        deleted = false;
      }
      if (deleted) await syncDir(dir);
      // Also when the file is gone: secrets a failed put left behind are removed too.
      if (vault) {
        const removed = await vault.remove(ref, parts);
        if (!removed.ok) return removed;
        deleted ||= removed.value;
      }
      return ok(deleted);
    },
  };
  return store;
}

// ---- macOS Keychain --------------------------------------------------------------------

/** Runs a command; `input` goes to its stdin. Injected in tests: they never touch the real Keychain. */
export type CommandRunner = (
  command: string,
  args: readonly string[],
  input?: string,
) => Promise<{ code: number | null; stdout: string; stderr: string }>;

export interface KeychainStoreOptions extends Omit<FileStoreOptions, "secrets"> {
  /** Runs `security`. Default: `nodeCommandRunner`. */
  readonly run?: CommandRunner;
  /** A keychain file to use instead of the user's default (login) keychain. */
  readonly keychain?: string;
}

/** Keychain items are named `agentrail-github-app:<host>/<slug>`: the factory's, per app. */
export function keychainService(ref: AppRef): string {
  return `agentrail-github-app:${ref.host}/${ref.slug}`;
}

/** `security -i` reads lines of at most 4095 bytes; a part plus its command stays well under. */
const PART_CHARS = 3000;
const MAX_PARTS = 16;
const SECURITY = "/usr/bin/security";
/** `errSecItemNotFound`, as `security`'s exit code. */
const NOT_FOUND_EXIT = 44;
const SAFE_TOKEN = /^[A-Za-z0-9._:/@+=-]+$/;

/**
 * The macOS Keychain through the `security` command-line tool: generic
 * passwords with the service `keychainService(ref)` and the accounts
 * `secrets`, `secrets.1`, … (one per part). The secrets go in as base64 on
 * `security -i`'s standard input, never in a command line another process
 * could read with `ps`.
 *
 * What it protects against: the secrets are encrypted at rest with the login
 * keychain and unreadable while it is locked, and they never sit in a file a
 * backup, a sync tool or a stray `cat` picks up. What it doesn't: the items
 * trust `/usr/bin/security`, so any process running as this user can read
 * them through `security` without a prompt while the keychain is unlocked,
 * the same as the file. Tightening that needs a signed app and
 * Security.framework (the Mac app, after signing).
 */
export function macosKeychainVault(options: KeychainStoreOptions = {}): SecretVault {
  const run = options.run ?? nodeCommandRunner;
  const keychain = options.keychain === undefined ? [] : [options.keychain];
  const account = (i: number) => (i === 0 ? "secrets" : `secrets.${i}`);

  async function security(
    args: readonly string[],
    input?: string,
  ): Promise<Result<Awaited<ReturnType<CommandRunner>>, GitHubAppError>> {
    try {
      return ok(await run(SECURITY, args, input));
    } catch {
      return fail(appError("io_error", "could not run /usr/bin/security (the macOS Keychain)"));
    }
  }

  async function removePart(service: string, i: number): Promise<Result<boolean, GitHubAppError>> {
    const r = await security([
      "delete-generic-password",
      "-s",
      service,
      "-a",
      account(i),
      ...keychain,
    ]);
    if (!r.ok) return r;
    if (r.value.code === 0) return ok(true);
    if (r.value.code === NOT_FOUND_EXIT) return ok(false);
    return fail(keychainError(`remove ${service} from the Keychain`, r.value));
  }

  return {
    kind: "macos-keychain",
    location: keychainService,

    async write(ref, value, previousParts) {
      const service = keychainService(ref);
      if (!SAFE_TOKEN.test(service)) return fail(appError("invalid_options", "not a GitHub App"));
      if (keychain.length > 0 && !SAFE_TOKEN.test(keychain[0] as string)) {
        return fail(
          appError("invalid_options", "the keychain path has characters security -i can't take"),
        );
      }
      const encoded = Buffer.from(value, "utf8").toString("base64");
      const parts: string[] = [];
      for (let i = 0; i < encoded.length; i += PART_CHARS)
        parts.push(encoded.slice(i, i + PART_CHARS));
      if (parts.length > MAX_PARTS)
        return fail(appError("invalid_options", "the secrets are too long"));
      for (const [i, part] of parts.entries()) {
        const line = [
          "add-generic-password",
          "-U",
          "-s",
          service,
          "-a",
          account(i),
          "-w",
          part,
          ...keychain,
        ];
        const r = await security(["-i"], `${line.join(" ")}\n`);
        if (!r.ok) return r;
        // In -i mode security may echo the line it ran into stderr: never quote it.
        if (r.value.code !== 0)
          return fail(keychainError(`store ${service} in the Keychain`, r.value, true));
      }
      for (let i = parts.length; i < previousParts; i++) {
        const removed = await removePart(service, i);
        if (!removed.ok) return removed;
      }
      return ok(parts.length);
    },

    async read(ref, count) {
      const service = keychainService(ref);
      let encoded = "";
      for (let i = 0; i < count; i++) {
        const r = await security([
          "find-generic-password",
          "-s",
          service,
          "-a",
          account(i),
          "-w",
          ...keychain,
        ]);
        if (!r.ok) return r;
        if (r.value.code === NOT_FOUND_EXIT) {
          return fail(appError("not_found", `the Keychain has no ${service} (${account(i)})`));
        }
        if (r.value.code !== 0)
          return fail(keychainError(`read ${service} from the Keychain`, r.value));
        encoded += r.value.stdout.replace(/\r?\n$/, "");
      }
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) {
        return fail(
          appError("invalid_file", `the Keychain entry ${service} is not one this package wrote`),
        );
      }
      return ok(Buffer.from(encoded, "base64").toString("utf8"));
    },

    async remove(ref, count) {
      const service = keychainService(ref);
      let removed = false;
      // The recorded parts, then any beyond them until one is missing (a failed put's leftovers).
      for (let i = 0; i < MAX_PARTS; i++) {
        const r = await removePart(service, i);
        if (!r.ok) return r;
        removed ||= r.value;
        if (!r.value && i >= count) break;
      }
      return ok(removed);
    },
  };
}

/**
 * The file store with its secrets in the macOS Keychain: each app's JSON file
 * keeps only the metadata (and is still 0600 in a 0700 directory), so the
 * private key never lands in a plain file. A file written before this store
 * existed is read as it is, and its secrets move to the Keychain the first
 * time it is read.
 */
export function keychainCredentialStore(options: KeychainStoreOptions = {}): CredentialStore {
  const { run: _run, keychain: _keychain, ...fileOptions } = options;
  return fileCredentialStore({ ...fileOptions, secrets: macosKeychainVault(options) });
}

export interface PlatformStoreOptions extends KeychainStoreOptions {
  /** Default: `process.platform`. */
  readonly platform?: string;
}

/** The store for this machine: `keychainCredentialStore` on macOS, else `fileCredentialStore`. */
export function platformCredentialStore(options: PlatformStoreOptions = {}): CredentialStore {
  const { platform = process.platform, ...rest } = options;
  if (platform === "darwin") return keychainCredentialStore(rest);
  const { run: _run, keychain: _keychain, ...fileOptions } = rest;
  return fileCredentialStore(fileOptions);
}

/** `CommandRunner` over node:child_process (Bun implements it too). */
export const nodeCommandRunner: CommandRunner = (command, args, input) =>
  new Promise((resolve, reject) => {
    const child = spawn(command, [...args], { stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    // A Keychain access prompt waits for the person; give up after two minutes.
    const timer = setTimeout(() => child.kill("SIGKILL"), 120_000);
    child.stdout.setEncoding("utf8").on("data", (d: string) => {
      stdout += d;
    });
    child.stderr.setEncoding("utf8").on("data", (d: string) => {
      stderr += d;
    });
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.once("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
    child.stdin.on("error", () => undefined);
    child.stdin.end(input ?? "");
  });

/** A `security` failure as an error value. `quiet`: its output may hold a secret, so leave it out. */
function keychainError(
  action: string,
  r: { code: number | null; stderr: string },
  quiet = false,
): GitHubAppError {
  const locked = /interaction is not allowed|user canceled|could not be unlocked/i.test(r.stderr);
  const why = locked
    ? "the keychain is locked, or access was refused"
    : quiet
      ? `security exited ${r.code}`
      : `security exited ${r.code}: ${firstLine(r.stderr)}`;
  return appError("io_error", `could not ${action} (${why})`);
}

function firstLine(text: string): string {
  const line = text.split(/\r?\n/).find((l) => l.trim() !== "") ?? "";
  return line.trim().slice(0, 200);
}

function serializeEntry(c: AppCredentials): string {
  // The one place the secrets are written out, on purpose.
  const file = {
    version: FILE_VERSION,
    host: c.host,
    webBaseUrl: c.webBaseUrl,
    apiBaseUrl: c.apiBaseUrl,
    id: c.id,
    slug: c.slug,
    name: c.name,
    clientId: c.clientId,
    owner: c.owner,
    htmlUrl: c.htmlUrl,
    permissions: c.permissions,
    events: c.events,
    createdAt: c.createdAt,
    installationId: c.installationId,
    privateKey: c.privateKey.expose(),
    webhookSecret: c.webhookSecret === null ? null : c.webhookSecret.expose(),
    clientSecret: c.clientSecret.expose(),
  };
  return `${JSON.stringify(file, null, 2)}\n`;
}

type Secrets = Pick<AppCredentials, "privateKey" | "webhookSecret" | "clientSecret">;

/** The three secrets as one string, for a vault. */
function serializeSecrets(c: AppCredentials): string {
  return JSON.stringify({
    version: 1,
    privateKey: c.privateKey.expose(),
    webhookSecret: c.webhookSecret === null ? null : c.webhookSecret.expose(),
    clientSecret: c.clientSecret.expose(),
  });
}

function parseSecrets(text: string): Secrets | undefined {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (typeof raw !== "object" || raw === null) return undefined;
  const f = raw as Record<string, unknown>;
  if (f.version !== 1 || typeof f.privateKey !== "string" || typeof f.clientSecret !== "string")
    return undefined;
  if (f.webhookSecret !== null && typeof f.webhookSecret !== "string") return undefined;
  return {
    privateKey: secret(f.privateKey),
    webhookSecret: f.webhookSecret === null ? null : secret(f.webhookSecret),
    clientSecret: secret(f.clientSecret),
  };
}

/** A version 2 file: the metadata, and where the secrets are instead of the secrets. */
function serializeMetadata(
  c: AppCredentials,
  vault: { kind: string; location: string; parts: number },
): string {
  const {
    version: _v,
    privateKey: _p,
    webhookSecret: _w,
    clientSecret: _c,
    ...rest
  } = JSON.parse(serializeEntry(c)) as Record<string, unknown>;
  return `${JSON.stringify({ version: FILE_VERSION_VAULT, ...rest, secrets: vault }, null, 2)}\n`;
}

function parseEntry(text: string, path: string): Result<Entry, GitHubAppError> {
  // Never quote the file in an error: it holds the private key.
  const bad = (why: string) =>
    fail(appError("invalid_file", `${path} is not a credential file (${why})`));
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return bad("not JSON");
  }
  if (typeof raw !== "object" || raw === null) return bad("not an object");
  const f = raw as Record<string, unknown>;
  if (f.version !== FILE_VERSION && f.version !== FILE_VERSION_VAULT) return bad("unknown version");
  const inVault = f.version === FILE_VERSION_VAULT;
  let vault: { kind: string; location: string; parts: number } | undefined;
  if (inVault) {
    const v = f.secrets as Record<string, unknown> | null;
    if (
      typeof v !== "object" ||
      v === null ||
      typeof v.kind !== "string" ||
      typeof v.location !== "string" ||
      typeof v.parts !== "number" ||
      !Number.isInteger(v.parts) ||
      v.parts < 1 ||
      v.parts > MAX_PARTS
    ) {
      return bad(`"secrets" invalid`);
    }
    vault = { kind: v.kind, location: v.location, parts: v.parts };
  }
  const strings = [
    "host",
    "webBaseUrl",
    "apiBaseUrl",
    "slug",
    "name",
    "clientId",
    "htmlUrl",
    "createdAt",
    ...(inVault ? [] : (["privateKey", "clientSecret"] as const)),
  ] as const;
  for (const key of strings) if (typeof f[key] !== "string") return bad(`"${key}" missing`);
  if (typeof f.id !== "number") return bad(`"id" missing`);
  if (f.installationId !== null && typeof f.installationId !== "number")
    return bad(`"installationId" invalid`);
  if (!inVault && f.webhookSecret !== null && typeof f.webhookSecret !== "string")
    return bad(`"webhookSecret" invalid`);
  const owner = f.owner as Record<string, unknown> | null;
  if (
    typeof owner !== "object" ||
    owner === null ||
    typeof owner.login !== "string" ||
    typeof owner.type !== "string"
  ) {
    return bad(`"owner" invalid`);
  }
  const permissions: Record<string, string> = {};
  if (typeof f.permissions === "object" && f.permissions !== null) {
    for (const [k, v] of Object.entries(f.permissions))
      if (typeof v === "string") permissions[k] = v;
  }
  const events = Array.isArray(f.events)
    ? f.events.filter((e): e is string => typeof e === "string")
    : [];
  const summary: AppSummary = {
    host: f.host as string,
    webBaseUrl: f.webBaseUrl as string,
    apiBaseUrl: f.apiBaseUrl as string,
    id: f.id,
    slug: f.slug as string,
    name: f.name as string,
    clientId: f.clientId as string,
    owner: { login: owner.login, type: owner.type },
    htmlUrl: f.htmlUrl as string,
    permissions,
    events,
    createdAt: f.createdAt as string,
    installationId: f.installationId as number | null,
  };
  if (vault) return ok({ kind: "vault", summary, vault });
  return ok({
    kind: "full",
    credentials: {
      ...summary,
      privateKey: secret(f.privateKey as string),
      webhookSecret: f.webhookSecret === null ? null : secret(f.webhookSecret as string),
      clientSecret: secret(f.clientSecret as string),
    },
  });
}

async function chmodDir(dir: string): Promise<void> {
  if (process.platform === "win32") return;
  const handle = await open(dir, constants.O_RDONLY);
  try {
    await handle.chmod(0o700);
  } finally {
    await handle.close();
  }
}

/** Makes a rename or unlink durable. Best effort: not every platform can fsync a directory. */
async function syncDir(dir: string): Promise<void> {
  try {
    const handle = await open(dir, constants.O_RDONLY);
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch {
    // Ignored: the write itself already succeeded.
  }
}

function ownedByMe(uid: number): boolean {
  const me = process.getuid?.();
  return me === undefined || uid === me;
}

function octal(mode: number): string {
  return (mode & 0o777).toString(8).padStart(3, "0");
}

function errno(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : undefined;
}

function ioError(action: string, error: unknown): GitHubAppError {
  const code = errno(error);
  return appError("io_error", `could not ${action}${code === undefined ? "" : ` (${code})`}`);
}
