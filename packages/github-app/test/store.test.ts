import {
  chmod,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  stat,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  type AppCredentials,
  type CredentialStore,
  credentialFileName,
  defaultCredentialDir,
  fileCredentialStore,
  secret,
} from "../src/index.ts";
import { fakePem } from "./support.ts";

const posix = process.platform !== "win32";
let root: string;
let dir: string;
let store: CredentialStore;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "sf-p1-11-store-"));
  dir = join(root, "nested", "github-apps");
  store = fileCredentialStore({ dir });
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

function credentials(overrides: Partial<AppCredentials> = {}): AppCredentials {
  return {
    host: "github.com",
    webBaseUrl: "https://github.com",
    apiBaseUrl: "https://api.github.com",
    id: 123,
    slug: "agentrail-factory-0a1b2c3d",
    name: "agentrail-factory-0a1b2c3d",
    clientId: "Iv23-test-123",
    owner: { login: "test-owner", type: "User" },
    htmlUrl: "https://github.com/apps/agentrail-factory-0a1b2c3d",
    permissions: { checks: "write", metadata: "read" },
    events: [],
    createdAt: "2026-11-24T12:00:00Z",
    installationId: null,
    privateKey: secret(fakePem("test-key-material")),
    webhookSecret: null,
    clientSecret: secret("test-client-secret-1"),
    ...overrides,
  };
}

const ref = { host: "github.com", slug: "agentrail-factory-0a1b2c3d" };
const fileName = "agentrail-factory-0a1b2c3d@github.com.json";

describe("fileCredentialStore", () => {
  it("round-trips an app through put, get, list and delete", async () => {
    expect(await store.list()).toEqual({ ok: true, value: { apps: [], problems: [] } });
    expect((await store.put(credentials())).ok).toBe(true);

    const got = await store.get(ref);
    if (!got.ok) throw new Error(got.error.message);
    expect(got.value.privateKey.expose()).toContain("test-key-material");
    expect(got.value.clientSecret.expose()).toBe("test-client-secret-1");
    expect(got.value.webhookSecret).toBeNull();
    expect(got.value.id).toBe(123);

    await store.put(
      credentials({ installationId: 77, webhookSecret: secret("test-webhook-secret-1") }),
    );
    const updated = await store.get(ref);
    expect(updated.ok && updated.value.installationId).toBe(77);
    expect(updated.ok && updated.value.webhookSecret?.expose()).toBe("test-webhook-secret-1");

    const listed = await store.list();
    if (!listed.ok) throw new Error(listed.error.message);
    expect(listed.value.apps.map((a) => a.slug)).toEqual([ref.slug]);
    expect(JSON.stringify(listed.value)).not.toContain("test-key-material");
    expect(listed.value.apps[0]).not.toHaveProperty("privateKey");

    expect(await store.delete(ref)).toEqual({ ok: true, value: true });
    expect(await store.delete(ref)).toEqual({ ok: true, value: false });
    const gone = await store.get(ref);
    expect(gone.ok ? "ok" : gone.error.code).toBe("not_found");
  });

  it.skipIf(!posix)("creates the directory 0700 and files 0600, whatever the umask", async () => {
    const previous = process.umask(0o022);
    try {
      await store.put(credentials());
    } finally {
      process.umask(previous);
    }
    expect((await stat(dir)).mode & 0o777).toBe(0o700);
    expect((await stat(join(dir, fileName))).mode & 0o777).toBe(0o600);
  });

  it("keeps one file per app, keyed by slug and host", async () => {
    await store.put(credentials());
    await store.put(
      credentials({ host: "ghe.example.com:8443", webBaseUrl: "https://ghe.example.com:8443" }),
    );
    expect((await readdir(dir)).sort()).toEqual([
      "agentrail-factory-0a1b2c3d@ghe.example.com_8443.json",
      fileName,
    ]);
  });

  it.skipIf(!posix)("refuses to read a file others can read", async () => {
    await store.put(credentials());
    await chmod(join(dir, fileName), 0o644);
    const got = await store.get(ref);
    expect(got.ok ? "ok" : got.error.code).toBe("insecure_permissions");
    if (!got.ok) expect(got.error.message).toContain("chmod 600");
    const listed = await store.list();
    expect(listed.ok && listed.value.problems.map((p) => p.error.code)).toEqual([
      "insecure_permissions",
    ]);
  });

  it.skipIf(!posix)("refuses a directory others can enter, for reads and writes", async () => {
    await store.put(credentials());
    await chmod(dir, 0o755);
    const got = await store.get(ref);
    expect(got.ok ? "ok" : got.error.code).toBe("insecure_permissions");
    const put = await store.put(credentials());
    expect(put.ok ? "ok" : put.error.code).toBe("insecure_permissions");
  });

  it.skipIf(!posix)("refuses to follow a symlink planted in the directory", async () => {
    await store.put(credentials());
    const elsewhere = join(root, "elsewhere.json");
    await writeFile(elsewhere, await readFile(join(dir, fileName)), { mode: 0o600 });
    await rm(join(dir, fileName));
    await symlink(elsewhere, join(dir, fileName));
    const got = await store.get(ref);
    expect(got.ok ? "ok" : got.error.code).toBe("insecure_permissions");
  });

  it("writes atomically: no temp files left, and a failed write keeps the old file", async () => {
    await store.put(credentials());
    // Concurrent writers: the file always parses to one complete version.
    await Promise.all(
      Array.from({ length: 20 }, (_, i) => store.put(credentials({ installationId: i }))),
    );
    const got = await store.get(ref);
    expect(got.ok && typeof got.value.installationId).toBe("number");
    expect((await readdir(dir)).filter((f) => f.startsWith("."))).toEqual([]);

    // Make the rename fail: the target becomes a non-empty directory.
    const other = { ...ref, slug: "blocked-app" };
    const blocked = join(dir, "blocked-app@github.com.json");
    await mkdir(blocked, { mode: 0o700 });
    await writeFile(join(blocked, "keep"), "x");
    const put = await store.put(credentials({ slug: other.slug }));
    expect(put.ok ? "ok" : put.error.code).toBe("io_error");
    if (!put.ok) expect(put.error.message).not.toContain("test-key-material");
    expect((await readdir(dir)).filter((f) => f.startsWith("."))).toEqual([]);
    expect((await store.get(ref)).ok).toBe(true);
  });

  it("refuses slugs and hosts that could escape the directory", () => {
    for (const bad of [
      { host: "github.com", slug: "../etc" },
      { host: "github.com", slug: "a/b" },
      { host: "../..", slug: "app" },
      { host: "a/b", slug: "app" },
      { host: "GitHub.com", slug: "app" },
    ]) {
      expect(credentialFileName(bad).ok, JSON.stringify(bad)).toBe(false);
    }
  });

  it("rejects a file it did not write, without quoting it", async () => {
    await store.put(credentials());
    await writeFile(join(dir, fileName), '{"version":9,"privateKey":"test-leak"}', { mode: 0o600 });
    const got = await store.get(ref);
    expect(got.ok ? "ok" : got.error.code).toBe("invalid_file");
    if (!got.ok) expect(got.error.message).not.toContain("test-leak");
  });

  it("puts the default directory under the user's config home", () => {
    expect(defaultCredentialDir({}, "/home/u", "linux")).toBe(
      "/home/u/.config/agentrail/github-apps",
    );
    expect(defaultCredentialDir({ XDG_CONFIG_HOME: "/x/cfg" }, "/home/u", "darwin")).toBe(
      "/x/cfg/agentrail/github-apps",
    );
    expect(defaultCredentialDir({ XDG_CONFIG_HOME: "relative" }, "/home/u", "linux")).toBe(
      "/home/u/.config/agentrail/github-apps",
    );
    expect(
      defaultCredentialDir({ APPDATA: "C:\\Users\\u\\AppData\\Roaming" }, "C:\\Users\\u", "win32"),
    ).toBe("C:\\Users\\u\\AppData\\Roaming\\agentrail\\github-apps");
    expect(defaultCredentialDir({}, "C:\\Users\\u", "win32")).toBe(
      "C:\\Users\\u\\AppData\\Roaming\\agentrail\\github-apps",
    );
  });
});
