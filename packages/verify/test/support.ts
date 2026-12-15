/**
 * Test support: a local fixture repository, a fake GitHub serving its pull requests, and a small
 * `.factory/` parser (YAML, no `extends:`) for the verify package's own tests. The CLI's tests use
 * validate's real loader instead.
 */
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative } from "node:path";
import { promisify } from "node:util";
import type { FactorySpec, GateSpec, RunnerSpec } from "@agentrail/contracts";
import { createGitHubClient, type GitHubClient } from "@agentrail/github";
import {
  createFakeGitHub,
  type FakeFile,
  type FakePR,
  type FakeRepo,
} from "@agentrail/github/testing";
import { parse } from "yaml";
import type { FactoryConfig, LoadConfigResult } from "../src/index.ts";

const exec = promisify(execFile);
export const SLUG = "acme/widgets";
export const TOKEN = "test-token-verify";

export type Files = Record<string, string | null>;

/** A git repository on disk with a `main` branch; each `commit` returns the new commit id. */
export async function fixtureRepo(prefix = "sf-p1-12-repo-") {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  const env = {
    PATH: process.env.PATH,
    HOME: dir,
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
  };
  const git = async (args: string[]) =>
    (await exec("git", args, { cwd: dir, env, maxBuffer: 16 * 1024 * 1024 })).stdout;
  await git(["init", "--template=", "--initial-branch=main"]);
  return {
    dir,
    git,
    async commit(files: Files, message = "fixture") {
      for (const [path, content] of Object.entries(files)) {
        const abs = join(dir, path);
        if (content === null) await rm(abs, { force: true });
        else {
          await mkdir(dirname(abs), { recursive: true });
          await writeFile(abs, content);
        }
      }
      await git(["add", "-A"]);
      await git([
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.test",
        "commit",
        "--allow-empty",
        "-m",
        message,
      ]);
      return (await git(["rev-parse", "HEAD"])).trim();
    },
    /** Starts a branch at `from` (detached work is enough for fixtures). */
    async checkout(sha: string) {
      await git(["checkout", "--quiet", "--detach", sha]);
    },
    async dispose() {
      await rm(dir, { recursive: true, force: true });
    },
  };
}
export type FixtureRepo = Awaited<ReturnType<typeof fixtureRepo>>;

/** The fake GitHub's view of base...head, read from git. */
export async function prFiles(repo: FixtureRepo, base: string, head: string) {
  const numstat = (await repo.git(["diff", "--numstat", "-M", base, head])).trim();
  const status = (await repo.git(["diff", "--name-status", "-M", base, head])).trim();
  const files: FakeFile[] = [];
  const counts = new Map<string, [number, number]>();
  for (const line of numstat ? numstat.split("\n") : []) {
    const [a, d, ...rest] = line.split("\t");
    const path = rest[rest.length - 1] as string;
    counts.set(path, [Number(a), Number(d)]);
  }
  for (const line of status ? status.split("\n") : []) {
    const [code, first, second] = line.split("\t") as [string, string, string | undefined];
    const path = second ?? first;
    const [additions, deletions] = counts.get(path) ?? [0, 0];
    const kind = code.startsWith("A")
      ? "added"
      : code.startsWith("D")
        ? "removed"
        : code.startsWith("R")
          ? "renamed"
          : "modified";
    files.push({
      filename: path,
      status: kind,
      additions,
      deletions,
      patch: "@@ fixture @@",
      ...(kind === "renamed" ? { previous_filename: first } : {}),
    });
  }
  return { files, diff: await repo.git(["diff", base, head]) };
}

export type PrSpec = {
  number: number;
  base: string;
  head: string;
  labels?: string[];
  author?: { login: string; type: "User" | "Bot" };
  draft?: boolean;
  title?: string;
  body?: string;
};

export async function fakePull(repo: FixtureRepo, spec: PrSpec): Promise<FakePR> {
  const { files, diff } = await prFiles(repo, spec.base, spec.head);
  return {
    number: spec.number,
    title: spec.title ?? `Change ${spec.number}`,
    body: spec.body ?? "A fixture change.",
    draft: spec.draft ?? false,
    user: spec.author ?? { login: "octo-dev", type: "User" },
    labels: spec.labels ?? [],
    base: { ref: "main", sha: spec.base },
    head: { ref: `topic-${spec.number}`, sha: spec.head },
    files,
    diff,
  };
}

/**
 * GitHub's issue timeline, which the fake GitHub doesn't serve: `events` holds each PR's timeline
 * event names, oldest first. Wraps `fetch`; every other request goes to the fake.
 */
export function timelineFetch(
  events: Map<number, string[]>,
  next: (url: URL, init: RequestInit) => Promise<Response> = (url, init) => fetch(url, init),
) {
  return async (url: URL, init: RequestInit): Promise<Response> => {
    const m = /\/repos\/[^/]+\/[^/]+\/issues\/(\d+)\/timeline$/.exec(url.pathname);
    if (!m || (init.method ?? "GET") !== "GET") return next(url, init);
    const body = (events.get(Number(m[1])) ?? []).map((event, i) => ({ id: i + 1, event }));
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
}

export async function fakeGitHub(repo: FixtureRepo, pulls: FakePR[]) {
  const seed: FakeRepo = { slug: SLUG, cloneUrl: repo.dir, pulls, checks: [] };
  const fake = await createFakeGitHub({ repos: [seed] });
  const timelines = new Map<number, string[]>();
  return {
    fake,
    seed,
    timelines,
    /** Adds a `reopened` event to a PR's timeline. */
    reopen(number: number) {
      timelines.set(number, [...(timelines.get(number) ?? []), "closed", "reopened"]);
    },
    /** A fetch that serves the timeline and passes the rest to the fake. */
    fetch: timelineFetch(timelines),
    /**
     * A client with a writable test token, and the timeline route. `patch` rewrites PR JSON (the
     * fake has no `state`).
     */
    client(patch?: (pr: Record<string, unknown>) => void): GitHubClient {
      return createGitHubClient({
        baseUrl: fake.baseUrl,
        tokenProvider: { getToken: async () => ({ ok: true, value: TOKEN }) },
        maxRetries: 0,
        fetch: timelineFetch(timelines, async (url, init) => {
          const response = await fetch(url, init);
          if (!patch || (init.method ?? "GET") !== "GET" || !/\/pulls\/\d+$/.test(url.pathname))
            return response;
          const body = (await response.json()) as Record<string, unknown>;
          patch(body);
          return new Response(JSON.stringify(body), {
            status: response.status,
            headers: { "content-type": "application/json" },
          });
        }),
      });
    },
    async replace(pr: FakePR) {
      const pulls = seed.pulls as FakePR[];
      pulls.splice(
        pulls.findIndex((p) => p.number === pr.number),
        1,
        pr,
      );
    },
    close: () => fake.close(),
  };
}

/** The base `.factory/` every test starts from. `extra` adds or replaces files (null deletes). */
export function factoryFiles(extra: Files = {}): Files {
  return {
    ".factory/factory.yaml": `apiVersion: factory/v1beta1
kind: Factory
metadata: { name: fixture }
spec:
  intake:
    sources:
      - id: verify_prs
        type: github.pull_request
        filter: { labels: ["factory:verify"], authors: ["agent-*[bot]"] }
        admission: { ignore_bots: false }
        workflow: verify.pull-request
  pools:
    laptop:
      providers: [{ type: docker, isolation: container }]
  routing:
    - { default: laptop }
  defaults: { runner: fixture }
`,
    ".factory/workflows/verify.pull-request.yaml": `apiVersion: factory/v1beta1
kind: WorkflowTemplate
metadata: { name: verify.pull-request, domain: software, version: 1 }
spec:
  stages:
    - id: verify
      kind: gate
      gates: [protected_paths, diff_limits, tests]
  gates:
    diff_limits: { kind: builtin.diff_limits, max_files: 20, max_lines: 400, enforcement: hard_mandatory }
    tests: { kind: command, run: "{{ runner.verify_commands.test }}", timeout: 2m, enforcement: hard_mandatory }
`,
    ".factory/gates/protected_paths.yaml": `apiVersion: factory/v1beta1
kind: Gate
metadata: { name: protected_paths }
spec: { kind: builtin.protected_paths, enforcement: hard_mandatory }
`,
    ".factory/runners/fixture.yaml": `apiVersion: factory/v1beta1
kind: Runner
metadata: { name: fixture }
spec:
  verify_commands: { test: "sh ./check.sh" }
`,
    "check.sh": "grep -q '^ok$' status.txt\n",
    "status.txt": "ok\n",
    "src/app.txt": "one\n",
    ...extra,
  };
}

async function walk(dir: string): Promise<string[]> {
  const out: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const abs = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await walk(abs)));
    else out.push(abs);
  }
  return out;
}

/** A test-only `.factory/` parser: YAML documents by directory, no `extends:`, no validation. */
export async function parseFactoryDir(dir: string): Promise<LoadConfigResult> {
  const config: FactoryConfig = {
    factory: undefined as unknown as FactorySpec,
    workflows: [],
    gates: {},
    runners: {},
  };
  for (const abs of await walk(dir)) {
    const rel = relative(dir, abs).split("\\").join("/");
    if (!/\.ya?ml$/.test(rel)) continue;
    const doc = parse(await readFile(abs, "utf8")) as {
      metadata: { name: string; version?: number };
      spec: Record<string, unknown>;
    };
    if (rel === "factory.yaml") config.factory = doc.spec as FactorySpec;
    else if (rel.startsWith("workflows/"))
      config.workflows.push({
        name: doc.metadata.name,
        version: doc.metadata.version ?? 1,
        spec: doc.spec,
        complete: true,
      });
    else if (rel.startsWith("gates/")) config.gates[doc.metadata.name] = doc.spec as GateSpec;
    else if (rel.startsWith("runners/")) config.runners[doc.metadata.name] = doc.spec as RunnerSpec;
  }
  if (!config.factory) return { ok: false, error: "no factory.yaml" };
  return { ok: true, config };
}
