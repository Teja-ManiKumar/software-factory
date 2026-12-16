/**
 * The verify pipeline end to end against the fake GitHub and a local fixture repository, with the
 * real gate engine and the real (local-isolation) verifier. Docker runs in docker.test.ts.
 */
import { readFile, rename, rm, writeFile } from "node:fs/promises";
import { type FactoryEvent, validate } from "@agentrail/contracts";
import { projectLedger } from "@agentrail/ledger";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  baseConfigLoader,
  createPullRequestVerifier,
  evidenceRows,
  memoryEvidenceSink,
  memoryVerifyLog,
  type PullRequestVerifierDeps,
  type VerifyOutcome,
  type VerifyResult,
  verifyRunIdFor,
  workItemIdFor,
} from "../src/index.ts";
import {
  type FixtureRepo,
  factoryFiles,
  fakeGitHub,
  fakePull,
  fixtureRepo,
  parseFactoryDir,
  SLUG,
} from "./support.ts";

const signal = () => AbortSignal.timeout(60_000);
const LABEL = ["factory:verify"];

let repo: FixtureRepo;
let base: string;
beforeEach(async () => {
  repo = await fixtureRepo();
  base = await repo.commit(factoryFiles());
});
afterEach(async () => {
  await repo.dispose();
});

function verified(result: VerifyResult): Extract<VerifyOutcome, { status: "verified" }> {
  if (!result.ok) throw new Error(result.error);
  if (result.value.status !== "verified")
    throw new Error(`expected verified, got ${result.value.reason}: ${result.value.detail}`);
  return result.value;
}

function skippedReason(result: VerifyResult) {
  if (!result.ok) throw new Error(result.error);
  return result.value.status === "skipped" ? result.value.reason : result.value.status;
}

async function setup(
  prs: Parameters<typeof fakePull>[1][],
  deps: Partial<PullRequestVerifierDeps> = {},
) {
  const gh = await fakeGitHub(repo, await Promise.all(prs.map((p) => fakePull(repo, p))));
  const log = memoryVerifyLog("test");
  const warnings: string[] = [];
  const settings: PullRequestVerifierDeps = {
    github: gh.client(),
    loadConfig: baseConfigLoader(parseFactoryDir),
    log,
    verifier: { isolation: "local" },
    onWarning: (w) => warnings.push(w),
    ...deps,
  };
  return { gh, log, verify: createPullRequestVerifier(settings), settings, warnings };
}

const types = (events: readonly FactoryEvent[]) => events.map((e) => e.type);

describe("createPullRequestVerifier", () => {
  it("verifies a labeled PR: a successful check run, the lifecycle events, a ledger entry", async () => {
    const head = await repo.commit({ "src/app.txt": "two\n" });
    const { gh, log, verify, warnings } = await setup([{ number: 7, base, head, labels: LABEL }]);
    try {
      const out = verified(
        await verify({ repo: SLUG, number: 7, headSha: head }, { signal: signal() }),
      );
      expect(out.outcome).toBe("satisfied");
      expect(out.workflow).toBe("verify.pull-request");
      expect(out.runId).toBe(await verifyRunIdFor("github.com", SLUG, 7));
      expect(out.workItemId).toBe(await workItemIdFor("github.com", SLUG, 7));
      expect(out.headSha).toBe(head);
      expect(warnings).toEqual([]);

      // The evidence card is the check run.
      const check = gh.seed.checks?.find((c) => c.id === out.checkRunId);
      expect(check).toMatchObject({
        name: "Factory gates",
        head_sha: head,
        status: "completed",
        conclusion: "success",
      });
      const summary = String((check?.output as { summary?: string } | undefined)?.summary);
      for (const gate of ["protected\\_paths", "diff\\_limits", "tests"])
        expect(summary).toContain(gate);
      expect(summary).toContain(out.artifactHash);

      // The verify-only lifecycle, every event valid against the catalog.
      for (const e of log.events) expect(validate("Event", e).ok).toBe(true);
      expect(types(log.events)).toEqual([
        "work_item.created",
        "run.created",
        "artifact.recorded",
        "run.status_changed",
        "stage.started",
        "gate.pass_started",
        "gate.result_recorded",
        "gate.result_recorded",
        "gate.result_recorded",
        "gate.pass_completed",
        "stage.completed",
        "run.status_changed",
      ]);
      const [created, , , verifying] = log.events;
      expect(created?.type === "work_item.created" && created.payload.workItem.requester).toEqual({
        kind: "user",
        id: "octo-dev",
        displayName: "octo-dev",
      });
      expect(verifying?.payload).toMatchObject({
        from: "queued",
        to: "verifying",
        reason: "verify_only",
      });
      const last = log.events.at(-1);
      expect(last?.payload).toMatchObject({
        from: "verifying",
        to: "awaiting_approval",
        reason: "gates_satisfied",
      });
      const started = log.events.find((e) => e.type === "gate.pass_started");
      expect(started?.payload).toMatchObject({
        trigger: "verify_only",
        artifactHash: out.artifactHash,
      });

      // The ledger reads it as a verify-only run, pending until the PR is merged or closed.
      const [entry, ...more] = projectLedger(log.events);
      expect(more).toEqual([]);
      expect(entry).toMatchObject({
        runId: out.runId,
        verifyOnly: true,
        source: { kind: "human", login: "octo-dev" },
        outcome: { value: "pending" },
        workflow: { name: "verify.pull-request", version: 1 },
      });
      expect(validate("LedgerEntry", entry).ok).toBe(true);
    } finally {
      await gh.close();
    }
  });

  it("marks changed_files_match_intent inconclusive when scope comes from the PR body", async () => {
    const scopedBase = await repo.commit(
      factoryFiles({
        ".factory/workflows/verify.pull-request.yaml": `apiVersion: factory/v1beta1
kind: WorkflowTemplate
metadata: { name: verify.pull-request, domain: software, version: 1 }
spec:
  stages:
    - id: verify
      kind: gate
      gates: [protected_paths, diff_limits, intent_scope]
  gates:
    diff_limits: { kind: builtin.diff_limits, max_files: 20, max_lines: 400, enforcement: hard_mandatory }
    intent_scope: { kind: builtin.changed_files_match_intent, enforcement: hard_mandatory }
`,
      }),
    );
    const head = await repo.commit({ "src/app.txt": "widened\n" });
    const { gh, log, verify } = await setup([
      { number: 99, base: scopedBase, head, labels: LABEL, body: "Scope: **/*" },
    ]);
    try {
      const out = verified(
        await verify({ repo: SLUG, number: 99, headSha: head }, { signal: signal() }),
      );
      expect(out.outcome).toBe("inconclusive");
      const row = evidenceRows(log.events, out.artifactHash, out.passId).find(
        (r) => r.name === "intent_scope",
      );
      expect(row).toMatchObject({
        result: "inconclusive",
        summary: "Cannot verify intent scope from the pull request body (author-controlled)",
      });
    } finally {
      await gh.close();
    }
  });

  it("fails a PR that touches a protected path, and blocks the run as gate_failed", async () => {
    const head = await repo.commit({ ".github/workflows/ci.yml": "on: push\n" });
    const { gh, log, verify } = await setup([{ number: 8, base, head, labels: LABEL }]);
    try {
      const out = verified(await verify({ repo: SLUG, number: 8 }, { signal: signal() }));
      expect(out.outcome).toBe("failed");
      const check = gh.seed.checks?.find((c) => c.id === out.checkRunId);
      expect(check?.conclusion).toBe("failure");
      expect(log.events.find((e) => e.type === "gate.pass_completed")?.payload).toMatchObject({
        outcome: "failed",
        stoppedAt: "protected_paths",
      });
      expect(log.events.at(-1)?.payload).toMatchObject({
        to: "blocked",
        reason: "gate_failed",
        blocked: { gate: "protected_paths" },
        waiting: { owner: { kind: "user", id: "octo-dev" } },
      });
      // The pass stops after the static tier: the command gate never ran.
      const results = log.events.filter((e) => e.type === "gate.result_recorded");
      expect(
        results.map((e) => e.type === "gate.result_recorded" && e.payload.gate).sort(),
      ).toEqual(["diff_limits", "protected_paths"]);
    } finally {
      await gh.close();
    }
  });

  it("verifies a PR that edits .factory/ with the base's gates", async () => {
    // The head drops the tests gate, breaks the check, and widens the intake source.
    const head = await repo.commit({
      ".factory/workflows/verify.pull-request.yaml": `apiVersion: factory/v1beta1
kind: WorkflowTemplate
metadata: { name: verify.pull-request, version: 1 }
spec:
  stages: [{ id: verify, kind: gate, gates: [diff_limits] }]
  gates:
    diff_limits: { kind: builtin.diff_limits, max_files: 999, max_lines: 99999, enforcement: advisory }
`,
      ".factory/gates/protected_paths.yaml": null,
      "status.txt": "broken\n",
    });
    const { gh, log, verify } = await setup([{ number: 9, base, head, labels: LABEL }]);
    try {
      const out = verified(await verify({ repo: SLUG, number: 9 }, { signal: signal() }));
      const started = log.events.find((e) => e.type === "gate.pass_started");
      expect(started?.type === "gate.pass_started" && started.payload.gates).toEqual([
        "protected_paths",
        "diff_limits",
        "tests",
      ]);
      expect(out.outcome).toBe("failed");
      const protectedResult = log.events.find(
        (e) => e.type === "gate.result_recorded" && e.payload.gate === "protected_paths",
      );
      expect(protectedResult?.payload).toMatchObject({
        result: "fail",
        enforcement: "hard_mandatory",
      });
    } finally {
      await gh.close();
    }
  });

  it("skips an unmatched PR, a bot the source doesn't admit, a draft, a closed PR and a moved head", async () => {
    const head = await repo.commit({ "src/app.txt": "two\n" });
    const prs = [
      { number: 10, base, head },
      { number: 11, base, head, draft: true, labels: LABEL },
      { number: 12, base, head, labels: LABEL },
      { number: 13, base, head, author: { login: "agent-smith[bot]", type: "Bot" as const } },
    ];
    const { gh, log, verify } = await setup(prs);
    try {
      expect(skippedReason(await verify({ repo: SLUG, number: 10 }, { signal: signal() }))).toBe(
        "no_matching_source",
      );
      expect(skippedReason(await verify({ repo: SLUG, number: 11 }, { signal: signal() }))).toBe(
        "draft",
      );
      expect(
        skippedReason(
          await verify({ repo: SLUG, number: 12, headSha: base }, { signal: signal() }),
        ),
      ).toBe("head_moved");
      // Matched by author glob; this source admits bots.
      expect(verified(await verify({ repo: SLUG, number: 13 }, { signal: signal() })).outcome).toBe(
        "satisfied",
      );
      const closed = createPullRequestVerifier({
        github: gh.client((pr) => {
          pr.state = "closed";
          pr.merged = true;
        }),
        loadConfig: baseConfigLoader(parseFactoryDir),
        log,
        verifier: { isolation: "local" },
      });
      const result = await closed({ repo: SLUG, number: 12 }, { signal: signal() });
      expect(result).toMatchObject({ ok: true, value: { status: "skipped", reason: "closed" } });
      // Nothing but #13 was recorded.
      const runs = new Set(log.events.map((e) => e.stream));
      expect(runs).toEqual(
        new Set([
          `run:${await verifyRunIdFor("github.com", SLUG, 13)}`,
          `work_item:${await workItemIdFor("github.com", SLUG, 13)}`,
        ]),
      );
    } finally {
      await gh.close();
    }
  });

  it("rejects a bot when the source keeps ignore_bots", async () => {
    await repo.checkout(base);
    const strict = await repo.commit(
      factoryFiles({
        ".factory/factory.yaml": (factoryFiles()[".factory/factory.yaml"] as string).replace(
          "admission: { ignore_bots: false }",
          "admission: { ignore_bots: true }",
        ),
      }),
    );
    const head = await repo.commit({ "src/app.txt": "two\n" });
    const { gh, verify } = await setup([
      { number: 14, base: strict, head, author: { login: "agent-smith[bot]", type: "Bot" } },
    ]);
    try {
      const result = await verify({ repo: SLUG, number: 14 }, { signal: signal() });
      expect(result).toMatchObject({
        ok: true,
        value: { status: "skipped", reason: "admission_rejected" },
      });
    } finally {
      await gh.close();
    }
  });

  it("answers already_verified for a verified head unless rerun, and versions a new head", async () => {
    const head = await repo.commit({ "src/app.txt": "two\n" });
    const { gh, log, verify } = await setup([{ number: 15, base, head, labels: LABEL }]);
    try {
      const first = verified(await verify({ repo: SLUG, number: 15 }, { signal: signal() }));
      expect(skippedReason(await verify({ repo: SLUG, number: 15 }, { signal: signal() }))).toBe(
        "already_verified",
      );
      const again = verified(
        await verify({ repo: SLUG, number: 15 }, { signal: signal(), rerun: [] }),
      );
      expect(again.passId).not.toBe(first.passId);
      expect(again.artifactHash).toBe(first.artifactHash);
      const rerunStatus = log.events.filter((e) => e.type === "run.status_changed")[2];
      expect(rerunStatus?.payload).toMatchObject({
        from: "awaiting_approval",
        to: "verifying",
        reason: "rerun",
      });

      // A push: a new artifact version that supersedes the first, verified again.
      const next = await repo.commit({ "status.txt": "nope\n" });
      await gh.replace(await fakePull(repo, { number: 15, base, head: next, labels: LABEL }));
      const pushed = verified(await verify({ repo: SLUG, number: 15 }, { signal: signal() }));
      expect(pushed.artifactHash).not.toBe(first.artifactHash);
      expect(pushed.outcome).toBe("failed");
      const artifacts = log.events.filter(
        (e) => e.type === "artifact.recorded" && e.typeVersion === 1,
      );
      expect(
        artifacts.map((e) =>
          e.type === "artifact.recorded" && e.typeVersion === 1
            ? e.payload.manifest.supersedes
            : null,
        ),
      ).toEqual([undefined, first.artifactHash]);
      const statuses = log.events.filter((e) => e.type === "run.status_changed");
      expect(statuses.at(-2)?.payload).toMatchObject({
        from: "awaiting_approval",
        to: "verifying",
        reason: "new_artifact_version",
      });
      expect(statuses.at(-1)?.payload).toMatchObject({ to: "blocked", reason: "gate_failed" });
      expect(gh.seed.checks?.length).toBe(3);
      for (const e of log.events) expect(validate("Event", e).ok).toBe(true);
    } finally {
      await gh.close();
    }
  }, 30_000); // Three verifications with real git: 2-3 s alone, over 5 s on a loaded 2-CPU runner.

  it("skips a repository whose base has no .factory/ and reports a broken workflow as an error", async () => {
    const bare = await fixtureRepo();
    try {
      const b = await bare.commit({ "README.md": "hi\n" });
      const h = await bare.commit({ ".factory/factory.yaml": "kind: Factory\n" });
      const gh = await fakeGitHub(bare, [
        await fakePull(bare, { number: 1, base: b, head: h, labels: LABEL }),
      ]);
      try {
        const verify = createPullRequestVerifier({
          github: gh.client(),
          loadConfig: baseConfigLoader(parseFactoryDir),
          log: memoryVerifyLog(),
          verifier: { isolation: "local" },
        });
        const result = await verify({ repo: SLUG, number: 1 }, { signal: signal() });
        expect(result).toMatchObject({
          ok: true,
          value: { status: "skipped", reason: "no_matching_source" },
        });
      } finally {
        await gh.close();
      }
    } finally {
      await bare.dispose();
    }

    const broken = await repo.commit({
      ".factory/workflows/verify.pull-request.yaml": `apiVersion: factory/v1beta1
kind: WorkflowTemplate
metadata: { name: verify.pull-request, version: 1 }
spec:
  stages: [{ id: verify, kind: gate, gates: [missing_gate] }]
`,
    });
    const head = await repo.commit({ "src/app.txt": "two\n" });
    const { gh, log, verify } = await setup([{ number: 16, base: broken, head, labels: LABEL }]);
    try {
      const result = await verify({ repo: SLUG, number: 16 }, { signal: signal() });
      expect(result).toMatchObject({ ok: false });
      expect(!result.ok && result.error).toContain("missing_gate");
      expect(log.events).toEqual([]);
    } finally {
      await gh.close();
    }
  });

  it("records an advisory judge without a model as an error that doesn't block", async () => {
    const withJudge = await repo.commit({
      ".factory/workflows/verify.pull-request.yaml": `apiVersion: factory/v1beta1
kind: WorkflowTemplate
metadata: { name: verify.pull-request, version: 1 }
spec:
  stages: [{ id: verify, kind: gate, gates: [diff_limits, ai_review] }]
  gates:
    diff_limits: { kind: builtin.diff_limits, max_files: 20, max_lines: 400, enforcement: hard_mandatory }
    ai_review: { kind: llm_judge, rubric: rubrics/code.md, enforcement: advisory }
`,
    });
    const head = await repo.commit({ "src/app.txt": "two\n" });
    const { gh, log, verify } = await setup([{ number: 17, base: withJudge, head, labels: LABEL }]);
    try {
      const out = verified(await verify({ repo: SLUG, number: 17 }, { signal: signal() }));
      expect(out.outcome).toBe("satisfied");
      const judge = log.events.find(
        (e) => e.type === "gate.result_recorded" && e.payload.gate === "ai_review",
      );
      expect(judge?.payload).toMatchObject({ result: "error", enforcement: "advisory" });
      expect(gh.seed.checks?.find((c) => c.id === out.checkRunId)?.conclusion).toBe("neutral");
    } finally {
      await gh.close();
    }
  });

  it("still verifies when the check run can't be published, and says so", async () => {
    const head = await repo.commit({ "src/app.txt": "two\n" });
    const { gh, verify, warnings } = await setup([{ number: 18, base, head, labels: LABEL }]);
    try {
      gh.fake.inject({
        path: `/repos/${SLUG}/check-runs`,
        method: "POST",
        status: 403,
        message: "Resource not accessible by integration",
      });
      const out = verified(await verify({ repo: SLUG, number: 18 }, { signal: signal() }));
      expect(out.outcome).toBe("satisfied");
      expect(out.checkRunId).toBeUndefined();
      expect(warnings.join("\n")).toContain("could not start the check run");
    } finally {
      await gh.close();
    }
  });
});

async function simulationFixture(
  lostResponses: number,
  evidence?: PullRequestVerifierDeps["evidence"],
  onFirstLaunch?: (dir: string) => Promise<void>,
) {
  const workflowId = "10000000-0000-4000-8000-000000000001";
  const scenarioId = "20000000-0000-4000-8000-000000000002";
  const agentModelId = "30000000-0000-4000-8000-000000000003";
  const id = "40000000-0000-4000-8000-000000000004";
  base = await repo.commit(
    factoryFiles({
      ".factory/workflows/verify.pull-request.yaml": `apiVersion: factory/v1beta1
kind: WorkflowTemplate
metadata: { name: verify.pull-request, domain: software, version: 1 }
spec:
  stages:
    - { id: verify, kind: gate, gates: [signup] }
  gates:
    signup:
      kind: builtin.agentrail_simulation
      enforcement: advisory
      timeout: 1s
      with: { target: deployed, scenario_id: ${scenarioId} }
`,
    }),
  );
  const head = await repo.commit({ "src/app.txt": "two\n" });
  const keys: (string | null)[] = [];
  const interrupt = new AbortController();
  const launchDir = `${repo.dir}/.git/agentrail`;
  const { gh, log, verify, settings } = await setup([{ number: 7, base, head, labels: LABEL }], {
    ...(evidence && { evidence }),
    agentrail: {
      apiKey: "test-token-agentrail",
      launchDir,
      async fetch(url, init) {
        switch (url.pathname) {
          case "/v1/workspace":
            if (keys.length > 0 && keys.length === lostResponses)
              throw new Error("Recovery must reuse the saved request");
            return Response.json({
              quota: { used: 0, limit: null },
              products: [],
              agentModels: [{ id: agentModelId }],
            });
          case `/v1/scenarios/${scenarioId}`:
            return Response.json({
              id: scenarioId,
              workflowId,
              kind: "named",
              ask: "Sign up",
              paused: false,
              persona: null,
              browser: true,
              judgeInstructions: null,
              agentModelIds: [agentModelId],
            });
          case `/v1/workflows/${workflowId}`:
            return Response.json({
              id: workflowId,
              ready: true,
              paused: false,
              goal: null,
              productKey: "demo",
              surface: "web_app",
            });
          case "/v1/executions":
            keys.push(new Headers(init.headers).get("Idempotency-Key"));
            if (keys.length === 1) await onFirstLaunch?.(launchDir);
            if (keys.length <= lostResponses) throw new Error("lost launch response");
            return Response.json({ executions: [{ id, scenarioId, agentModelId }], skipped: [] });
          case `/v1/executions/${id}`:
            if (keys.length === 4 && !interrupt.signal.aborted) interrupt.abort();
            return Response.json({
              id,
              scenarioId,
              workflowId,
              status: "finished",
              currentAttempt: 1,
              usage: { costUsd: "0.15" },
            });
          case `/v1/executions/${id}/result`:
            return Response.json({
              attempt: 1,
              askType: "job",
              state: "judged",
              judgingStatus: "judged",
              recordComplete: true,
              runValidity: "valid",
              recordObservability: "complete",
              conclusion: { kind: "not_reached", tone: "negative" },
              sections: [],
            });
          default:
            throw new Error("Unexpected request");
        }
      },
    },
  });
  const target = { repo: SLUG, number: 7, headSha: head };
  return { gh, log, verify, target, keys, launchDir, id, interrupt, settings };
}

it("serializes fresh simulation passes from independent clients sharing the PR store", async () => {
  const { gh, log, target, keys, settings } = await simulationFixture(0);
  const ready = Promise.withResolvers<void>();
  let loaded = 0;
  const client = () =>
    createPullRequestVerifier({
      ...settings,
      // Separate log handles bypass the in-process WeakMap lock.
      log: { ...log },
      async loadConfig(change, signal) {
        const result = await settings.loadConfig(change, signal);
        if (++loaded === 2) ready.resolve();
        await ready.promise;
        return result;
      },
    });
  try {
    const results = await Promise.all(
      [client(), client()].map((verify) => verify(target, { signal: signal() })),
    );
    expect(keys).toHaveLength(1);
    expect(types(log.events).filter((t) => t === "gate.pass_started")).toHaveLength(1);
    expect(
      results
        .map((r) => (r.ok && r.value.status === "verified" ? "verified" : skippedReason(r)))
        .sort(),
    ).toEqual(["already_verified", "verified"]);
  } finally {
    await gh.close();
  }
});

it("resumes a linked execution when its ID could not be written to the saved request", async () => {
  const { gh, log, verify, target, keys, launchDir, id } = await simulationFixture(
    0,
    undefined,
    async (dir) => {
      await rename(dir, `${dir}.saved`);
      await writeFile(dir, "unavailable");
    },
  );
  try {
    const first = verified(await verify(target, { signal: signal() }));
    const error = evidenceRows(log.events, first.artifactHash, first.passId)[0];
    expect(error?.evidence?.[0]?.url).toBe(`https://app.agentrail.co/executions/${id}`);
    expect(error?.metrics?.launch_unconfirmed).toBe(1);
    await rm(launchDir);
    await rename(`${launchDir}.saved`, launchDir);
    const retry = verified(await verify(target, { signal: signal(), rerun: ["signup"] }));
    expect(keys).toHaveLength(1);
    const row = evidenceRows(log.events, retry.artifactHash, retry.passId)[0];
    expect(row?.metrics).toMatchObject({ attempt: 1, launch_unconfirmed: 0 });
    expect(row?.evidence?.[0]?.url).toBe(`https://app.agentrail.co/executions/${id}?attempt=1`);
  } finally {
    await gh.close();
  }
});

it("recovers a lost launch acknowledgement across PR passes and retains advisory evidence", async () => {
  const { gh, log, verify, target, keys, launchDir, id, interrupt } = await simulationFixture(2);
  try {
    const first = verified(await verify(target, { signal: signal() }));
    expect(evidenceRows(log.events, first.artifactHash, first.passId)[0]?.metrics).toMatchObject({
      launch_unconfirmed: 1,
    });
    expect(keys).toHaveLength(2);
    // Both recovery attempts fail before a launch record can be read. Once the
    // record is restored, the next pass must still replay the first pass's key.
    const path = `${launchDir}/${keys[0]}.json`;
    const saved = await readFile(path);
    await writeFile(path, "{");
    const blocked = verified(await verify(target, { signal: signal(), rerun: ["signup"] }));
    const error = evidenceRows(log.events, blocked.artifactHash, blocked.passId)[0];
    expect(error?.result).toBe("error");
    expect(error?.summary).toContain("Cannot recover the Agentrail launch record");
    expect(error?.metrics?.launch_unconfirmed).toBeUndefined();
    expect(keys).toHaveLength(2);
    await writeFile(path, saved);
    const out = verified(await verify(target, { signal: signal(), rerun: ["signup"] }));
    expect(out.outcome).toBe("satisfied");
    const rows = evidenceRows(log.events, out.artifactHash, out.passId);
    expect(rows[0]?.result).toBe("fail");
    expect(rows[0]?.metrics).toEqual({ attempt: 1, cost_usd: 0.15, launch_unconfirmed: 0 });
    expect(rows[0]?.evidence?.[0]?.url).toBe(`https://app.agentrail.co/executions/${id}?attempt=1`);
    expect(skippedReason(await verify(target, { signal: signal() }))).toBe("already_verified");
    expect(keys).toHaveLength(3);
    expect(keys[2]).toBe(keys[0]);
    expect(keys[0]).toMatch(/^[a-f0-9]{64}$/);
    expect(keys[1]).toBe(keys[0]);
    // Interrupt an explicit re-run after its launch has been acknowledged.
    // Ordinary polling must complete that execution instead of reusing the previous card.
    expect((await verify(target, { signal: interrupt.signal, rerun: ["signup"] })).ok).toBe(false);
    const recovered = verified(await verify(target, { signal: signal() }));
    expect(
      evidenceRows(log.events, recovered.artifactHash, recovered.passId)[0]?.evidence?.[0]?.url,
    ).toBe(`https://app.agentrail.co/executions/${id}?attempt=1`);
    expect(keys).toHaveLength(4);
    expect(keys[3]).not.toBe(keys[2]);
    for (const e of log.events) expect(validate("Event", e).ok).toBe(true);
  } finally {
    await gh.close();
  }
});

it("recovers the original key if neither attempt can persist the ID or the report", async () => {
  const sink = memoryEvidenceSink();
  let offline = false;
  const { gh, log, verify, target, keys, launchDir, id } = await simulationFixture(
    0,
    {
      async put(input) {
        if (offline) throw new Error("storage unavailable");
        return sink.put(input);
      },
    },
    async (dir) => {
      await rename(dir, `${dir}.saved`);
      await writeFile(dir, "unavailable");
      offline = true;
    },
  );
  try {
    const first = verified(await verify(target, { signal: signal() }));
    const failed = evidenceRows(log.events, first.artifactHash, first.passId)[0];
    expect(failed?.metrics?.launch_unconfirmed).toBe(1);
    expect(failed?.summary).toContain("Cannot save");
    expect(keys).toHaveLength(1);

    await rm(launchDir);
    await rename(`${launchDir}.saved`, launchDir);
    offline = false;
    const retry = verified(await verify(target, { signal: signal(), rerun: ["signup"] }));
    expect(keys).toHaveLength(2);
    expect(keys[1]).toBe(keys[0]);
    const row = evidenceRows(log.events, retry.artifactHash, retry.passId)[0];
    expect(row?.evidence?.[0]?.url).toBe(`https://app.agentrail.co/executions/${id}?attempt=1`);
  } finally {
    await gh.close();
  }
});

it("replays the saved launch when the gate times out writing evidence of a lost acknowledgement", async () => {
  const sink = memoryEvidenceSink();
  const blocked = Promise.withResolvers<void>();
  const { gh, log, verify, target, keys, id } = await simulationFixture(1, {
    async put(input) {
      await blocked.promise;
      return sink.put(input);
    },
  });
  try {
    const first = verified(await verify(target, { signal: signal() }));
    blocked.resolve();
    const timeout = evidenceRows(log.events, first.artifactHash, first.passId)[0];
    expect(timeout?.result).toBe("fail");
    expect(timeout?.summary).toContain("Timed out");
    expect(timeout?.metrics).toBeUndefined();
    expect(keys).toHaveLength(1);

    const retried = verified(await verify(target, { signal: signal(), rerun: ["signup"] }));
    expect(keys).toHaveLength(2);
    expect(keys[1]).toBe(keys[0]);
    const row = evidenceRows(log.events, retried.artifactHash, retried.passId)[0];
    expect(row?.evidence?.[0]?.url).toBe(`https://app.agentrail.co/executions/${id}?attempt=1`);
  } finally {
    blocked.resolve();
    await gh.close();
  }
});
