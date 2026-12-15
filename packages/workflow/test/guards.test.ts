// The guards, most ported from packages/runs (Phase 0's machine), on catalog events; plus crash
// recovery, duplicate effect delivery, timers, effect retries and approval invalidation.
import type { FactoryEvent, Principal } from "@agentrail/contracts";
import { describe, expect, it } from "vitest";
import {
  type AgentStageExecutor,
  type AgentStageOutcome,
  type ApprovalPolicies,
  createScheduler,
  type FactoryDocument,
  SYSTEM,
  scriptedExecutor,
  simpleApprovalPolicies,
} from "../src/index.ts";
import {
  autoSetupOptions,
  compileWith,
  owner,
  REPO,
  requester,
  reviewer,
  setup,
} from "./fixture.ts";

const ofType = <T extends FactoryEvent["type"]>(events: FactoryEvent[], type: T) =>
  events.filter((e): e is Extract<FactoryEvent, { type: T }> => e.type === type);

const DAY = 86_400_000;
const repoInfo = async (slug: string) => ({
  ok: true as const,
  value: {
    cloneUrl: `https://github.example/${slug}.git`,
    baseRef: "main",
    baseSha: "a".repeat(40),
  },
});

describe("separation of duties and bindings", () => {
  it("refuses the requester, stale bindings, missing comments and non-people on a change review", async () => {
    const t = await setup();
    const runId = await t.submit();
    await t.drain();
    const v = await t.view(runId);
    const a = v.approvals[`${runId}:review:1:approval`];
    if (!a) throw new Error("no review approval");
    expect(await t.decide(runId, "approve", requester)).toMatchObject({
      ok: false,
      error: { code: "separation_of_duties" },
    });
    const stale = [{ name: "change", hash: `sha256:${"1".repeat(64)}` }];
    expect(
      await t.act(runId, {
        kind: "decide",
        approvalId: a.approvalId,
        decision: "approve",
        bindsTo: stale,
      }),
    ).toMatchObject({
      ok: false,
      error: { code: "stale_binding" },
    });
    expect(await t.decide(runId, "request_changes", reviewer)).toMatchObject({
      ok: false,
      error: { code: "reason_required" },
    });
    expect(
      await t.act(runId, {
        kind: "decide",
        approvalId: "nope",
        decision: "approve",
        bindsTo: a.bindsTo,
      }),
    ).toMatchObject({
      ok: false,
      error: { code: "not_applicable" },
    });
    const bot: Principal = { kind: "bot", id: "factory[bot]" };
    expect(await t.decide(runId, "approve", bot)).toMatchObject({
      ok: false,
      error: { code: "not_eligible" },
    });
    expect((await t.decide(runId, "approve", reviewer)).ok).toBe(true);
  });

  it("keeps the workflow's exclusions even when the policy implementation would let anyone approve", async () => {
    const permissive: ApprovalPolicies = {
      open: () => ({
        ok: true,
        value: {
          quorum: [{ group: "anyone", required: 1, eligible: [requester, reviewer] }],
          excluded: [],
          timers: [],
        },
      }),
      decide: (state, decision) => ({
        accepted: true,
        state: { ...state, status: "satisfied" },
        closed: decision.decision === "approve" ? "satisfied" : "rejected",
      }),
    };
    const t = await setup({ approvals: permissive });
    const runId = await t.submit();
    await t.drain();
    expect(await t.decide(runId, "approve", requester)).toMatchObject({
      ok: false,
      error: { code: "separation_of_duties" },
    });
    expect((await t.decide(runId, "approve", reviewer)).ok).toBe(true);
  });

  it("checks bindings as a multiset on the workflow floor, refusing duplicates", async () => {
    const permissive: ApprovalPolicies = {
      open: () => ({
        ok: true,
        value: {
          quorum: [{ group: "anyone", required: 1, eligible: [reviewer] }],
          excluded: [],
          timers: [],
        },
      }),
      decide: (state, decision) => ({
        accepted: true,
        state: { ...state, status: "satisfied" },
        closed: decision.decision === "approve" ? "satisfied" : "rejected",
      }),
    };
    const factory = await compileWith([
      {
        file: ".factory/workflows/two-bindings.yaml",
        data: {
          apiVersion: "factory/v1beta1",
          kind: "WorkflowTemplate",
          metadata: { name: "dev.two-bindings", version: 1 },
          extends: "dev.issue-to-pr@1",
          spec: {
            approvals: {
              review: { binds_to: ["triage", "change"] },
            },
          },
        },
      },
    ]);
    const t = await setup({ factory, approvals: permissive });
    const runId = await t.submit({ workflow: "dev.two-bindings" });
    await t.drain();
    const a = (await t.view(runId)).approvals[`${runId}:review:1:approval`];
    if (a?.bindsTo.length !== 2) throw new Error("expected a two-binding review approval");
    const [first, second] = a.bindsTo;
    if (!first || !second) throw new Error("missing bindings");
    expect(
      await t.act(runId, {
        kind: "decide",
        approvalId: a.approvalId,
        decision: "approve",
        bindsTo: [first, first],
      }),
    ).toMatchObject({
      ok: false,
      error: { code: "stale_binding" },
    });
    expect(
      await t.act(runId, {
        kind: "decide",
        approvalId: a.approvalId,
        decision: "approve",
        bindsTo: [second, first],
      }),
    ).toMatchObject({ ok: true });
  });

  it("refuses expired, wrong-approval, and mis-bound decisions in simpleApprovalPolicies", () => {
    const policies = simpleApprovalPolicies({ approvers: [reviewer] });
    const change = { name: "change", hash: `sha256:${"a".repeat(64)}` };
    const spec = { name: "spec", hash: `sha256:${"b".repeat(64)}` };
    const staleChange = { name: "change", hash: `sha256:${"c".repeat(64)}` };
    const parties = {
      requester,
      initiator: requester,
      agent: { kind: "bot" as const, id: "factory[bot]" },
    };
    const now = 1_700_000_000_000;
    const opened = policies.open({
      runId: "run_1",
      stage: { id: "review", attempt: 1 },
      approvalId: "apr_1",
      policyName: "review",
      policy: {
        approvers: { static: [`user:${reviewer.id}`] },
        count: 1,
        binds_to: ["change", "spec"],
        timeout: { expire_after: "1h" },
      },
      bindsTo: [change, spec],
      parties,
      resolverInputs: { owner },
      now,
    });
    if (!opened.ok) throw new Error(opened.error.message);
    const state = {
      approvalId: "apr_1",
      bindsTo: [change, spec],
      opened: opened.value,
      decisions: [],
      status: "open" as const,
    };
    const baseDecision = {
      approvalId: "apr_1",
      actor: reviewer,
      decision: "approve" as const,
      channel: "web" as const,
      bindsTo: [change, spec],
      at: now + 1000,
    };
    const expiresAt = opened.value.expiresAt as number;
    expect(policies.decide(state, { ...baseDecision, at: expiresAt }, parties)).toMatchObject({
      accepted: false,
      code: "not_open",
    });
    expect(policies.decide(state, { ...baseDecision, at: expiresAt + 1 }, parties)).toMatchObject({
      accepted: false,
      code: "not_open",
    });
    expect(
      policies.decide(state, { ...baseDecision, approvalId: "apr_other" }, parties),
    ).toMatchObject({
      accepted: false,
      code: "stale_binding",
    });
    expect(
      policies.decide(state, { ...baseDecision, bindsTo: [change, change] }, parties),
    ).toMatchObject({
      accepted: false,
      code: "stale_binding",
    });
    expect(
      policies.decide(state, { ...baseDecision, bindsTo: [staleChange, spec] }, parties),
    ).toMatchObject({
      accepted: false,
      code: "stale_binding",
    });
    expect(
      policies.decide(state, { ...baseDecision, bindsTo: [spec, change] }, parties),
    ).toMatchObject({
      accepted: true,
      closed: "satisfied",
    });
  });

  it("retries a landed action by its key without acting twice", async () => {
    const t = await setup();
    const runId = await t.submit();
    await t.drain();
    const v = await t.view(runId);
    const a = v.approvals[`${runId}:review:1:approval`];
    if (!a) throw new Error("no approval");
    const action = {
      kind: "decide",
      approvalId: a.approvalId,
      decision: "approve",
      bindsTo: a.bindsTo,
    } as const;
    expect((await t.coordinator.act(runId, action, reviewer, "same-key")).ok).toBe(true);
    expect((await t.coordinator.act(runId, action, reviewer, "same-key")).ok).toBe(true);
    expect(await t.coordinator.act(runId, action, reviewer, "other-key")).toMatchObject({
      ok: false,
      error: { code: "already_decided" },
    });
    expect(ofType(await t.events(runId), "approval.decided")).toHaveLength(1);
  });

  it("strikes out a satisfied approval when a new version of what it binds arrives", async () => {
    const docs: FactoryDocument[] = [
      {
        file: ".factory/workflows/secure.yaml",
        data: {
          apiVersion: "factory/v1beta1",
          kind: "WorkflowTemplate",
          metadata: { name: "secure.change", version: 1 },
          spec: {
            artifacts: { change: { type: "git/change" } },
            stages: [
              {
                id: "implement",
                kind: "agent",
                permissions: "workspace_write",
                outputs: ["change"],
              },
              { id: "security_review", kind: "approval", policy: "security" },
              { id: "review", kind: "approval", policy: "review" },
              {
                id: "merge",
                kind: "effect",
                effector: "github.merge_pull_request",
                input: "change",
              },
            ],
            approvals: {
              security: { approvers: { static: ["user:reviewer"] }, binds_to: "change" },
              review: { approvers: { static: ["user:reviewer"] }, binds_to: "change" },
            },
          },
        },
      },
    ];
    const t = await setup({ docs });
    const runId = await t.submit({ workflow: "secure.change" });
    await t.drain();
    await t.decide(runId, "approve");
    await t.drain();
    expect((await t.view(runId)).current).toMatchObject({
      kind: "approval",
      stage: { id: "review" },
    });
    await t.decide(runId, "request_changes", reviewer, "Rename the flag.");
    await t.drain();
    let v = await t.view(runId);
    const invalidated = ofType(await t.events(runId), "approval.invalidated")[0]?.payload;
    expect(invalidated).toMatchObject({
      approvalId: `${runId}:security_review:1:approval`,
      cause: "new_artifact_version",
      currentHash: v.artifacts.change?.hash,
    });
    expect(v.approvals[`${runId}:security_review:1:approval`]?.status).toBe("invalidated");
    expect(v.current).toMatchObject({
      kind: "approval",
      stage: { id: "security_review", attempt: 2 },
    });
    await t.decide(runId, "approve");
    await t.drain();
    await t.decide(runId, "approve");
    await t.drain();
    v = await t.view(runId);
    expect(v.status).toBe("succeeded");
    const merge = t.effectors.calls.find((c) => c.effect === "github.merge_pull_request");
    expect(merge?.approval?.approvalId).toBe(`${runId}:review:2:approval`);
    expect((await t.checkLog()).matches).toBe(true);
  });

  it("never runs an effector that needs approval without one bound to the current change", async () => {
    const docs: FactoryDocument[] = [
      {
        file: ".factory/workflows/yolo.yaml",
        data: {
          apiVersion: "factory/v1beta1",
          kind: "WorkflowTemplate",
          metadata: { name: "yolo", version: 1 },
          spec: {
            artifacts: { change: { type: "git/change" } },
            stages: [
              {
                id: "implement",
                kind: "agent",
                permissions: "workspace_write",
                outputs: ["change"],
              },
              {
                id: "merge",
                kind: "effect",
                effector: "github.merge_pull_request",
                input: "change",
              },
            ],
          },
        },
      },
    ];
    const t = await setup({ docs });
    const runId = await t.submit({ workflow: "yolo" });
    await t.drain();
    expect((await t.view(runId)).current).toMatchObject({
      kind: "blocked",
      reason: "policy_denied",
      stage: { id: "merge" },
    });
    expect(t.effectors.calls).toHaveLength(0);
  });
});

describe("waivers, guidance and inconclusive results", () => {
  it("waives a failed soft gate only with an independent override and a reason, then runs the rest", async () => {
    const big = {
      outcome: "failed",
      gate: "diff_limits",
      fingerprint: "diff_limits:too_big",
    } as const;
    const t = await setup({ gates: [big, big, "satisfied"] });
    const runId = await t.submit();
    await t.drain();
    const v = await t.view(runId);
    expect(v.current).toMatchObject({
      kind: "blocked",
      reason: "gate_failed",
      gate: "diff_limits",
    });
    const hash = v.artifacts.change?.hash as string;
    const waive = {
      kind: "waive_gate",
      gate: "diff_limits",
      artifactHash: hash,
      reason: "A generated lockfile; reviewed by hand.",
    } as const;
    expect(await t.act(runId, { ...waive, gate: "protected_paths" }, owner)).toMatchObject({
      ok: false,
      error: { code: "not_applicable" },
    });
    expect(await t.act(runId, { ...waive, reason: "ok" }, owner)).toMatchObject({
      ok: false,
      error: { code: "reason_required" },
    });
    expect(await t.act(runId, waive, requester)).toMatchObject({
      ok: false,
      error: { code: "separation_of_duties" },
    });
    expect(await t.act(runId, waive, reviewer)).toMatchObject({
      ok: false,
      error: { code: "not_eligible" },
    });
    expect(
      await t.act(runId, { ...waive, artifactHash: `sha256:${"2".repeat(64)}` }, owner),
    ).toMatchObject({
      ok: false,
      error: { code: "stale_binding" },
    });
    expect((await t.act(runId, waive, owner)).ok).toBe(true);
    await t.drain();
    const events = await t.events(runId);
    expect(ofType(events, "gate.waived")[0]?.payload).toMatchObject({
      gate: "diff_limits",
      previousResult: "fail",
      enforcement: "soft_mandatory",
    });
    expect(t.gates.requests).toHaveLength(3);
    expect((await t.view(runId)).current).toMatchObject({
      kind: "approval",
      stage: { id: "review" },
    });
    expect((await t.checkLog()).matches).toBe(true);
  });

  it("guidance reopens implement without replenishing the automatic retries", async () => {
    const t = await setup({
      gates: [
        { outcome: "failed", gate: "tests", fingerprint: "a" },
        { outcome: "failed", gate: "tests", fingerprint: "a" },
        { outcome: "failed", gate: "tests", fingerprint: "b" },
        { outcome: "failed", gate: "tests", fingerprint: "c" },
      ],
    });
    const runId = await t.submit();
    await t.drain();
    expect((await t.view(runId)).current).toMatchObject({ kind: "blocked", reason: "gate_failed" });
    expect(
      await t.act(runId, { kind: "guide", message: "Handle the empty string first." }, reviewer),
    ).toMatchObject({ ok: false, error: { code: "not_eligible" } });
    expect(
      (await t.act(runId, { kind: "guide", message: "Handle the empty string first." }, requester))
        .ok,
    ).toBe(true);
    await t.drain();
    const attempts = t.executor.requests.filter((r) => r.stage.id === "implement");
    expect(attempts[2]?.feedback).toEqual({
      cause: "guidance",
      text: "Handle the empty string first.",
    });
    const retries = ofType(await t.events(runId), "stage.retry_scheduled").map((e) => [
      e.payload.cause,
      e.payload.retriesUsed,
    ]);
    expect(retries).toEqual([
      ["gate_failed", 1],
      ["guidance", 1],
      ["gate_failed", 2],
    ]);
    expect((await t.view(runId)).current).toMatchObject({ kind: "blocked", reason: "gate_failed" });
    expect(attempts).toHaveLength(4);
  });

  it("feeds a failed resolution of an inconclusive gate back to the agent", async () => {
    const t = await setup({
      gates: [{ outcome: "inconclusive", gate: "fail_to_pass" }, "satisfied"],
    });
    const runId = await t.submit();
    await t.drain();
    const v = await t.view(runId);
    const hash = v.artifacts.change?.hash as string;
    const r = await t.act(
      runId,
      {
        kind: "resolve_gate",
        gate: "fail_to_pass",
        artifactHash: hash,
        pass: false,
        reason: "The test passes on base too.",
      },
      owner,
    );
    expect(r.ok).toBe(true);
    await t.drain();
    const retry = ofType(await t.events(runId), "stage.retry_scheduled")[0]?.payload;
    expect(retry).toMatchObject({
      cause: "gate_failed",
      gate: "fail_to_pass",
      fingerprint: "inconclusive:fail_to_pass",
    });
    expect((await t.view(runId)).current).toMatchObject({ kind: "approval" });
  });

  it("auto-approves passing work when the policy allows, but an advisory finding goes to a person", async () => {
    const autoDoc: FactoryDocument = {
      file: ".factory/workflows/web.yaml",
      data: {
        apiVersion: "factory/v1beta1",
        kind: "WorkflowTemplate",
        metadata: { name: "web.issue-to-pr", version: 1 },
        extends: "dev.issue-to-pr@1",
        spec: { autonomy: { mode: "auto", scope: { tiers: ["low"] } } },
      },
    };
    const auto = simpleApprovalPolicies({ approvers: [reviewer], autoApprove: true });
    const clean = await setup({
      docs: [autoDoc],
      approvals: auto,
      ...autoSetupOptions(),
    });
    const a = await clean.submit({ workflow: "web.issue-to-pr" });
    await clean.drain();
    expect((await clean.view(a)).status).toBe("succeeded");
    expect(ofType(await clean.events(a), "approval.auto_approved")).toHaveLength(1);
    const advisory = await setup({
      docs: [autoDoc],
      approvals: auto,
      ...autoSetupOptions(),
      gates: [{ outcome: "satisfied", advisoryFail: "ai_review" }],
    });
    const b = await advisory.submit({ workflow: "web.issue-to-pr" });
    await advisory.drain();
    expect((await advisory.view(b)).status).toBe("awaiting_approval");
  });
});

describe("blocks and their owners", () => {
  it("names the owner of each block", async () => {
    const failed = await setup({
      gates: [
        { outcome: "failed", gate: "tests", fingerprint: "x" },
        { outcome: "failed", gate: "tests", fingerprint: "x" },
      ],
    });
    const errored = await setup({ gates: ["error"] });
    const broke = await setup({ costUsd: 20 });
    const owners: Record<string, Principal | undefined> = {};
    for (const [name, t] of Object.entries({ failed, errored, broke })) {
      const runId = await t.submit();
      await t.drain();
      const last = ofType(await t.events(runId), "run.status_changed").at(-1)?.payload;
      expect(last?.to).toBe("blocked");
      owners[name] = last?.waiting?.owner;
    }
    expect(owners).toEqual({ failed: requester, errored: owner, broke: requester });
  });
});

describe("leases and crashes", () => {
  it("re-runs an attempt whose worker crashed, with the last resume bundle; the late outcome is fenced off", async () => {
    let release: ((o: AgentStageOutcome) => void) | undefined;
    const t = await setup({ gates: ["failed", "satisfied"], leaseTtlMs: 1000 });
    const scripted = scriptedExecutor({ blobs: t.blobs });
    let calls = 0;
    // Worker A: implement#1 submits; implement#2 hangs without heartbeats, as if the process died.
    const crashing: AgentStageExecutor = {
      async run(req, hooks) {
        if (req.stage.id === "implement" && ++calls === 2) return new Promise((r) => (release = r));
        return scripted.run(req, hooks);
      },
    };
    const errors: unknown[] = [];
    const common = {
      engine: t.engine,
      gates: t.gates,
      effectors: t.effectors,
      resolveRepo: repoInfo,
      leaseTtlMs: 1000,
      onError: (e: unknown) => errors.push(e),
    };
    const a = createScheduler({ ...common, executor: crashing, workerId: "worker-a" });
    const runId = await t.submit();
    for (let i = 0; i < 200 && release === undefined; i++) {
      await a.tick();
      await new Promise((r) => setTimeout(r, 1));
    }
    expect(release).toBeDefined();
    let v = await t.view(runId);
    expect(v.current).toMatchObject({
      kind: "agent",
      phase: "leased",
      stage: { id: "implement", attempt: 2 },
    });
    // Worker B starts after the lease ran out.
    t.clock.now += 2000;
    const recovered = scriptedExecutor({ blobs: t.blobs });
    const b = createScheduler({ ...common, executor: recovered, workerId: "worker-b" });
    await b.drain();
    v = await t.view(runId);
    expect(v.current).toMatchObject({ kind: "approval", stage: { id: "review" } });
    const rerun = recovered.requests.find((r) => r.stage.id === "implement");
    expect(rerun?.stage.attempt).toBe(2);
    expect(rerun?.resume?.stageId).toBe("implement");
    const events = await t.events(runId);
    const leases = events
      .filter((e) => e.type.startsWith("lease."))
      .map((e) => `${e.type}:${(e.payload as { worker?: string }).worker ?? ""}`);
    expect(leases.slice(-3)).toEqual([
      "lease.expired:",
      "lease.granted:worker-b",
      "lease.released:",
    ]);
    // Worker A comes back: its report fails the fence and changes nothing of the run. Phase 2
    // (ADR-0014): the attempt ran twice, so the coordinator records that once, naming both leases.
    const before = events.length;
    release?.({ kind: "submitted", artifacts: [], usage: { costUsd: 1 } });
    await new Promise((r) => setTimeout(r, 20));
    const after = await t.events(runId);
    expect(after.length).toBe(before + 1);
    const granted = ofType(events, "lease.granted")
      .filter((e) => e.payload.stage.id === "implement" && e.payload.stage.attempt === 2)
      .map((e) => e.payload.leaseId);
    expect(after.at(-1)).toMatchObject({
      type: "lease.conflict_detected",
      payload: { stage: { id: "implement", attempt: 2 }, leaseIds: granted },
    });
    expect(String(errors[0])).toContain("stale-fence");
    expect((await t.checkLog()).matches).toBe(true);
  });

  it("shows a run whose worker died as stalled until a worker with a free slot runs it again", async () => {
    const t = await setup({ leaseTtlMs: 1000 });
    const common = {
      engine: t.engine,
      gates: t.gates,
      effectors: t.effectors,
      resolveRepo: repoInfo,
      onError: (e: unknown) => {
        throw e;
      },
    };
    // Worker A takes run A's triage, then dies: its executor never returns and never heartbeats.
    let started = false;
    const dead: AgentStageExecutor = {
      run: () => {
        started = true;
        return new Promise(() => {});
      },
    };
    const a = createScheduler({
      ...common,
      executor: dead,
      workerId: "worker-a",
      leaseTtlMs: 1000,
    });
    const runA = await t.submit();
    for (let i = 0; i < 50 && !started; i++) await a.tick();
    expect((await t.view(runA)).status).toBe("running");
    // Worker B has one slot, busy with run B's triage (its own lease lasts a minute).
    const hanging = scriptedExecutor({ blobs: t.blobs, script: { triage: ["hang"] } });
    const b = createScheduler({
      ...common,
      executor: hanging,
      workerId: "worker-b",
      maxConcurrent: 1,
      leaseTtlMs: 60_000,
    });
    // Run B is submitted with a's lease still live: B's slot goes to it, and A is left alone.
    const runB = await t.submit(
      t.request({ dedupeKey: `${REPO}#43`, source: { type: "github.issue", deliveryId: "d-b" } }),
    );
    await b.tick();
    await hanging.started("triage");
    expect((await t.view(runA)).status).toBe("running");
    // A's lease runs out: B sees it, records the stall, and has no slot to run it in.
    t.clock.now += 2000;
    await b.tick();
    let v = await t.view(runA);
    expect(v.status).toBe("stalled");
    expect(v.current).toMatchObject({ kind: "agent", phase: "ready", stage: { id: "triage" } });
    const stalled = ofType(await t.events(runA), "run.status_changed").at(-1)?.payload;
    expect(stalled).toMatchObject({
      from: "running",
      to: "stalled",
      reason: "lease_expired",
      stage: { id: "triage", attempt: 1 },
      waiting: { owner },
    });
    expect(stalled?.detail).toContain("worker-a");
    await b.tick();
    expect((await t.view(runA)).status).toBe("stalled");
    // B's slot frees (run B is canceled): A runs again, and the run is running once more.
    expect((await t.act(runB, { kind: "cancel" }, requester)).ok).toBe(true);
    await b.drain();
    v = await t.view(runA);
    expect(v.current).toMatchObject({ kind: "approval", stage: { id: "review" } });
    const statuses = ofType(await t.events(runA), "run.status_changed").map(
      (e) => `${e.payload.to}:${e.payload.reason ?? ""}`,
    );
    expect(statuses.slice(0, 4)).toEqual([
      "queued:waiting_for_agent_slot",
      "running:stage_started",
      "stalled:lease_expired",
      "running:lease_reclaimed",
    ]);
    const leases = ofType(await t.events(runA), "lease.granted").map((e) => e.payload.worker);
    expect(leases.slice(0, 2)).toEqual(["worker-a", "worker-b"]);
    // The stall's wait timer ended with the stall, so it never expires the run.
    const timers = ofType(await t.events(runA), "timer.canceled").map((e) => e.payload.reason);
    expect(timers).toContain("wait_ended");
    expect((await t.checkLog()).matches).toBe(true);
  });

  it("a stall nobody recovers expires at its deadline", async () => {
    const t = await setup({ leaseTtlMs: 1000 });
    let started = false;
    const a = createScheduler({
      engine: t.engine,
      gates: t.gates,
      effectors: t.effectors,
      resolveRepo: repoInfo,
      executor: {
        run: () => {
          started = true;
          return new Promise(() => {});
        },
      },
      workerId: "worker-a",
      leaseTtlMs: 1000,
    });
    const runId = await t.submit();
    for (let i = 0; i < 50 && !started; i++) await a.tick();
    // A scheduler with no slots at all sees the stall and can't help.
    const b = createScheduler({
      engine: t.engine,
      gates: t.gates,
      effectors: t.effectors,
      resolveRepo: repoInfo,
      executor: scriptedExecutor({ blobs: t.blobs }),
      workerId: "worker-b",
      maxConcurrent: 0,
    });
    t.clock.now += 2000;
    await b.tick();
    expect((await t.view(runId)).status).toBe("stalled");
    t.clock.now += 8 * DAY;
    await b.tick();
    const v = await t.view(runId);
    expect(v.status).toBe("expired");
    expect(v.reason).toBe("wait_expired");
    expect((await t.checkLog()).matches).toBe(true);
  });

  it("keeps the lease while a finished attempt's outcome is described and recorded", async () => {
    // Describing the change outlasts the lease three times over; renewals keep it alive, so the
    // finished attempt's outcome is recorded instead of being fenced off as stale (P1-F9).
    const t = await setup({
      leaseTtlMs: 1000,
      heartbeatMs: 5,
      describeChange: async (clock) => {
        for (let i = 0; i < 6; i++) {
          clock.now += 500;
          await new Promise((r) => setTimeout(r, 25));
        }
        return { paths: ["src/parser.ts"], linesChanged: 12, filesChanged: 1 };
      },
    });
    const runId = await t.submit();
    for (let i = 0; i < 400; i++) {
      const v = await t.view(runId);
      if (v.artifacts.change) break;
      await t.scheduler.tick();
      await new Promise((r) => setTimeout(r, 2));
    }
    const v = await t.view(runId);
    expect(v.artifacts.change).toBeDefined();
    // Recorded under the first lease: it never expired, and implement ran once.
    const events = await t.events(runId);
    expect(ofType(events, "lease.expired")).toHaveLength(0);
    expect(
      ofType(events, "stage.started").filter((e) => e.payload.stage.id === "implement"),
    ).toHaveLength(1);
  });

  it("stops an attempt whose lease another worker took over", async () => {
    const t = await setup({ agents: { implement: ["hang"] }, leaseTtlMs: 1000 });
    const runId = await t.submit();
    for (let i = 0; i < 200; i++) {
      const v = await t.view(runId);
      if (
        v.current.kind === "agent" &&
        v.current.stage.id === "implement" &&
        v.current.phase === "leased"
      )
        break;
      await t.scheduler.tick();
      await new Promise((r) => setTimeout(r, 1));
    }
    // The clock jumps past the lease (a suspended laptop); another worker claims the stream.
    t.clock.now += 5000;
    const stolen = await t.engine.core.leases.claim(`run:${runId}`, "worker-x", 60_000);
    expect(stolen.ok).toBe(true);
    // The hanging attempt's next heartbeat fails, so it stops; its report is fenced off.
    for (let i = 0; i < 200 && t.scheduler.inFlight() > 0; i++)
      await new Promise((r) => setTimeout(r, 2));
    expect(t.scheduler.inFlight()).toBe(0);
    const v = await t.view(runId);
    expect(v.current).toMatchObject({
      kind: "agent",
      phase: "leased",
      stage: { id: "implement", attempt: 1 },
    });
  });

  it("refuses an outcome outside the worker path, and other commands from a worker", async () => {
    const t = await setup({ agents: { triage: ["hang"] } });
    const runId = await t.submit();
    await t.scheduler.tick();
    const v = await t.view(runId);
    if (v.current.kind !== "agent" || !v.current.lease) throw new Error("not leased");
    const body = {
      type: "agent_outcome",
      stage: v.current.stage,
      leaseId: v.current.lease.leaseId,
      outcome: { kind: "no_op", reason: "x", usage: { costUsd: 0 } },
    };
    expect(
      await t.engine.handle({
        key: "forged",
        stream: `run:${runId}`,
        actor: SYSTEM.scheduler,
        body,
      }),
    ).toEqual({ ok: false, error: "stale-fence" });
    const claim = await t.engine.core.leases.claim("run:other", "w", 1000);
    if (!claim.ok) throw new Error("claim");
    expect(
      await t.engine.core.handleWorker(
        {
          key: "worker-cancel",
          stream: "run:other",
          actor: SYSTEM.scheduler,
          body: { type: "action", action: { kind: "cancel" }, actor: requester },
        },
        claim.lease,
      ),
    ).toEqual({ ok: false, error: "worker-command-denied" });
    await t.act(runId, { kind: "cancel" }, requester);
    await t.drain();
  });

  it("hands attempts back on a clean shutdown, so the next start runs them at once", async () => {
    const t = await setup({ agents: { implement: ["hang"] } });
    const runId = await t.submit();
    const controller = new AbortController();
    const running = t.scheduler.run(controller.signal);
    for (let i = 0; i < 500; i++) {
      const v = await t.view(runId);
      if (
        v.current.kind === "agent" &&
        v.current.stage.id === "implement" &&
        v.current.phase === "leased"
      )
        break;
      await new Promise((r) => setTimeout(r, 2));
    }
    controller.abort();
    await running;
    const v = await t.view(runId);
    expect(v.current).toMatchObject({
      kind: "agent",
      phase: "ready",
      stage: { id: "implement", attempt: 1 },
    });
    expect(ofType(await t.events(runId), "lease.released").at(-1)?.payload.reason).toBe(
      "handed_over",
    );
    const next = createScheduler({
      engine: t.engine,
      executor: scriptedExecutor({ blobs: t.blobs }),
      gates: t.gates,
      effectors: t.effectors,
      resolveRepo: repoInfo,
      workerId: "worker-2",
    });
    await next.drain();
    expect((await t.view(runId)).current).toMatchObject({
      kind: "approval",
      stage: { id: "review" },
    });
  });
});

describe("effects and timers", () => {
  it("lands an effect once when it is delivered twice", async () => {
    const t = await setup();
    const runId = await t.submit();
    // Run up to the open_pr effect, then lose the reply of its first delivery.
    for (let i = 0; i < 50; i++) {
      const v = await t.view(runId);
      if (v.current.kind === "effect" && v.current.key) break;
      await t.scheduler.tick();
      await new Promise((r) => setTimeout(r, 1));
    }
    const lost = await t.engine.core.dispatch(async (effect) => {
      const job = effect.request as { runId: string; idempotencyKey: string };
      const v = await t.view(job.runId);
      const fx = v.effects[job.idempotencyKey];
      const effector = t.effectors.find((e) => e.name === fx?.effect);
      await effector?.apply(
        {
          runId,
          stage: fx?.stage ?? { id: "open_pr", attempt: 1 },
          idempotencyKey: job.idempotencyKey,
          effect: fx?.effect ?? "",
          workItem: v.workItem,
          params: {},
        },
        new AbortController().signal,
      );
      throw new Error("the reply was lost");
    }, 1000);
    expect(lost.status).toBe("retry");
    t.clock.now += 2000;
    await t.drain();
    const opened = t.effectors.calls.filter((c) => c.effect === "github.open_pull_request");
    expect(opened).toHaveLength(2);
    expect(new Set(opened.map((c) => c.idempotencyKey)).size).toBe(1);
    expect([...t.effectors.applied.keys()].filter((k) => k.includes("open_pr"))).toHaveLength(1);
    const events = await t.events(runId);
    expect(
      ofType(events, "effect.succeeded").filter(
        (e) => e.payload.effect === "github.open_pull_request",
      ),
    ).toHaveLength(1);
    expect((await t.view(runId)).current).toMatchObject({ kind: "approval" });
  });

  it("retries a retryable effect failure after a backoff, with the same idempotency key", async () => {
    const t = await setup({ effects: { "github.open_pull_request": ["retryable", "ok"] } });
    const runId = await t.submit();
    await t.drain();
    expect((await t.view(runId)).current.kind).toBe("effect");
    t.clock.now += 31_000;
    await t.drain();
    expect((await t.view(runId)).current).toMatchObject({ kind: "approval" });
    const events = await t.events(runId);
    const requested = ofType(events, "effect.requested").filter(
      (e) => e.payload.effect === "github.open_pull_request",
    );
    expect(requested.map((e) => e.payload.idempotencyKey)).toEqual([
      requested[0]?.payload.idempotencyKey,
      requested[0]?.payload.idempotencyKey,
    ]);
    expect(ofType(events, "effect.failed")[0]?.payload.retryable).toBe(true);
  });

  it("fails the run when the merge is refused", async () => {
    const t = await setup({ effects: { "github.merge_pull_request": ["fail"] } });
    const runId = await t.submit();
    await t.drain();
    await t.decide(runId, "approve");
    await t.drain();
    const v = await t.view(runId);
    expect(v.status).toBe("failed");
    expect(v.reason).toBe("effect_failed");
    expect(ofType(await t.events(runId), "effect.failed")[0]?.actor.kind).toBe("effector");
  });

  it("reminds, then expires an approval nobody decides", async () => {
    const t = await setup();
    const runId = await t.submit();
    await t.drain();
    t.clock.now += DAY + 1;
    await t.drain();
    expect(ofType(await t.events(runId), "approval.reminder_sent")).toHaveLength(1);
    expect((await t.view(runId)).status).toBe("awaiting_approval");
    t.clock.now += 14 * DAY;
    await t.drain();
    const v = await t.view(runId);
    expect(v.status).toBe("expired");
    expect(v.approvals[`${runId}:review:1:approval`]?.status).toBe("expired");
    expect(await t.decide(runId, "approve").catch(() => "no approval")).toBe("no approval");
    expect((await t.checkLog()).matches).toBe(true);
  });

  it("expires a question nobody answers, and never fires a canceled timer", async () => {
    const t = await setup({ agents: { triage: [{ question: "Which file?" }] } });
    const runId = await t.submit();
    await t.drain();
    const v = await t.view(runId);
    const questionId = (v.current as { questionId: string }).questionId;
    await t.act(runId, { kind: "answer", questionId, text: "parser.ts" }, requester);
    await t.drain();
    t.clock.now += 8 * DAY;
    await t.drain();
    const events = await t.events(runId);
    expect(ofType(events, "timer.canceled").length).toBeGreaterThan(0);
    const fired = ofType(events, "timer.fired").map((e) => e.payload.purpose);
    expect(fired).not.toContain("input_expiry");
    const quiet = await setup({ agents: { triage: [{ question: "Which file?" }] } });
    const other = await quiet.submit();
    await quiet.drain();
    quiet.clock.now += 8 * DAY;
    await quiet.drain();
    expect((await quiet.view(other)).status).toBe("expired");
  });

  it("opens a revert pull request for a merged change, once", async () => {
    const t = await setup();
    const runId = await t.submit();
    await t.drain();
    expect(
      await t.act(runId, { kind: "revert", reason: "It broke the nightly build." }, requester),
    ).toMatchObject({
      ok: false,
      error: { code: "not_applicable" },
    });
    await t.decide(runId, "approve");
    await t.drain();
    expect(
      (await t.act(runId, { kind: "revert", reason: "It broke the nightly build." }, requester)).ok,
    ).toBe(true);
    await t.drain();
    expect(
      await t.act(runId, { kind: "revert", reason: "It broke the nightly build." }, requester),
    ).toMatchObject({
      ok: false,
      error: { code: "already_decided" },
    });
    const revert = t.effectors.calls.find((c) => c.effect === "github.revert");
    expect(revert?.params.reason).toBe("It broke the nightly build.");
    expect(revert?.change?.hash).toBe((await t.view(runId)).artifacts.change?.hash);
    expect(
      ofType(await t.events(runId), "effect.succeeded").map((e) => e.payload.effect),
    ).toContain("github.revert");
    expect((await t.view(runId)).status).toBe("succeeded");
  });

  it("refuses to cancel while an effect is being applied", async () => {
    let finish: (() => void) | undefined;
    const t = await setup();
    const merge = t.effectors.find((e) => e.name === "github.merge_pull_request");
    if (!merge) throw new Error("no merge effector");
    const apply = merge.apply.bind(merge);
    merge.apply = async (req, signal) => {
      await new Promise<void>((r) => (finish = r));
      return apply(req, signal);
    };
    const runId = await t.submit();
    await t.drain();
    await t.decide(runId, "approve");
    const draining = t.drain();
    for (let i = 0; i < 200 && finish === undefined; i++)
      await new Promise((r) => setTimeout(r, 2));
    expect((await t.view(runId)).status).toBe("applying");
    expect(await t.act(runId, { kind: "cancel" }, requester)).toMatchObject({
      ok: false,
      error: { code: "not_applicable" },
    });
    finish?.();
    await draining;
    expect((await t.view(runId)).status).toBe("succeeded");
  });
});

describe("compiled workflows in a run", () => {
  it("keeps the configuration a run started with after the factory changes", async () => {
    const t = await setup();
    const runId = await t.submit();
    await t.drain();
    const pinned = (await t.view(runId)).configDigest;
    const changed = await compileWith([
      {
        file: ".factory/workflows/dev.yaml",
        data: {
          apiVersion: "factory/v1beta1",
          kind: "WorkflowTemplate",
          metadata: { name: "dev.issue-to-pr", version: 2 },
          extends: "dev.issue-to-pr@1",
          spec: { gates: { tests: { run: "bun test --bail" } } },
        },
      },
    ]);
    expect(changed.get("dev.issue-to-pr")?.pin.version).toBe(2);
    expect(changed.get("dev.issue-to-pr")?.configDigest).not.toBe(pinned);
    // A fresh engine over the same store and blobs reloads the pinned config by digest.
    const again = await setup({ store: t.store, blobs: t.blobs, factory: changed });
    expect(await again.decide(runId, "approve")).toMatchObject({ ok: true });
    await again.drain();
    expect((await again.view(runId)).status).toBe("succeeded");
    expect(REPO).toBe("acme/app");
  });
});
