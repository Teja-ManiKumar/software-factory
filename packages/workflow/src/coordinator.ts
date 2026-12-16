/**
 * The `Coordinator` (contract.ts) over the workflow engine: what the server and intake call.
 *
 * - `submitWorkItem` picks the workflow (the request's, else the intake mapping for the source
 *   type, else the default), pins its configuration in the blob store, and records
 *   `work_item.created` and `run.created` in the run's stream in one transaction. Ids are derived
 *   from the dedupe key, so a second request with the same key is a duplicate of the first run,
 *   and a retried delivery is the same command (the core engine's receipt answers it).
 * - `act` previews the action against the run as it stands to say why it would be refused (an
 *   `ActionRefusal` code), then records it under `act:<run>:<key>`; the decider checks again
 *   under the writer lock, so a race is refused the same way.
 * - `estimate` hands the workflow's shape and the ledger's history to the `CostEstimator`.
 *
 * Wave 4 (P2-40a, ADR-0019):
 * - With `compile`, the workflows are compiled under the team policy the engine holds now
 *   (`engine.teamPolicy()`): again whenever its digest isn't the one they were last compiled
 *   under, so a `team_policy.set` reaches the next submit. A start the engine refuses
 *   `stale-policy` (a policy set between compiling and starting) is compiled again and submitted
 *   once more under the same key. A workflow the policy refuses can't start: the submit fails
 *   with the places compile names.
 * - When the engine's budget policy admits runs, the submit carries the run's estimate
 *   (`estimateUsd`), which the start transaction reserves.
 *
 * Wave 4 (P2-40b, spawn.ts): a request with `spawn` is honoured only for a child its parent's
 * log planned (`spawnedBy`). The child's requester, initiator, risk floor and dependencies are
 * read from the parent's own row, never taken from the request, and its work item names the
 * parent. Its work is the planned task's (P2-F77, `plannedRequest`): the request is built again
 * from the parent's `spawn.planned` and the task list it pins, and one whose workflow, title,
 * body, params, labels, repository or source differs is refused (`spawn_refused`) with no child
 * created. The coordinator attaches itself to the engine as the way spawn stages create children
 * (`engine.spawnThrough`).
 */
import {
  type ApprovalChannel,
  type DirectoryAuthentication,
  type IntakeEventReceivedPayload,
  type LedgerEntry,
  type Principal,
  type RunActionRequest,
  validate,
  validateRef,
  type WorkItem,
} from "@agentrail/contracts";
import type { Json } from "@agentrail/core";
import { type AuditAdmission, type AuditLineages, admissionSample } from "./audit-sampling.ts";
import { sha256Hex } from "./canonical.ts";
import type { CompiledFactory, CompiledWorkflow, CompileError } from "./compile.ts";
import type {
  Coordinator,
  CostEstimator,
  EstimateInput,
  Result,
  TeamPolicyView,
  WorkItemAccepted,
  WorkItemRequest,
} from "./contract.ts";
import type { RunCommand } from "./decide.ts";
import { SYSTEM } from "./domain.ts";
import { runStream, userActor, type WorkflowEngine } from "./engine.ts";
import {
  loadLineage,
  plannedRequest,
  SPAWN_KEY_PREFIX,
  type SpawnedBy,
  spawnedBy,
} from "./spawn.ts";

export type CoordinatorOptions = {
  auditAdmission?: AuditAdmission;
  engine: WorkflowEngine;
  factory: CompiledFactory;
  estimator: CostEstimator;
  /** Finished runs, for the estimate. */
  history?: () => Promise<LedgerEntry[]>;
  /** Woken after each accepted command; told which gates a person asked to re-run. */
  scheduler?: { kick(): void; rerun(passId: string, gates: string[]): void };
  /** The workflow when neither the request nor the intake mapping names one. */
  defaultWorkflow?: string;
  /**
   * Wave 4 (ADR-0019 §3): compiles `.factory/` under a team policy (`compileFactory` with
   * `teamPolicy`). With it, `factory` is what was compiled at start, used while the engine's
   * policy is still version 0, and every other policy is compiled for when it is first needed.
   * Absent: `factory` is used as it is, and a start refused `stale-policy` fails.
   */
  compile?(policy: TeamPolicyView): Promise<Result<CompiledFactory, CompileError[]>>;
};

/** How many times a submit is compiled again after a `stale-policy` refusal. */
const STALE_RETRIES = 3;

/** A workflow's stages as the estimate reads them: each agent stage's harness and model. */
function stagesOf(config: CompiledWorkflow): EstimateInput["stages"] {
  const defaults = config.definition.spec.defaults ?? {};
  return config.definition.spec.stages.map((s) => {
    if (s.kind !== "agent") return { id: s.id, kind: s.kind };
    const agent = config.agents[s.agent ?? s.id];
    const harness =
      s.harness ?? agent?.meta.harness ?? defaults.harness ?? config.factoryDefaults.harness;
    const model = s.model ?? agent?.meta.model ?? defaults.model ?? config.factoryDefaults.model;
    return {
      id: s.id,
      kind: s.kind,
      ...(harness === undefined ? {} : { harness }),
      ...(model === undefined ? {} : { model }),
    };
  });
}

/** `w_<32 hex>` for a dedupe key. */
export function workItemIdFor(dedupeKey: string) {
  return `w_${sha256Hex(`work_item:${dedupeKey}`).slice(0, 32)}`;
}
/** `r_<32 hex>`: the run a work item starts. */
export function runIdFor(dedupeKey: string) {
  return `r_${sha256Hex(`run:${dedupeKey}`).slice(0, 32)}`;
}

const fail = <T>(code: string, message: string): Result<T> => ({
  ok: false,
  error: { code, message },
});
const errorText = (e: unknown) => (e instanceof Error ? e.message : String(e));

/**
 * The WorkItem schema wants a dotted source type (`github.issue`); the contract also names `web`
 * and `cron`, which become `factory.web` and `factory.cron`.
 */
export function sourceType(type: string): string {
  return type.includes(".") ? type : `factory.${type}`;
}

function jsonType(v: unknown) {
  return Array.isArray(v) ? "array" : v === null ? "null" : typeof v;
}

export type ReviewDelivery = {
  channel: ApprovalChannel;
  reviewApprovalId?: string;
  /** Forge review that cast this vote, retained on the event through restarts. */
  githubReviewId?: number;
  /**
   * What the server proved about the caller (ADR-0015), attached by trusted code only. In team
   * mode the decider refuses an action without it, or with one that no longer names the actor.
   */
  authenticatedBy?: DirectoryAuthentication;
};
export type WorkflowCoordinator = Coordinator & {
  finishReviews(runId: string, approvalId: string): Promise<void>;
  dismissReview(runId: string, approvalId: string, reviewId: number): Promise<void>;
};

export function createCoordinator(options: CoordinatorOptions): WorkflowCoordinator {
  const { engine } = options;
  /** The factory compiled under the policy with this digest (undefined: none; null: unknown). */
  let compiled: { digest: string | undefined | null; result: Result<CompiledFactory> } = {
    digest: undefined,
    result: { ok: true, value: options.factory },
  };

  /** The workflows under the team policy the engine holds now, compiled when it changed. */
  async function factoryNow(): Promise<Result<CompiledFactory>> {
    if (!options.compile) return { ok: true, value: options.factory };
    const view = (await engine.teamPolicy()) ?? { version: 0 };
    const digest = view.version > 0 ? view.digest : undefined;
    if (compiled.digest === digest) return compiled.result;
    const result = await options.compile(view);
    compiled = {
      digest,
      result: result.ok
        ? result
        : fail(
            "team_policy_refused",
            `The workflows don't compile under team policy v${view.version}: ${result.error
              .slice(0, 5)
              .map((e) => `${e.file}${e.path ? ` ${e.path}` : ""}: ${e.message}`)
              .join(
                "; ",
              )}${result.error.length > 5 ? `; and ${result.error.length - 5} more` : ""}`,
          ),
    };
    return compiled.result;
  }

  /** What the start transaction reserves: the estimate, unless there is none to speak of. */
  async function estimateFor(
    config: CompiledWorkflow,
    request: WorkItemRequest,
  ): Promise<number | undefined> {
    if (engine.deps.budget.admit === undefined) return undefined;
    try {
      const estimate = options.estimator.estimate({
        workflow: config.pin,
        stages: stagesOf(config),
        workItem: {
          ...(request.repo === undefined ? {} : { repo: request.repo }),
          ...(request.labels === undefined ? {} : { labels: request.labels }),
        },
        history: (await options.history?.()) ?? [],
      });
      const expected = estimate.usd.expected;
      // List prices with no price for any stage aren't an estimate: the run's limit is held.
      if (!Number.isFinite(expected) || expected < 0) return undefined;
      if (estimate.basis.kind === "prices" && expected === 0) return undefined;
      return expected;
    } catch {
      return undefined;
    }
  }

  function workflowFor(
    request: WorkItemRequest,
    factory: CompiledFactory,
  ): Result<CompiledWorkflow> {
    const named =
      request.workflow ??
      factory.intake.find((i) => i.type === request.source.type)?.workflow ??
      options.defaultWorkflow ??
      "dev.issue-to-pr";
    const [name, version] = named.split("@") as [string, string | undefined];
    const found = factory.get(name, version === undefined ? undefined : Number(version));
    if (found) return { ok: true, value: found };
    // A built-in the team policy refuses is left out of the compile (P2-F82): say why.
    const left = factory.leftOut?.find((l) =>
      version === undefined ? l.workflow.startsWith(`${name}@`) : l.workflow === named,
    );
    return left
      ? fail("team_policy_refused", `${named}: ${left.message}`)
      : fail("unknown_workflow", `no workflow ${named} in this factory`);
  }

  function paramsFor(
    config: CompiledWorkflow,
    given: Record<string, unknown> | undefined,
  ): Result<Record<string, unknown>> {
    const declared = config.definition.spec.params ?? {};
    for (const [key, value] of Object.entries(given ?? {})) {
      if (!(key in declared))
        return fail("invalid_params", `the workflow declares no parameter ${key}`);
      if (jsonType(value) !== jsonType(declared[key]))
        return fail(
          "invalid_params",
          `parameter ${key} must be ${jsonType(declared[key])}, not ${jsonType(value)}`,
        );
    }
    return { ok: true, value: given ?? {} };
  }

  /** One submit under the factory compiled now: its result, or `stale-policy`. */
  async function submitOnce(
    request: WorkItemRequest,
  ): Promise<Result<WorkItemAccepted> | "stale-policy"> {
    // A spawned child's key is the spawn's alone: a run under it without `spawn` would be taken
    // for the planned child when its parent creates it (RT4-03).
    if (request.spawn === undefined && request.dedupeKey.startsWith(SPAWN_KEY_PREFIX))
      return fail(
        "spawn_refused",
        `A dedupe key that starts with "${SPAWN_KEY_PREFIX}" is a spawned child's; only its parent's spawn stage submits it.`,
      );
    const factory = await factoryNow();
    if (!factory.ok) return factory;
    const workflow = workflowFor(request, factory.value);
    if (!workflow.ok) return workflow;
    const config = workflow.value;
    const params = paramsFor(config, request.params);
    if (!params.ok) return params;
    const registered = await engine.register(config);
    if (!registered.ok) return registered;
    // A spawned child: only one its parent's log planned, with what the parent's row says.
    let spawned: SpawnedBy | undefined;
    if (request.spawn !== undefined) {
      const parentRunId = String(request.spawn.parentRunId);
      const parent = await engine.view(parentRunId);
      const above = parent?.workItem.parent?.runId;
      const depth =
        above === undefined ? 1 : (await loadLineage(engine.view, parentRunId, above)).depth + 1;
      const origin = spawnedBy(parent, request, depth);
      if (!origin.ok) return origin;
      // And only as the plan and its task list give it (P2-F77, M3): the request is built again
      // from the parent's recorded plan, and one that says other work (another workflow, another
      // title, body, params, labels, repository or source) is refused before anything is made.
      // What it is checked equal in is all this submit reads of it.
      const planned = await plannedRequest(
        {
          async config(run) {
            await engine.loadConfig(run.configDigest);
            return engine.config(run.configDigest);
          },
          blobs: engine.options.blobs,
          ...(engine.options.handoffs && { handoffs: engine.options.handoffs }),
        },
        parent as NonNullable<typeof parent>,
        origin.value,
        request,
      );
      if (!planned.ok) return planned;
      spawned = origin.value;
    }
    const workItemId = workItemIdFor(request.dedupeKey);
    const runId = runIdFor(request.dedupeKey);
    const workItem: Omit<WorkItem, "createdAt"> = {
      id: workItemId,
      title: request.title,
      ...(request.body === undefined ? {} : { body: request.body }),
      source: {
        type: sourceType(request.source.type),
        ...(request.source.externalId === undefined
          ? {}
          : { externalId: request.source.externalId }),
        ...(request.source.url === undefined ? {} : { url: request.source.url }),
      },
      requester: spawned?.requester ?? request.requester,
      domain: config.definition.metadata.domain ?? "software",
      ...(request.repo === undefined ? {} : { repo: request.repo }),
      ...(request.labels === undefined ? {} : { labels: request.labels }),
      dedupeKey: request.dedupeKey,
      ...(spawned ? { parent: spawned.parent } : {}),
      ...(Object.keys(params.value).length === 0 ? {} : { params: params.value }),
    };
    const checked = validate("WorkItem", { ...workItem, createdAt: new Date(0).toISOString() });
    if (!checked.ok)
      return fail(
        "invalid_work_item",
        `${checked.errors[0]?.pointer || "/"} ${checked.errors[0]?.message ?? ""}`,
      );
    const estimateUsd = await estimateFor(config, request);
    const auditSample =
      options.auditAdmission &&
      admissionSample(
        options.auditAdmission,
        runId,
        workItem,
        config,
        (await engine.core.projections("")).auditLineages as AuditLineages,
      );
    const body: RunCommand = {
      ...(auditSample && { auditSample }),
      type: "submit",
      runId,
      workItem,
      template: config.pin,
      configDigest: config.configDigest,
      ...(Object.keys(params.value).length === 0 ? {} : { params: params.value }),
      initiator: spawned?.initiator ?? request.requester,
      ...(estimateUsd === undefined ? {} : { estimateUsd }),
      ...(spawned ? { spawn: spawned.origin } : {}),
    };
    const result = await engine.handle({
      key: `submit:${request.dedupeKey}:${request.source.deliveryId}`,
      stream: runStream(runId),
      actor: SYSTEM.intake,
      body: body as unknown as Json,
    });
    if (!result.ok && result.error === "withdrawal-refused")
      return fail(result.reason, result.reason);
    if (!result.ok && result.error === "stale-policy") return "stale-policy";
    // A delivery retried after the config was compiled again (a new team policy) is a new body
    // under the key that started the run: it is that run.
    if (!result.ok && result.error === "key-conflict" && (await engine.view(runId)) !== null)
      return { ok: true, value: { workItemId, runId, duplicate: true } };
    if (!result.ok) return fail("submit_failed", result.error);
    options.scheduler?.kick();
    return { ok: true, value: { workItemId, runId, duplicate: result.ids.length === 0 } };
  }

  const coordinator: WorkflowCoordinator = {
    async submitWorkItem(request): Promise<Result<WorkItemAccepted>> {
      try {
        for (let tries = 0; ; tries++) {
          const result = await submitOnce(request);
          if (result !== "stale-policy") return result;
          // The policy changed between compiling and starting: compile again, and resubmit.
          compiled = { digest: null, result: compiled.result };
          if (!options.compile || tries >= STALE_RETRIES)
            return fail(
              "stale_policy",
              "The team policy changed while the run was starting; submit it again.",
            );
        }
      } catch (error) {
        return fail("submit_failed", errorText(error));
      }
    },

    async recordIntake(payload: IntakeEventReceivedPayload): Promise<Result<void>> {
      const checked = validateRef("events.schema.json#/$defs/IntakeEventReceivedPayload", payload);
      if (!checked.ok)
        return fail(
          "invalid_intake",
          `${checked.errors[0]?.pointer || "/"} ${checked.errors[0]?.message ?? ""}`,
        );
      try {
        const result = await engine.handle({
          key: `intake:${payload.deliveryId}`,
          stream: "intake",
          actor: SYSTEM.intake,
          body: { type: "intake", payload } as unknown as Json,
        });
        return result.ok ? { ok: true, value: undefined } : fail("intake_failed", result.error);
      } catch (error) {
        return fail("invalid_intake", errorText(error));
      }
    },

    async act(
      runId: string,
      action: RunActionRequest,
      actor: Principal,
      key: string,
      via?: ReviewDelivery,
    ): Promise<Result<void>> {
      try {
        if (actor.kind !== "user") return fail("not_eligible", "Only a person can act on a run.");
        const envelope = userActor(actor);
        const body: RunCommand = {
          type: "action",
          action,
          actor,
          ...(via
            ? {
                channel: via.channel,
                ...(via.reviewApprovalId ? { reviewApprovalId: via.reviewApprovalId } : {}),
                ...(via.authenticatedBy ? { authenticatedBy: via.authenticatedBy } : {}),
              }
            : {}),
        };
        const before = await engine.view(runId);
        if (!before) return fail("not_applicable", `There is no run ${runId}.`);
        const githubLogin =
          via?.channel === "github_review" && via.authenticatedBy?.kind === "github"
            ? via.authenticatedBy.login
            : undefined;
        const correlationId =
          via?.channel === "github_review" &&
          (via.githubReviewId !== undefined || githubLogin !== undefined)
            ? `github-review:${via.githubReviewId ?? ""}${githubLogin !== undefined ? `:${githubLogin}` : ""}`
            : undefined;
        const command = {
          key: `act:${runId}:${key}`,
          ...(correlationId !== undefined && { correlationId }),
          stream: runStream(runId),
          actor: envelope,
          body: body as unknown as Json,
        };
        const preview = await engine.preview(runId, body, envelope, correlationId);
        if ("refusal" in preview) {
          // A retried submission of an action that already landed is answered by its receipt.
          const replay = await engine.core.handle(command);
          if (replay.ok && replay.ids.length > 0) return { ok: true, value: undefined };
          return fail(preview.refusal.code, preview.refusal.message);
        }
        const result = await engine.handle(command);
        if (!result.ok)
          return fail(
            "not_applicable",
            result.error === "key-conflict"
              ? "That idempotency key was used for another action."
              : result.error,
          );
        if (result.ids.length === 0) {
          const again = await engine.preview(runId, body, envelope, correlationId);
          return "refusal" in again
            ? fail(again.refusal.code, again.refusal.message)
            : fail("not_applicable", "The action was refused when it was first submitted.");
        }
        if (action.kind === "rerun_gate") {
          // The new pass bypasses the cache: for the gate named, or (none named) for every gate.
          const after = await engine.view(runId);
          if (after?.lastPassId)
            options.scheduler?.rerun(
              after.lastPassId,
              action.gate === undefined ? [] : [action.gate],
            );
        }
        options.scheduler?.kick();
        return { ok: true, value: undefined };
      } catch (error) {
        return fail("act_failed", errorText(error));
      }
    },

    async dismissReview(runId, approvalId, reviewId) {
      const result = await engine.handle({
        key: `dismiss-review:${approvalId}:${reviewId}`,
        stream: runStream(runId),
        actor: SYSTEM.coordinator,
        correlationId: `github-review:${reviewId}`,
        body: { type: "dismiss_review", approvalId, reviewId },
      });
      if (!result.ok) throw Error(result.error);
      options.scheduler?.kick();
    },

    async finishReviews(runId, approvalId) {
      const result = await engine.handle({
        key: `finish-reviews:${approvalId}`,
        stream: runStream(runId),
        actor: SYSTEM.coordinator,
        body: { type: "finish_reviews", approvalId },
      });
      if (!result.ok) throw Error(result.error);
      options.scheduler?.kick();
    },

    async estimate(request) {
      try {
        const factory = await factoryNow();
        if (!factory.ok) return factory;
        const workflow = workflowFor(request, factory.value);
        if (!workflow.ok) return workflow;
        const config = workflow.value;
        const history = (await options.history?.()) ?? [];
        const estimate = options.estimator.estimate({
          workflow: config.pin,
          stages: stagesOf(config),
          workItem: {
            ...(request.repo === undefined ? {} : { repo: request.repo }),
            ...(request.labels === undefined ? {} : { labels: request.labels }),
          },
          history,
        });
        return { ok: true, value: estimate };
      } catch (error) {
        return fail("estimate_failed", errorText(error));
      }
    },
  };
  // Spawn stages create their children through this coordinator (P2-40b).
  engine.spawnThrough((request) => coordinator.submitWorkItem(request));
  return coordinator;
}
