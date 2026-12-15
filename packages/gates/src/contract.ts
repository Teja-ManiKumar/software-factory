/**
 * The gate contract (docs/phase-1/plan.md, "Shared contracts"). Owned by the lead.
 *
 * Every gate implementation, wherever it lives (static built-ins here, execution gates in
 * @agentrail/verifier, GitHub gates in @agentrail/github, the judge in @agentrail/judge), is a
 * GateEvaluator. The gate engine in this package runs a pass over one Change: it picks the
 * evaluator for each gate's kind, orders them by tier (§5.5 "Order inside one pass"), applies
 * enforcement, caches results, and emits the gate.* catalog events.
 *
 * Don't change this file in a task branch. If your task needs a change, say so in your report.
 */
import type {
  Enforcement,
  EvidenceLink,
  GateFinding,
  GateKind,
  GateResult,
  GateSpec,
  HandoffBinding,
  RunnerSpec,
  SignedBenchProof,
} from "@agentrail/contracts";

/** One changed file. `added`/`removed` are line counts (0 for binary files). */
export type ChangeFile = {
  path: string;
  /** Set when status is "renamed". */
  previousPath?: string;
  status: "added" | "modified" | "removed" | "renamed";
  added: number;
  removed: number;
  binary: boolean;
};

export type ChangeAuthor = {
  /** Forge login, such as "octocat" or "copilot-swe-agent[bot]". */
  login: string;
  kind: "user" | "bot";
  /**
   * The agent that wrote the change, when known: from the run's own metadata for factory runs,
   * or from a known bot login. The judge uses it to pick a model from another vendor.
   */
  agent?: { harness?: string; vendor?: string; model?: string };
};

/**
 * One artifact version under verification: a pull request at one head SHA, or a local branch.
 * Plain data, so it can be hashed, cached and logged. Gate results and approvals bind to
 * `artifactHash`.
 */
export type Change = {
  /** `sha256:<64 hex>` (the Sha256 format in common.schema.json). Same inputs, same hash. */
  artifactHash: string;
  repo: {
    /** "owner/name" on the forge, or a local name. */
    slug: string;
    /** Where the verifier fetches from: an https clone URL or a local path. */
    url: string;
  };
  base: { ref: string; sha: string };
  head: { ref: string; sha: string };
  files: ChangeFile[];
  /** The pull request, when there is one. */
  pullRequest?: { number: number; title: string; body: string; url: string; draft: boolean };
  author: ChangeAuthor;
  labels: string[];
  /** The work item the change claims to address, when known (for dedupe and intent checks). */
  workItem?: { id: string; title: string; body?: string; sourceType?: string };
};

/** Reads the change's content. Implementations fetch lazily and cache. */
export interface ChangeReader {
  /** Unified diff of base...head (merge-base diff). */
  patch(): Promise<string>;
  /** A file at the base or head revision, or null if it doesn't exist there. */
  readFile(rev: "base" | "head", path: string): Promise<Uint8Array | null>;
}

/** Stores evidence by content hash and returns the link that goes on the evidence card. */
export interface EvidenceSink {
  put(input: {
    kind: EvidenceLink["kind"];
    label: string;
    mediaType: string;
    content: Uint8Array | string;
  }): Promise<EvidenceLink>;
}

export type ExecResult = {
  /** Null when the process didn't exit normally (see `reason`). */
  code: number | null;
  reason: "exit" | "timeout" | "signal" | "error";
  /** Output, capped by the workspace. The full streams go to evidence. */
  stdout: string;
  stderr: string;
  durationMs: number;
};

/**
 * A verifier sandbox (§5.5 "Where gates run"): clean checkouts of the change's base and head,
 * never the agent's box. The engine asks the VerifierProvider for one lazily, on the first
 * execution-tier gate of a pass, shares it across that pass, and disposes it at the end.
 */
export interface VerifierWorkspace {
  /** Proof recorded by the trusted exclusive runner for this pass. */
  benchProof?: SignedBenchProof;
  exec(
    rev: "base" | "head",
    command: {
      argv: string[];
      /** Relative to the checkout root. */
      cwd?: string;
      env?: Record<string, string>;
      timeoutMs?: number;
    },
    signal?: AbortSignal,
  ): Promise<ExecResult>;
  readFile(rev: "base" | "head", path: string): Promise<Uint8Array | null>;
  /**
   * Optional. Writes a file into a checkout. `builtin.fail_to_pass` needs it to put the head's
   * new tests onto the base checkout; without it that gate returns `error`.
   */
  writeFile?(rev: "base" | "head", path: string, data: Uint8Array): Promise<void>;
  dispose(): Promise<void>;
}

/** What a VerifierProvider returns for one pass. */
export interface VerifierPass extends VerifierWorkspace {
  /**
   * Optional. A fresh, isolated workspace for one execution-tier gate. When present, the engine
   * calls it for every execution-tier gate, hands the result to that gate as
   * `GateContext.workspace`, and disposes it after the gate, so gates running in parallel can't
   * see each other's changes to a checkout. When absent, gates share the pass's workspace.
   */
  forGate?(gate: ResolvedGate, signal: AbortSignal): Promise<VerifierWorkspace>;
}

export type VerifierProvider = (
  change: Change,
  options: { runner?: string; benchLease?: BenchLease; fresh?: true; signal: AbortSignal },
) => Promise<VerifierPass>;

/** A gate as the engine resolved it from the workflow (`.factory/gates/*.yaml` or inline). */
export type ResolvedGate = {
  /** A confirming measurement bypasses both lookup and insertion in the gate cache. */
  fresh?: true;
  name: string;
  spec: GateSpec;
  /** `sha256:<64 hex>` of the canonical JSON of `spec`. Part of the cache key. */
  definitionDigest: string;
  /** Milliseconds; from spec.timeout or the engine default. A timeout counts as a fail. */
  timeoutMs: number;
};

/** Already bound to the caller, run, tenant and team. Recheck grants, retention, classification,
 * digest, size and pinned schema at each read. Missing or revoked access returns null. */
export interface DomainArtifactReader {
  read(
    binding: Pick<HandoffBinding, "name" | "type" | "schemaDigest" | "hash">,
    signal: AbortSignal,
  ): Promise<Uint8Array | null>;
}

export interface BenchLease {
  runner: "bench";
  exclusive: true;
  pool: string;
  hostId: string;
  leaseId: string;
  passId: string;
  expiresAt: string;
  release(): Promise<void>;
}

/** Acquire or refuse an exclusive lease on the pinned pool. Clean up before host reuse. */
export interface BenchPlacement {
  acquire(
    request: {
      runner: "bench";
      runId: string;
      passId: string;
      pool: string;
      cpuPinning: true;
      cpuGovernor: NonNullable<RunnerSpec["cpu_governor"]>;
      idleTimeout: string;
    },
    signal: AbortSignal,
  ): Promise<
    { ok: true; lease: BenchLease } | { ok: false; reason: "unavailable" | "unsupported" }
  >;
}

export type GateContext = {
  artifacts?: DomainArtifactReader;
  /** Skip result-cache reads and writes for this measurement. */
  fresh?: true;
  gate: ResolvedGate;
  change: Change;
  reader: ChangeReader;
  evidence: EvidenceSink;
  /** Present for execution-tier evaluators only: the gate's own workspace when the provider has `forGate`, else the pass's. */
  workspace?: VerifierWorkspace;
  /** Aborted on timeout or cancellation. Evaluators must stop promptly. */
  signal: AbortSignal;
};

/**
 * What an evaluator returns. "waived" is never returned: only a person waives, through the
 * gate.waived event. Throwing is a bug in the evaluator; the engine records it as "error".
 */
export type GateOutcome = {
  result: Exclude<GateResult, "waived">;
  /** One line, such as "412 passed" or "2 protected paths changed". */
  summary: string;
  /** Longer evidence: a log excerpt or failing test names. Capped by the engine. */
  detail?: string;
  /** The command that reproduces the result locally. */
  reproduce?: string;
  findings?: GateFinding[];
  evidence?: EvidenceLink[];
  metrics?: Record<string, number>;
  /** A test failed and then passed on an automatic rerun (§5.5 "Flaky tests"). */
  flaky?: boolean;
  /**
   * Stable identity of a failure, for "same failure twice in a row" (§5.5). Same failing
   * gate + same failing tests/paths = same fingerprint. Omit on pass.
   */
  fingerprint?: string;
  /** For llm_judge gates. */
  judge?: { model: string; confidence?: number };
  /** Money this gate spent (judge calls, paid checks), in USD. */
  costUsd?: number;
};

/**
 * Tiers run in this order; gates in one tier run in parallel; a pass stops at the first
 * mandatory failure (§5.5). "judge" runs only once every mandatory gate has passed.
 */
export type GateTier = "static" | "execution" | "external" | "judge";

export interface GateEvaluator {
  /** The gate kinds this evaluator handles, such as ["builtin.protected_paths"]. */
  readonly kinds: readonly GateKind[];
  readonly tier: GateTier;
  evaluate(ctx: GateContext): Promise<GateOutcome>;
}

/** Re-exported so evaluator packages need only this module. */
export type { Enforcement, EvidenceLink, GateFinding, GateKind, GateResult, GateSpec };
