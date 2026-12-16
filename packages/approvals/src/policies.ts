import type {
  ApprovalChannel,
  ApprovalRequirements,
  ApprovalTimeout,
  AutonomyMode,
  Binding,
  Decision,
  ErrorInfo,
  Exclusion as PolicyExclusion,
  Principal,
  QuorumGroup,
  RiskTier,
} from "@agentrail/contracts";
import type { DirectoryAuthentication, TeamDirectoryView } from "@agentrail/directory";
import type {
  ApprovalDecisionInput,
  ApprovalOpened,
  ApprovalOpenInput,
  ApprovalParties,
  ApprovalPolicies,
  ApprovalState,
  ApprovalVerdict,
  DirectoryView,
  Result,
} from "@agentrail/workflow";
import { type CelPredicate, celPredicate } from "./cel.ts";
import { durationMs } from "./duration.ts";
import {
  accountKey,
  includesPrincipal,
  sameAccount,
  samePrincipal,
  showPrincipal,
  uniquePrincipals,
} from "./principal.ts";
import { assignSeats, currentSequentialGroup, type QuorumGroupState } from "./quorum.ts";
import { celBindings, expandRef, isResolveError, resolveApprovers } from "./resolve.ts";

type Exclusion = PolicyExclusion | "contributor";

/** Every exclusion, the default when a policy names none. */
export const ALL_EXCLUSIONS: readonly Exclusion[] = [
  "requester",
  "run_initiator",
  "agent",
  "last_pusher",
  "contributor",
];
/** The decisions offered when a policy names none. */
export const DEFAULT_DECISIONS: readonly Decision[] = ["approve", "request_changes", "reject"];
/** The quorum group name used for a policy's top-level `approvers` and `count`. */
export const DEFAULT_GROUP = "approvers";
/** Reminders listed up front, at most. The engine re-arms past this with `nextReminder`. */
export const MAX_REMINDERS = 100;

/**
 * What `open` knows that `ApprovalOpened` has no field for. `decide` uses these when the state
 * carries them (the engine keeps the object `open` returned); without them it falls back to
 * what `ApprovalOpened` records. `approval.requested` can't carry them (its payload is closed),
 * so `reduceApproval` restores them from the policy when it is given one.
 */
export type ApprovalDetail = {
  exclude?: Exclusion[];
  decisions?: Decision[];
  channels?: ApprovalChannel[];
  order?: "any" | "sequential";
  /** Friction the approver goes through: `reason` makes `approve` and `edit` need a comment. */
  require?: ApprovalRequirements;
  /** In `shadow` mode: what `auto` mode would have done (`approval.requested.wouldAutoApprove`). */
  wouldAutoApprove?: boolean;
  /** Resolution notes: unknown teams, skipped CODEOWNERS lines, CEL evaluation failures. */
  notes?: string[];
};

export type DetailedApprovalOpened = ApprovalOpened & ApprovalDetail;

/**
 * Earned autonomy for the run, from its workflow's `autonomy` block. `ApprovalOpenInput` has no
 * field for it yet, so the engine passes it alongside (see the README).
 */
export type AutonomyInput = {
  mode: AutonomyMode;
  /** The work that may be auto-approved. Without it nothing is. */
  scope?: { tiers: RiskTier[]; classes?: string[] };
  work?: { risk?: RiskTier; class?: string };
};

export type ApprovalOpenRequest = ApprovalOpenInput & {
  autonomy?: AutonomyInput;
  parties: ApprovalParties;
};

export type AuthenticatedDecisionInput = ApprovalDecisionInput & {
  /** Attached by the authenticated edge. Team decisions re-resolve this inside the transaction. */
  authenticatedBy?: DirectoryAuthentication;
};

type ApprovalDirectory = DirectoryView & Partial<Pick<TeamDirectoryView, "authenticatedPrincipal">>;

export type ApprovalPoliciesOptions = {
  /** Evaluates approver `policy` and quorum `when` expressions. Defaults to `@agentrail/cel`. */
  cel?: CelPredicate;
  /** The directory projection for the command being decided. */
  directory?: ApprovalDirectory;
};

const EXCLUSION_ROLE: Record<
  Exclude<Exclusion, "contributor">,
  Exclude<keyof ApprovalParties, "contributors">
> = {
  requester: "requester",
  run_initiator: "initiator",
  agent: "agent",
  last_pusher: "lastPusher",
};

function fail(code: string, message: string): { ok: false; error: ErrorInfo } {
  return { ok: false, error: { code, message } };
}

/**
 * The exclusions that apply: the policy's, and always `agent`. The factory's own identity never
 * approves, whatever a policy (or a solo overlay) says.
 */
export function effectiveExclusions(rules: readonly Exclusion[] | undefined): Exclusion[] {
  const list = [...(rules ?? ALL_EXCLUSIONS)];
  return [...new Set<Exclusion>([...list, "agent", "contributor"])];
}

/**
 * The parties a policy excludes, each with the exclusions that name them, keyed by account
 * (`accountKey`): a person and a bot with one login are one party.
 */
export function excludedParties(
  rules: readonly Exclusion[],
  parties: ApprovalParties,
  directory?: DirectoryView,
): Map<string, { principal: Principal; why: Exclusion[] }> {
  const out = new Map<string, { principal: Principal; why: Exclusion[] }>();
  for (const rule of effectiveExclusions(rules)) {
    const group =
      rule === "contributor" ? (parties.contributors ?? []) : [parties[EXCLUSION_ROLE[rule]]];
    for (const principal of group) {
      if (!principal) continue;
      const key =
        directory?.mode === "team" && principal.id.includes("/")
          ? showPrincipal(principal)
          : accountKey(principal);
      const entry = out.get(key) ?? { principal, why: [] };
      if (!entry.why.includes(rule)) entry.why.push(rule);
      out.set(key, entry);
    }
  }
  return out;
}

/** Expiry and the reminder, escalation and expiry timers for a policy's timeout ladder. */
export function approvalTimers(
  timeout: ApprovalTimeout | undefined,
  now: number,
): Result<Pick<ApprovalOpened, "expiresAt" | "timers">> {
  const timers: ApprovalOpened["timers"] = [];
  if (!timeout) return { ok: true, value: { timers } };
  const parse = (field: keyof ApprovalTimeout) => {
    const value = timeout[field];
    if (value === undefined) return undefined;
    return typeof value === "string" ? durationMs(value) : null;
  };
  const expire = parse("expire_after");
  const remind = parse("remind_every");
  const escalate = parse("escalate_after");
  if (expire === null || remind === null || escalate === null) {
    const field =
      expire === null ? "expire_after" : remind === null ? "remind_every" : "escalate_after";
    return fail("invalid_policy", `timeout.${field} is not a valid duration`);
  }
  const expiresAt = expire === undefined ? undefined : now + expire;
  const before = (due: number) => expiresAt === undefined || due < expiresAt;
  if (remind !== undefined) {
    const limit = expiresAt === undefined ? 1 : MAX_REMINDERS;
    for (let k = 1; k <= limit && before(now + k * remind); k++)
      timers.push({ purpose: "approval_reminder", due: now + k * remind });
  }
  if (escalate !== undefined && before(now + escalate))
    timers.push({ purpose: "approval_escalation", due: now + escalate });
  if (expiresAt !== undefined) timers.push({ purpose: "approval_expiry", due: expiresAt });
  timers.sort((a, b) => a.due - b.due);
  return { ok: true, value: expiresAt === undefined ? { timers } : { expiresAt, timers } };
}

/**
 * When the next reminder is due after one fired at `firedAt`, or undefined when the ladder has
 * no reminders or the next one would fall at or after expiry.
 */
export function nextReminder(
  timeout: ApprovalTimeout | undefined,
  firedAt: number,
  expiresAt?: number,
): number | undefined {
  const every = timeout?.remind_every ? durationMs(timeout.remind_every) : null;
  if (every === null) return undefined;
  const due = firedAt + every;
  return expiresAt === undefined || due < expiresAt ? due : undefined;
}

/** Whether earned autonomy lets this approval skip a person. */
export function autonomyAllows(autonomy: AutonomyInput | undefined): boolean {
  const scope = autonomy?.scope;
  const work = autonomy?.work;
  if (
    !scope ||
    !work?.class ||
    work.class === "unclassified" ||
    !work.risk ||
    work.risk === "high" ||
    !scope.tiers.includes(work.risk)
  )
    return false;
  return !scope.classes || scope.classes.includes(work.class);
}

function comparison(directory?: DirectoryView) {
  return directory?.mode === "team" ? directory.samePerson : sameAccount;
}
function allowedApprover(p: Principal, directory?: DirectoryView) {
  return !directory || directory.can(p, "approvals.decide");
}
function exclusionFor(
  excluded: ReturnType<typeof excludedParties>,
  p: Principal,
  directory?: DirectoryView,
) {
  const same = comparison(directory);
  return [...excluded.values()].find((entry) => same(entry.principal, p));
}

function describe(
  label: string,
  found: readonly Principal[],
  excluded: ReturnType<typeof excludedParties>,
  directory?: DirectoryView,
): string {
  if (!found.length) return `${label} found nobody`;
  const names = found.map((p) => {
    const why = exclusionFor(excluded, p, directory)?.why;
    return why ? `${showPrincipal(p)} (excluded as ${why.join(" and ")})` : showPrincipal(p);
  });
  return `${label} found ${names.join(", ")}`;
}

type GroupResult = { state: QuorumGroupState; notes: string[] } | { error: ErrorInfo };

function openGroup(
  group: QuorumGroup,
  input: ApprovalOpenInput,
  excluded: Map<string, { principal: Principal; why: Exclusion[] }>,
  cel: CelPredicate,
  directory?: DirectoryView,
): GroupResult {
  const resolved = resolveApprovers(group.approvers, input, cel, directory);
  if (isResolveError(resolved)) return { error: resolved };
  const notes = [...resolved.notes];
  const allowed = (list: readonly Principal[]) =>
    uniquePrincipals(list).filter(
      (p) => allowedApprover(p, directory) && !exclusionFor(excluded, p, directory),
    );
  const trail = [describe(resolved.source, resolved.principals, excluded, directory)];
  let eligible = allowed(resolved.principals);
  // A resolver that leaves nobody eligible falls back to `fallback`, then to the owner.
  if (eligible.length === 0 && group.approvers.resolver) {
    const { fallback } = group.approvers;
    if (fallback) {
      const expanded = expandRef(
        fallback,
        input.resolverInputs.teams,
        input.resolverInputs.roles,
        directory,
      );
      if (isResolveError(expanded)) return { error: expanded };
      notes.push(...expanded.notes);
      trail.push(describe(`fallback ${fallback}`, expanded.principals, excluded, directory));
      eligible = allowed(expanded.principals);
    }
    if (eligible.length === 0) {
      const owner = input.resolverInputs.owner;
      trail.push(describe("the factory owner", [owner], excluded, directory));
      eligible = allowed(owner.kind === "user" ? [owner] : []);
    }
  }
  if (eligible.length < group.count)
    return {
      error: {
        code: "approval_unsatisfiable",
        message:
          `approval policy ${input.policyName} can't be satisfied: group ${group.name} needs ` +
          `${group.count} approver${group.count === 1 ? "" : "s"} but ${eligible.length} ` +
          `${eligible.length === 1 ? "is" : "are"} eligible: ${trail.join("; ")}`,
      },
    };
  return { state: { group: group.name, required: group.count, eligible }, notes };
}

function open(
  input: ApprovalOpenRequest,
  cel: CelPredicate,
  directory?: DirectoryView,
): Result<DetailedApprovalOpened> {
  const { policy } = input;
  if (policy.quorum && policy.approvers)
    return fail("invalid_policy", "a policy has either `approvers` or `quorum`, not both");
  const groups: QuorumGroup[] =
    policy.quorum ??
    (policy.approvers
      ? [{ name: DEFAULT_GROUP, approvers: policy.approvers, count: policy.count ?? 1 }]
      : []);
  if (!groups.length) return fail("invalid_policy", "a policy needs `approvers` or `quorum`");
  const names = groups.map((g) => g.name);
  if (new Set(names).size !== names.length)
    return fail("invalid_policy", "quorum group names must be unique");
  for (const g of groups)
    if (!Number.isInteger(g.count) || g.count < 1)
      return fail("invalid_policy", `group ${g.name} needs a count of at least 1`);

  const rules = effectiveExclusions(policy.exclude);
  if (
    policy.channels?.length &&
    !policy.channels.some((channel) =>
      independentChannel(channel, input.parties.requester, { exclude: rules }, directory),
    )
  )
    return fail(
      "approval_unsatisfiable",
      "The configured approval channels require a requester bound at intake",
    );
  const excluded = excludedParties(rules, input.parties, directory);
  const notes: string[] = [];
  const quorum: QuorumGroupState[] = [];
  const bindings = celBindings(input);
  for (const group of groups) {
    if (group.when) {
      const applies = cel(group.when, bindings);
      if (!applies.ok && applies.code === "compile_error")
        return fail(
          "invalid_policy",
          `group ${group.name}: when ${group.when} does not compile: ${applies.message}`,
        );
      if (!applies.ok)
        // Fail closed: a condition that can't be decided keeps the group required.
        notes.push(`group ${group.name}: when could not be evaluated, so it is required`);
      else if (!applies.value) continue;
    }
    const opened = openGroup(group, input, excluded, cel, directory);
    if ("error" in opened) return { ok: false, error: opened.error };
    quorum.push(opened.state);
    notes.push(...opened.notes.map((n) => `group ${group.name}: ${n}`));
  }
  if (!quorum.length)
    return fail(
      "no_required_group",
      `approval policy ${input.policyName}: no quorum group applies to this change`,
    );

  const everyone = uniquePrincipals(quorum.flatMap((g) => g.eligible));
  const seats = assignSeats(quorum, everyone, directory);
  if (seats.filled < seats.total)
    return fail(
      "approval_unsatisfiable",
      `approval policy ${input.policyName} can't be satisfied: its groups need ${seats.total} ` +
        `distinct approvers but at most ${seats.filled} can be seated (${quorum
          .map((g) => `${g.group}: ${g.required} of ${g.eligible.map(showPrincipal).join(", ")}`)
          .join("; ")}). One person counts toward one group only.`,
    );

  const timing = approvalTimers(policy.timeout, input.now);
  if (!timing.ok) return timing;

  const allowed = !input.parties.contributors?.length && autonomyAllows(input.autonomy);
  const opened: DetailedApprovalOpened = {
    quorum,
    excluded: [...excluded.values()].map((e) => e.principal),
    ...timing.value,
    exclude: [...rules],
    decisions: [...(policy.decisions ?? DEFAULT_DECISIONS)],
    order: policy.order ?? "any",
  };
  if (policy.channels) opened.channels = [...policy.channels];
  if (policy.require) opened.require = { ...policy.require };
  const authority = input.authority;
  if (
    input.autonomy?.mode === "auto" &&
    authority?.mode === "auto" &&
    authority.shadowPrediction.wouldAutoApprove &&
    !authority.shadowPrediction.vetoes.length &&
    allowed
  )
    opened.autoApprove = true;
  if (input.autonomy?.mode === "shadow" || (authority && input.autonomy?.mode === "auto"))
    opened.wouldAutoApprove = allowed;
  if (notes.length) opened.notes = notes;
  return { ok: true, value: opened };
}

/** Bindings are equal when they name the same artifacts with the same hashes, in any order. */
export function sameBindings(a: readonly Binding[], b: readonly Binding[]): boolean {
  if (a.length !== b.length) return false;
  const key = (x: Binding) => `${x.name}\u0000${x.hash}`;
  const left = a.map(key).sort();
  const right = b.map(key).sort();
  return left.every((k, i) => k === right[i]);
}

const APPROVING: readonly Decision[] = ["approve", "edit"];
const CLOSING: Partial<Record<Decision, "changes_requested" | "rejected">> = {
  request_changes: "changes_requested",
  reject: "rejected",
};

function refuse(
  code: Extract<ApprovalVerdict, { accepted: false }>["code"],
  message: string,
): ApprovalVerdict {
  return { accepted: false, code, message };
}

/** A legacy GitHub requester and a GitHub reviewer can be compared on the same
 * provider. Other channels need an immutable directory user recorded at intake. */
function independentChannel(
  channel: ApprovalChannel,
  requester: Principal,
  detail: ApprovalDetail,
  directory?: DirectoryView,
) {
  if (directory?.mode !== "team" || !effectiveExclusions(detail.exclude).includes("requester"))
    return true;
  if (requester.kind === "system") return true;
  if (requester.kind !== "user") return false;
  if (directory.user(requester.id)) return true;
  if (channel === "github_review") return /^[a-z0-9]+(?:-[a-z0-9]+)*$/i.test(requester.id);
  return channel === "slack" && requester.id.startsWith("slack/");
}

/** The approvers counted so far (approve and edit), in decision order, excluding excluded. */
function approvers(
  state: ApprovalState,
  directory?: DirectoryView,
  requester?: Principal,
): Principal[] {
  return uniquePrincipals(
    state.decisions
      .filter(
        (d) =>
          APPROVING.includes(d.decision) &&
          (!requester ||
            independentChannel(d.channel, requester, state.opened as ApprovalDetail, directory)),
      )
      .map((d) => d.actor)
      .filter(
        (a) =>
          allowedApprover(a, directory) &&
          !state.opened.excluded.some((p) => comparison(directory)(p, a)),
      ),
  );
}

/** Whether every group has its count from distinct, eligible, non-excluded actors. */
export function quorumMet(
  state: ApprovalState,
  directory?: DirectoryView,
  requester?: Principal,
): boolean {
  const seats = assignSeats(state.opened.quorum, approvers(state, directory, requester), directory);
  return seats.filled === seats.total;
}

function exclusionsOf(
  actor: Principal,
  state: ApprovalState,
  parties: ApprovalParties,
  directory?: DirectoryView,
): Exclusion[] | undefined {
  const detail = state.opened as DetailedApprovalOpened;
  // Without the policy's list (a state built from the event alone), the agent is still excluded.
  const why = exclusionFor(
    excludedParties(detail.exclude ?? ["agent"], parties, directory),
    actor,
    directory,
  )?.why;
  if (why) return why;
  return state.opened.excluded.some((p) => comparison(directory)(p, actor)) ? [] : undefined;
}

function decide(
  state: ApprovalState,
  input: AuthenticatedDecisionInput,
  parties: ApprovalParties,
  directory?: ApprovalDirectory,
): ApprovalVerdict {
  if (parties.contributors?.length) {
    state = {
      ...state,
      opened: {
        ...state.opened,
        excluded: uniquePrincipals([...state.opened.excluded, ...parties.contributors]),
      },
    };
  }
  const detail = state.opened as DetailedApprovalOpened;
  const { actor, decision } = input;
  if (state.status !== "open") return refuse("not_open", `the approval is ${state.status}`);
  if (state.opened.expiresAt !== undefined && input.at >= state.opened.expiresAt)
    return refuse("not_open", "the approval has expired");
  if (input.approvalId !== state.approvalId)
    return refuse("stale_binding", `the decision is for approval ${input.approvalId}`);
  if (!sameBindings(input.bindsTo, state.bindsTo))
    return refuse(
      "stale_binding",
      "the decision was made on a different version of the artifacts than the approval is bound to",
    );

  if (directory?.mode === "team") {
    const proof = input.authenticatedBy;
    const current = proof && directory.authenticatedPrincipal?.(proof);
    if (!current || current.kind !== actor.kind || current.id !== actor.id)
      return refuse("not_eligible", "The authenticated identity no longer names this actor");
    if (
      (input.channel === "github_review" && proof?.kind !== "github") ||
      (input.channel === "slack" && proof?.kind !== "slack")
    )
      return refuse(
        "not_eligible",
        "The authenticated identity does not match the decision channel",
      );
  }

  const isRequester =
    directory?.mode === "team"
      ? actor.kind === "user" &&
        parties.requester.kind === "user" &&
        actor.id === parties.requester.id
      : samePrincipal(actor, parties.requester);
  // Phase 0 rule: the requester may withdraw their own request (reject), or answer (respond),
  // even when separation of duties keeps them from approving. Neither can satisfy anything.
  const requesterMay = isRequester && (decision === "reject" || decision === "respond");
  // A numeric GitHub subject may authenticate under a new login before an admin
  // updates the binding. Compare the login shown on the review to legacy events too.
  const github = input.authenticatedBy?.kind === "github" ? input.authenticatedBy : undefined;
  const exclusions =
    exclusionsOf(actor, state, parties, directory) ??
    (github
      ? exclusionsOf({ kind: "user", id: github.login }, state, parties, directory)
      : undefined);
  if (exclusions && !requesterMay)
    return refuse(
      "excluded",
      `${showPrincipal(actor)} may not decide this approval` +
        (exclusions.length ? ` (excluded as ${exclusions.join(" and ")})` : ""),
    );
  if (!requesterMay && !independentChannel(input.channel, parties.requester, detail, directory))
    return refuse(
      "not_eligible",
      "Cross-channel separation of duties needs a requester bound at intake",
    );
  if (actor.kind !== "user")
    return refuse("not_eligible", `only a person can decide; ${showPrincipal(actor)} is not one`);
  const groups = state.opened.quorum.filter((g) => includesPrincipal(g.eligible, actor));
  if ((!groups.length || !allowedApprover(actor, directory)) && !requesterMay)
    return refuse("not_eligible", `${showPrincipal(actor)} is not an eligible approver`);
  if (detail.decisions && !detail.decisions.includes(decision) && decision !== "respond")
    return refuse("not_eligible", `the policy does not offer the decision ${decision}`);
  if (detail.channels && !detail.channels.includes(input.channel))
    return refuse("not_eligible", `the policy does not accept decisions through ${input.channel}`);
  if (
    decision !== "respond" &&
    state.decisions.some(
      (d) =>
        d.decision !== "respond" &&
        (directory?.mode === "team" ? directory.samePerson : samePrincipal)(d.actor, actor),
    )
  )
    return refuse("already_decided", `${showPrincipal(actor)} has already decided`);
  if (CLOSING[decision] && !input.comment?.trim())
    return refuse("comment_required", `${decision} needs a comment saying why`);
  if (detail.require?.reason && APPROVING.includes(decision) && !input.comment?.trim())
    return refuse("comment_required", `the policy needs a written reason to ${decision}`);
  if (decision === "edit" && !input.editedArtifact)
    return refuse("not_eligible", "an edit must carry the edited artifact");

  let group = groups[0]?.group;
  if (APPROVING.includes(decision)) {
    if (detail.order === "sequential") {
      // An approval counts while it helps fill the groups up to the current one. Seats are
      // re-matched each time, so someone who approved early can move to a later group.
      const counted = approvers(state, directory, parties.requester);
      const current = currentSequentialGroup(state.opened.quorum, counted, directory);
      if (current) {
        const prefix = state.opened.quorum.slice(0, state.opened.quorum.indexOf(current) + 1);
        const before = assignSeats(prefix, counted, directory).filled;
        const after = assignSeats(prefix, [...counted, actor], directory);
        if (after.filled <= before)
          return refuse(
            "not_eligible",
            `group ${current.group} decides first; ${showPrincipal(actor)} can't help fill it`,
          );
        group = after.groupOf[counted.length] ?? group;
      }
    } else {
      const counted = [...approvers(state, directory, parties.requester), actor];
      group =
        assignSeats(state.opened.quorum, counted, directory).groupOf[counted.length - 1] ?? group;
    }
  }

  const record: ApprovalState["decisions"][number] = {
    actor,
    decision,
    channel: input.channel,
    at: input.at,
  };
  if (group !== undefined) record.group = group;
  if (input.comment !== undefined) record.comment = input.comment;
  const next: ApprovalState = { ...state, decisions: [...state.decisions, record] };
  const closing = CLOSING[decision];
  if (closing) return { accepted: true, state: { ...next, status: closing }, closed: closing };
  if (APPROVING.includes(decision) && quorumMet(next, directory, parties.requester))
    return { accepted: true, state: { ...next, status: "satisfied" }, closed: "satisfied" };
  return { accepted: true, state: next };
}

/** The state of an approval just opened. */
export function openedState(
  approvalId: string,
  bindsTo: Binding[],
  opened: ApprovalOpened,
): ApprovalState {
  return { approvalId, bindsTo, opened, decisions: [], status: "open" };
}

/**
 * The approvers an escalation adds (the timeout's `escalate_to`), after separation of duties.
 * The engine records them on `approval.escalated`; `escalate` adds them to the state.
 */
export function escalationApprovers(
  input: ApprovalOpenInput,
  options: ApprovalPoliciesOptions = {},
): Result<Principal[]> {
  const { directory } = options;
  const to = input.policy.timeout?.escalate_to;
  if (!to) return { ok: true, value: [] };
  const resolved = resolveApprovers(to, input, options.cel ?? defaultCel(), directory);
  if (isResolveError(resolved)) return { ok: false, error: resolved };
  let found = resolved.principals.filter((p) => allowedApprover(p, directory));
  if (!found.length && to.fallback) {
    const expanded = expandRef(
      to.fallback,
      input.resolverInputs.teams,
      input.resolverInputs.roles,
      directory,
    );
    if (isResolveError(expanded)) return { ok: false, error: expanded };
    found = expanded.principals;
  }
  const excluded = excludedParties(
    effectiveExclusions(input.policy.exclude),
    input.parties,
    directory,
  );
  return {
    ok: true,
    value: uniquePrincipals(found).filter(
      (p) =>
        p.kind === "user" && allowedApprover(p, directory) && !exclusionFor(excluded, p, directory),
    ),
  };
}

/** Adds escalated approvers to every group, never an excluded party. */
export function escalate(
  state: ApprovalState,
  to: readonly Principal[],
  directory?: DirectoryView,
): ApprovalState {
  const added = to.filter(
    (p) =>
      p.kind === "user" &&
      allowedApprover(p, directory) &&
      !state.opened.excluded.some((e) => comparison(directory)(e, p)),
  );
  if (!added.length) return state;
  return {
    ...state,
    opened: {
      ...state.opened,
      quorum: state.opened.quorum.map((g) => ({
        ...g,
        eligible: uniquePrincipals([...g.eligible, ...added]),
      })),
    },
  };
}

let sharedCel: CelPredicate | undefined;
function defaultCel(): CelPredicate {
  sharedCel ??= celPredicate();
  return sharedCel;
}

/**
 * The `ApprovalPolicies` implementation. Pure: no I/O and no clock. Beyond the contract it
 * resolves a timeout's `escalate_to` (`escalation`), which the engine calls when the escalation
 * timer fires.
 */
export function approvalPolicies(options: ApprovalPoliciesOptions = {}): Omit<
  ApprovalPolicies,
  "open" | "decide"
> & {
  open(input: ApprovalOpenRequest): Result<DetailedApprovalOpened>;
  decide(
    state: ApprovalState,
    input: AuthenticatedDecisionInput,
    parties: ApprovalParties,
  ): ApprovalVerdict;
  escalation(input: ApprovalOpenInput): Result<Principal[]>;
} {
  const cel = options.cel ?? defaultCel();
  return {
    open: (input) => open(input, cel, options.directory),
    decide: (state, input, parties) => decide(state, input, parties, options.directory),
    escalation: (input) => escalationApprovers(input, { ...options, cel }),
  };
}
