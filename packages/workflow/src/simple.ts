/**
 * Minimal implementations of the interfaces other tasks own, for `simulate` and for tests:
 * an in-memory `BlobStore`, an `ApprovalPolicies` that knows static approvers and the factory's
 * owner (P1-22 writes the real resolvers), and a `BudgetPolicy` that adds up cost and wall time
 * (P1-24 writes the real one). Wave 7 passes the real ones.
 */

import type { Limits, Principal, Usage } from "@agentrail/contracts";
import { hashBytes } from "./canonical.ts";
import type {
  ApprovalOpened,
  ApprovalParties,
  ApprovalPolicies,
  ApprovalState,
  ApprovalVerdict,
  BlobStore,
  BudgetPolicy,
  BudgetStatus,
} from "./contract.ts";
import { sameAccount, sameBindings } from "./decide/context.ts";

export function memoryBlobStore(): BlobStore & { size(): number } {
  const blobs = new Map<string, { content: Uint8Array; mediaType: string }>();
  return {
    async put(content, mediaType) {
      const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
      const hash = hashBytes(bytes);
      if (!blobs.has(hash)) blobs.set(hash, { content: bytes.slice(), mediaType });
      return hash;
    },
    async get(hash) {
      const b = blobs.get(hash);
      return b ? { content: b.content.slice(), mediaType: b.mediaType } : null;
    },
    size: () => blobs.size,
  };
}

const UNITS: Record<string, number> = {
  s: 1000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
  w: 604_800_000,
};

/** `10m`, `8h`, `7d` in milliseconds. */
export function durationMs(text: string | undefined): number | undefined {
  if (text === undefined) return undefined;
  const m = /^([1-9][0-9]*)([smhdw])$/.exec(text);
  return m ? Number(m[1]) * (UNITS[m[2] as string] as number) : undefined;
}

function principalOf(ref: string): Principal {
  const [kind, id] = ref.includes(":") ? (ref.split(":", 2) as [string, string]) : ["user", ref];
  return {
    kind: (["user", "team", "bot", "system"].includes(kind) ? kind : "user") as Principal["kind"],
    id,
  };
}
const same = (a: Principal, b: Principal | undefined) =>
  b !== undefined && a.kind === b.kind && a.id === b.id;

/**
 * Static approvers (`approvers.static`), the requester resolver, and otherwise `approvers` given
 * here (or the owner). Exclusions as the policy lists them (all four by default). One group.
 */
export function simpleApprovalPolicies(
  options: { approvers?: Principal[]; autoApprove?: boolean } = {},
): ApprovalPolicies {
  return {
    open(input) {
      const p = input.policy;
      const excludeNames = p.exclude ?? ["requester", "run_initiator", "agent", "last_pusher"];
      const excluded: Principal[] = [];
      const add = (x: Principal | undefined) => {
        if (x && !excluded.some((e) => same(e, x))) excluded.push(x);
      };
      if (excludeNames.includes("requester")) add(input.parties.requester);
      if (excludeNames.includes("run_initiator")) add(input.parties.initiator);
      add(input.parties.agent);
      for (const c of input.parties.contributors ?? []) add(c);
      if (excludeNames.includes("last_pusher")) add(input.parties.lastPusher);
      let candidates: Principal[];
      if (p.approvers?.static) candidates = p.approvers.static.map(principalOf);
      else if (p.approvers?.resolver === "requester") candidates = [input.parties.requester];
      else candidates = options.approvers ?? [input.resolverInputs.owner];
      const eligible = candidates.filter((c) => !excluded.some((e) => sameAccount(e, c)));
      const timers: ApprovalOpened["timers"] = [];
      const remind = durationMs(p.timeout?.remind_every);
      const escalate = durationMs(p.timeout?.escalate_after);
      const expire = durationMs(p.timeout?.expire_after);
      if (remind) timers.push({ purpose: "approval_reminder", due: input.now + remind });
      if (escalate) timers.push({ purpose: "approval_escalation", due: input.now + escalate });
      if (expire) timers.push({ purpose: "approval_expiry", due: input.now + expire });
      return {
        ok: true,
        value: {
          quorum: [{ group: "approvers", required: p.count ?? 1, eligible }],
          excluded,
          ...(expire ? { expiresAt: input.now + expire } : {}),
          timers,
          ...(options.autoApprove && !input.parties.contributors?.length
            ? { autoApprove: true }
            : {}),
        },
      };
    },
    decide(state: ApprovalState, decision, parties: ApprovalParties): ApprovalVerdict {
      if (state.status !== "open")
        return { accepted: false, code: "not_open", message: "the approval is closed" };
      if (state.opened.expiresAt !== undefined && decision.at >= state.opened.expiresAt)
        return { accepted: false, code: "not_open", message: "the approval has expired" };
      if (decision.approvalId !== state.approvalId)
        return {
          accepted: false,
          code: "stale_binding",
          message: `the decision is for approval ${decision.approvalId}`,
        };
      if (!sameBindings(decision.bindsTo, state.bindsTo))
        return {
          accepted: false,
          code: "stale_binding",
          message:
            "the decision was made on a different version of the artifacts than the approval is bound to",
        };
      // As in @agentrail/approvals: the requester may withdraw (reject) though excluded.
      const withdrawing = decision.decision === "reject" && same(decision.actor, parties.requester);
      if (
        !withdrawing &&
        (state.opened.excluded.some((e) => same(e, decision.actor)) ||
          sameAccount(decision.actor, parties.agent) ||
          parties.contributors?.some((c) => sameAccount(c, decision.actor)))
      )
        return { accepted: false, code: "excluded", message: "excluded for separation of duties" };
      const group = state.opened.quorum[0];
      if (!withdrawing && !group?.eligible.some((e) => same(e, decision.actor)))
        return {
          accepted: false,
          code: "not_eligible",
          message: "not an approver for this approval",
        };
      if (state.decisions.some((d) => same(d.actor, decision.actor)))
        return { accepted: false, code: "already_decided", message: "you already decided" };
      const next: ApprovalState = {
        ...state,
        decisions: [
          ...state.decisions,
          {
            actor: decision.actor,
            decision: decision.decision,
            channel: decision.channel,
            ...(group ? { group: group.group } : {}),
            ...(decision.comment === undefined ? {} : { comment: decision.comment }),
            at: decision.at,
          },
        ],
      };
      if (decision.decision === "request_changes")
        return {
          accepted: true,
          state: { ...next, status: "changes_requested" },
          closed: "changes_requested",
        };
      if (decision.decision === "reject")
        return { accepted: true, state: { ...next, status: "rejected" }, closed: "rejected" };
      const approvals = next.decisions.filter(
        (d) =>
          d.decision === "approve" && !parties.contributors?.some((c) => sameAccount(c, d.actor)),
      ).length;
      if (group && approvals >= group.required)
        return { accepted: true, state: { ...next, status: "satisfied" }, closed: "satisfied" };
      return { accepted: true, state: next };
    },
  };
}

/**
 * Cost from the recorded usage; time as the agents' active time (`activeMs`), as
 * @agentrail/budgets counts it: waiting for a person uses none of it.
 */
export function simpleBudgetPolicy(): BudgetPolicy {
  return {
    status(limits: Limits, spent: Usage[], _startedAt: number, _now: number): BudgetStatus {
      const spentUsd = Math.round(spent.reduce((n, u) => n + u.costUsd, 0) * 1e6) / 1e6;
      const limitMs =
        limits.max_minutes !== undefined
          ? limits.max_minutes * 60_000
          : limits.max_hours !== undefined
            ? limits.max_hours * 3_600_000
            : undefined;
      const elapsedMs = spent.reduce((n, u) => n + Math.max(0, u.activeMs ?? 0), 0);
      const exceeded =
        limits.max_cost_usd !== undefined && spentUsd >= limits.max_cost_usd
          ? "cost"
          : limitMs !== undefined && elapsedMs >= limitMs
            ? "time"
            : undefined;
      return {
        spentUsd,
        ...(limits.max_cost_usd === undefined ? {} : { limitUsd: limits.max_cost_usd }),
        elapsedMs,
        ...(limitMs === undefined ? {} : { limitMs }),
        ...(exceeded ? { exceeded } : {}),
      };
    },
    remaining(_limits, status) {
      return {
        ...(status.limitUsd === undefined
          ? {}
          : { maxCostUsd: Math.max(0, status.limitUsd - status.spentUsd) }),
        ...(status.limitMs === undefined
          ? {}
          : { maxMinutes: Math.max(0, (status.limitMs - status.elapsedMs) / 60_000) }),
      };
    },
  };
}

export { restrictedControlAudit } from "./dispatch/control.ts";
