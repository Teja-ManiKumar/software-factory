import type { Binding, Principal } from "@agentrail/contracts";
import type { DirectoryView, GitChange } from "@agentrail/workflow";
import type { AuthenticatedDecisionInput } from "./policies.ts";

/**
 * The fields of a GitHub pull request review (REST `GET /repos/{o}/{r}/pulls/{n}/reviews`, or a
 * `pull_request_review` webhook's `review`) that the mapping reads. The caller fetches it.
 */
export type GitHubReview = {
  id: number;
  user: { login: string; id?: number; type?: string } | null;
  /** `APPROVED`, `CHANGES_REQUESTED`, `COMMENTED`, `DISMISSED` or `PENDING`. */
  state: string;
  /** The commit the review was submitted on. */
  commit_id: string | null;
  body?: string | null;
  submitted_at?: string | null;
  html_url?: string;
};

export type GitHubReviewContext = {
  approvalId: string;
  /**
   * The approval's bindings: exactly the change whose head is `change.headSha`. An approval that
   * also binds anything else (a plan, a spec) can't be decided by a GitHub review.
   */
  bindsTo: Binding[];
  change: Pick<GitChange, "headSha">;
  /** Resolves the current binding by GitHub account id when both sides carry it. */
  directory?: DirectoryView;
  /** Active GitHub host (e.g. `github.com`). When set, numeric solo identities are looked up as `github:<host>:<id>`. */
  host?: string;
  /** Solo-mode mapping keyed by `github:<host>:<id>` (or `github:<id>` when `host` is omitted) for numeric ids, or lowercased login when absent. */
  identities?: Record<string, Principal>;
  /** The decision time when the review has no `submitted_at`. */
  receivedAt: number;
};

export type GitHubReviewMapping =
  | { kind: "decision"; decision: AuthenticatedDecisionInput }
  | {
      kind: "ignored";
      reason:
        | "comment_only"
        | "dismissed"
        | "pending"
        | "stale_commit"
        | "no_user"
        | "bot"
        | "unknown_state"
        | "compound_binding";
      message: string;
    };

/**
 * A GitHub review as an approval decision on channel `github_review`. Only an `APPROVED` or
 * `CHANGES_REQUESTED` review submitted on the bound change's head commit counts: a review of an
 * older commit saw different code. The decision still goes through `decide`, which checks the
 * reviewer's eligibility and separation of duties.
 */
export function decisionFromGitHubReview(
  review: GitHubReview,
  context: GitHubReviewContext,
): GitHubReviewMapping {
  const state = review.state.toUpperCase();
  if (state === "COMMENTED")
    return {
      kind: "ignored",
      reason: "comment_only",
      message: "a comment-only review decides nothing",
    };
  if (state === "DISMISSED")
    return { kind: "ignored", reason: "dismissed", message: "the review was dismissed" };
  if (state === "PENDING")
    return { kind: "ignored", reason: "pending", message: "the review has not been submitted" };
  if (state !== "APPROVED" && state !== "CHANGES_REQUESTED")
    return {
      kind: "ignored",
      reason: "unknown_state",
      message: `unknown review state ${review.state}`,
    };
  if (!review.user)
    return {
      kind: "ignored",
      reason: "no_user",
      message: "the review has no author (deleted account)",
    };
  if (review.user.type === "Bot")
    return {
      kind: "ignored",
      reason: "bot",
      message: `${review.user.login} is a bot; only a person can approve`,
    };
  const head = context.change.headSha.toLowerCase();
  if (!review.commit_id || review.commit_id.toLowerCase() !== head)
    return {
      kind: "ignored",
      reason: "stale_commit",
      message: `the review was submitted on ${review.commit_id ?? "an unknown commit"}, not the approved head ${context.change.headSha}`,
    };
  // A forge review attests to one Git head and nothing else: it can't stand for a plan or a
  // spec the approval also binds, which GitHub never showed the reviewer.
  if (context.bindsTo.length !== 1)
    return {
      kind: "ignored",
      reason: "compound_binding",
      message:
        "the approval binds more than the change; a GitHub review shows only the change, so decide it in the web app",
    };
  if (
    review.user.id !== undefined &&
    (!Number.isSafeInteger(review.user.id) || review.user.id <= 0)
  )
    return {
      kind: "ignored",
      reason: "no_user",
      message: "the review has an invalid author id",
    };
  const login = review.user.login;
  const numericId = review.user.id;
  const identity = {
    kind: "github" as const,
    login,
    ...(numericId !== undefined && { id: numericId }),
  };
  const team = context.directory?.mode === "team" ? context.directory : undefined;
  const own = (key: string): Principal | undefined =>
    context.identities && Object.hasOwn(context.identities, key)
      ? context.identities[key]
      : undefined;
  // In solo mode, when GitHub provides a numeric user id, resolve only by that stable id and
  // refuse login-only matches so a recycled username cannot inherit approver eligibility.
  const host = context.host?.trim().toLowerCase();
  const numericKey = host ? `github:${host}:${numericId}` : `github:${numericId}`;
  const soloActor: Principal =
    numericId !== undefined
      ? (own(numericKey) ?? { kind: "user", id: `github/${numericId}` })
      : (own(login.toLowerCase()) ?? { kind: "user", id: login });
  const actor = team ? team.resolve(identity) : soloActor;
  const submitted = review.submitted_at ? Date.parse(review.submitted_at) : Number.NaN;
  const body = review.body?.trim();
  const decision: AuthenticatedDecisionInput = {
    approvalId: context.approvalId,
    actor,
    ...((team || numericId !== undefined) && { authenticatedBy: identity }),
    decision: state === "APPROVED" ? "approve" : "request_changes",
    channel: "github_review",
    bindsTo: context.bindsTo,
    at: Number.isNaN(submitted) ? context.receivedAt : submitted,
  };
  if (body) decision.comment = body;
  else if (state === "CHANGES_REQUESTED")
    // GitHub allows a changes request whose only text is in line comments.
    decision.comment = `Changes requested in a GitHub review${review.html_url ? `: ${review.html_url}` : ""}`;
  return { kind: "decision", decision };
}
