/**
 * builtin.changed_files_match_intent: the files changed match the scope the work item declared
 * (§5.5: "a CEL check comparing declared scope to the diff").
 *
 * The gate's schema has no fields of its own, so both halves are set where the evaluator is
 * made: where the declared scope comes from, and the CEL expression that compares it to the
 * diff. The defaults read a `Scope:` section from the work item's text and require every
 * changed file to be inside it.
 */
import type { CelVariables } from "@agentrail/cel";
import { reproduceDiff, touchedPaths } from "../change.ts";
import type { Change, GateContext, GateEvaluator, GateFinding, GateOutcome } from "../contract.ts";
import { failureFingerprint } from "../fingerprint.ts";
import { parseGlobs } from "../glob.ts";
import { oneLine, plural } from "../text.ts";
import { changeBinding, changeVariables, checkCel } from "./cel-scope.ts";

/** Where a declared scope came from. A PR body is author-controlled and cannot self-attest. */
export type ScopeProvenance = "work_item" | "pull_request" | "config";

/** The scope a work item declares: globs for the paths the change may touch. */
export type DeclaredScope = { paths: string[]; provenance?: ScopeProvenance };

/** Finds the declared scope. Null means the work item declares none. */
export type ScopeLookup = (
  ctx: GateContext,
) => DeclaredScope | null | Promise<DeclaredScope | null>;

export type ChangedFilesMatchIntentOptions = {
  /** Where the declared scope comes from. Default: `scopeFromWorkItem`. */
  scope?: ScopeLookup;
  /**
   * The CEL comparison. It reads `scope` (`declared`, `inside`, `outside`: lists of strings)
   * and `change`. Default: every changed file is inside the scope.
   */
  passWhen?: string;
  /** The result when no scope is declared. Default "pass": there is nothing to compare. */
  whenUndeclared?: "pass" | "inconclusive" | "fail";
};

export const DEFAULT_SCOPE_EXPRESSION = "size(scope.outside) == 0";

/** `scope` in the comparison expression. */
export const scopeVariables = {
  /** The globs the work item declared. */
  declared: ["string"],
  /** Changed paths that match one of them. */
  inside: ["string"],
  /** Changed paths that match none. */
  outside: ["string"],
} as const satisfies CelVariables;

const MAX_FINDINGS = 50;
const LIST_ITEM = /^\s*(?:[-*+]|\d+[.)])\s+(\S.*)?$/;
// "Scope" as a whole label: followed by a colon and entries, or alone on its line (a heading).
const SCOPE_LABEL =
  /^\s*(?:#{1,6}\s*)?(?:\*\*|__)?scope(?:\*\*|__)?\s*(?::(?:\*\*|__)?\s*(\S.*)?)?$/i;

/** A path or glob as someone would write it in an issue: no spaces, and it looks like a path. */
function entryOf(raw: string, needsPathShape: boolean): string | undefined {
  let text = raw.trim();
  const ticked = /^`([^`]+)`$/.exec(text);
  if (ticked) text = (ticked[1] as string).trim();
  text = text.replace(/^\.?\//, "");
  if (text === "" || /\s/.test(text)) return undefined;
  // Outside backticks, a bare word is more likely prose than a path.
  if (needsPathShape && !ticked && !/[/*]/.test(text)) return undefined;
  return text;
}

/**
 * Reads a declared scope out of a work item's text. Two forms count:
 *
 * ```
 * Scope: src/billing/**, `README.md`
 *
 * ## Scope
 * - src/billing/**
 * - `docs/billing.md`
 * ```
 *
 * On the `Scope:` line itself, entries are separated by commas, and one that isn't in backticks
 * must contain a `/` or a `*` ("Scope: all customers" is prose, not a path). List items under
 * the label hold one entry each. Returns null when there is no such section or it lists no
 * path.
 */
export function scopeFromText(text: string): DeclaredScope | null {
  const lines = text.split(/\r?\n/);
  const paths: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const label = SCOPE_LABEL.exec(lines[i] as string);
    if (!label) continue;
    const inline = (label[1] ?? "").trim();
    if (inline !== "") {
      for (const part of inline.split(",")) {
        const entry = entryOf(part, true);
        if (entry !== undefined) paths.push(entry);
      }
      continue;
    }
    // A list under the label; a blank line between the label and the list is fine.
    let j = i + 1;
    while (j < lines.length && (lines[j] as string).trim() === "") j++;
    for (; j < lines.length; j++) {
      const item = LIST_ITEM.exec(lines[j] as string);
      if (!item) break;
      const entry = entryOf(item[1] ?? "", false);
      if (entry !== undefined) paths.push(entry);
    }
  }
  const unique = [...new Set(paths)];
  return unique.length > 0 ? { paths: unique } : null;
}

/** True when the work item's text comes from the pull/merge request itself (author-controlled). */
export function isPullRequestSourceType(sourceType: string | undefined): boolean {
  return sourceType !== undefined && /(?:^|[._-])(pull_request|merge_request)$/i.test(sourceType);
}

/** The default lookup: the `Scope:` section of the change's work item, if it has one. */
export function scopeFromWorkItem(change: Change): DeclaredScope | null {
  const body = change.workItem?.body;
  if (body === undefined) return null;
  const scope = scopeFromText(body);
  if (!scope) return null;
  return isPullRequestSourceType(change.workItem?.sourceType)
    ? { ...scope, provenance: "pull_request" }
    : scope;
}

const error = (summary: string, detail?: string): GateOutcome => ({
  result: "error",
  summary,
  ...(detail !== undefined ? { detail } : {}),
});

export function createChangedFilesMatchIntentEvaluator(
  options: ChangedFilesMatchIntentOptions = {},
): GateEvaluator {
  const customLookup = options.scope;
  const lookup: ScopeLookup = customLookup ?? ((ctx) => scopeFromWorkItem(ctx.change));
  const expression = options.passWhen ?? DEFAULT_SCOPE_EXPRESSION;
  const whenUndeclared = options.whenUndeclared ?? "pass";
  return {
    kinds: ["builtin.changed_files_match_intent"],
    tier: "static",
    async evaluate(ctx) {
      const prBodySelfAttestation = async (): Promise<GateOutcome> => ({
        result: "inconclusive",
        summary: "Cannot verify intent scope from the pull request body (author-controlled)",
        metrics: { scope_declared: 0, scope_untrusted: 1 },
        fingerprint: await failureFingerprint(ctx.gate.name, ["pr_body_scope"]),
      });
      if (!customLookup && isPullRequestSourceType(ctx.change.workItem?.sourceType)) {
        return prBodySelfAttestation();
      }
      const declared = await lookup(ctx);
      if (declared?.provenance === "pull_request") {
        return prBodySelfAttestation();
      }
      if (!declared || declared.paths.length === 0) {
        return {
          result: whenUndeclared,
          summary: "The work item declares no scope, so there is nothing to compare",
          metrics: { scope_declared: 0 },
          ...(whenUndeclared === "pass"
            ? {}
            : { fingerprint: await failureFingerprint(ctx.gate.name, ["no_scope"]) }),
        };
      }
      const { globs, invalid } = parseGlobs(declared.paths);
      if (invalid.length > 0) {
        return error(
          `${plural(invalid.length, "scope glob")} could not be read`,
          invalid.map((i) => `${i.pattern}: ${i.error}`).join("\n"),
        );
      }
      const inside: string[] = [];
      const outside: string[] = [];
      for (const path of touchedPaths(ctx.change)) {
        (globs.some((glob) => glob.matches(path)) ? inside : outside).push(path);
      }

      const checked = checkCel(
        expression,
        { change: changeVariables, scope: scopeVariables },
        { change: changeBinding(ctx.change), scope: { declared: declared.paths, inside, outside } },
      );
      if (!checked.ok) {
        return error(
          checked.stage === "compile"
            ? "The scope comparison does not compile"
            : `The scope comparison could not be evaluated: ${oneLine(checked.message, 160)}`,
          `${checked.message}\n\npass_when: ${expression}`,
        );
      }
      const total = inside.length + outside.length;
      const metrics = {
        scope_declared: 1,
        files_inside: inside.length,
        files_outside: outside.length,
      };
      if (checked.value) {
        return {
          result: "pass",
          summary:
            outside.length === 0
              ? `All ${plural(total, "changed path")} inside the declared scope`
              : `${outside.length} of ${plural(total, "changed path")} outside the declared scope, which the policy allows`,
          metrics,
        };
      }
      const findings: GateFinding[] = outside.slice(0, MAX_FINDINGS).map((path) => ({
        severity: "medium",
        message: "Changed outside the declared scope",
        path,
      }));
      return {
        result: "fail",
        summary: `${outside.length} of ${plural(total, "changed path")} outside the declared scope`,
        detail: [
          `Declared scope: ${declared.paths.join(", ")}`,
          "Outside it:",
          ...outside.map((path) => `  ${path}`),
        ].join("\n"),
        reproduce: reproduceDiff(ctx.change, "--name-only"),
        ...(findings.length > 0 ? { findings } : {}),
        metrics,
        fingerprint: await failureFingerprint(ctx.gate.name, outside),
      };
    },
  };
}
