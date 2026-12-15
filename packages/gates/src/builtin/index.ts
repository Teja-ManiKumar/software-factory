/** The static-tier built-in gates. None of them needs a sandbox, a forge or a model. */
import type { GateEvaluator } from "../contract.ts";
import {
  type ChangedFilesMatchIntentOptions,
  createChangedFilesMatchIntentEvaluator,
} from "./changed-files-match-intent.ts";
import { createDedupeEvaluator, type DedupeLookup } from "./dedupe.ts";
import { createDiffLimitsEvaluator } from "./diff-limits.ts";
import { createPolicyEvaluator, type PolicyEvaluatorOptions } from "./policy.ts";
import { createProtectedPathsEvaluator } from "./protected-paths.ts";

export type StaticBuiltinOptions = {
  /**
   * Finds other open runs and pull requests for a work item. Without it `builtin.dedupe` has no
   * evaluator, so a mandatory dedupe gate fails closed instead of passing unchecked.
   */
  dedupe?: DedupeLookup;
  intent?: ChangedFilesMatchIntentOptions;
  policy?: PolicyEvaluatorOptions;
};

/**
 * Evaluators for `builtin.protected_paths`, `builtin.diff_limits`,
 * `builtin.changed_files_match_intent` and `policy`, plus `builtin.dedupe` when a lookup is
 * given. Pass them to `runGatePass` with the evaluators of the other tiers.
 */
export function createStaticBuiltins(options: StaticBuiltinOptions = {}): GateEvaluator[] {
  return [
    createProtectedPathsEvaluator(),
    createDiffLimitsEvaluator(),
    ...(options.dedupe ? [createDedupeEvaluator({ lookup: options.dedupe })] : []),
    createChangedFilesMatchIntentEvaluator(options.intent),
    createPolicyEvaluator(options.policy),
  ];
}

export {
  changeBinding,
  changeVariables,
  workBinding,
  workVariables,
} from "./cel-scope.ts";
export {
  type ChangedFilesMatchIntentOptions,
  createChangedFilesMatchIntentEvaluator,
  DEFAULT_SCOPE_EXPRESSION,
  type DeclaredScope,
  isPullRequestSourceType,
  type ScopeLookup,
  type ScopeProvenance,
  scopeFromText,
  scopeFromWorkItem,
  scopeVariables,
} from "./changed-files-match-intent.ts";
export { createDedupeEvaluator, type DedupeLookup, type OpenWork } from "./dedupe.ts";
export { createDiffLimitsEvaluator } from "./diff-limits.ts";
export {
  createPolicyEvaluator,
  type PolicyEvaluatorOptions,
  type PolicyScope,
} from "./policy.ts";
export {
  createProtectedPathsEvaluator,
  DEFAULT_PROTECTED_PATHS,
  parsePathsFile,
} from "./protected-paths.ts";
