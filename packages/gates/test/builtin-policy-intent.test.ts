import { builtinVariables, compile } from "@agentrail/cel";
import { describe, expect, it } from "vitest";
import {
  cachePolicyOf,
  changeBinding,
  changeVariables,
  createChangedFilesMatchIntentEvaluator,
  createPolicyEvaluator,
  scopeFromText,
  scopeFromWorkItem,
  workVariables,
} from "../src/index.ts";
import { BASE_SHA, contextFor, file, gate, HEAD_SHA, makeChange } from "./support.ts";

const policy = (passWhen: unknown, extra: Record<string, unknown> = {}) =>
  gate("docs_only", {
    kind: "policy",
    enforcement: "hard_mandatory",
    pass_when: passWhen,
    ...extra,
  });

describe("policy (CEL)", () => {
  const evaluator = createPolicyEvaluator();
  const docsChange = makeChange({
    files: [file("docs/guide.md", 12, 3), file("docs/index.md", 1, 0)],
  });
  const codeChange = makeChange({
    files: [file("docs/guide.md", 2, 0), file("src/export.ts", 40, 2)],
  });

  it("is a static-tier evaluator for `policy`, cacheable when it reads only the change", () => {
    expect(evaluator.kinds).toEqual(["policy"]);
    expect(evaluator.tier).toBe("static");
    expect(cachePolicyOf(evaluator)).toBe("always");
    expect(cachePolicyOf(createPolicyEvaluator({ scope: () => ({}) }))).toBe("never");
  });

  it("passes when the expression is true", async () => {
    const outcome = await evaluator.evaluate(
      contextFor(policy("change.paths.all(p, p.startsWith('docs/'))"), docsChange),
    );
    expect(outcome).toEqual({ result: "pass", summary: "Policy satisfied" });
  });

  it("fails with the gate's message when the expression is false", async () => {
    const outcome = await evaluator.evaluate(
      contextFor(
        policy("change.paths.all(p, p.startsWith('docs/'))", {
          message: "Docs changes may only touch docs/.",
        }),
        codeChange,
      ),
    );
    expect(outcome).toMatchObject({
      result: "fail",
      summary: "Docs changes may only touch docs/.",
      detail: "pass_when: change.paths.all(p, p.startsWith('docs/'))",
      findings: [{ severity: "medium", message: "Docs changes may only touch docs/." }],
    });
    expect(outcome.fingerprint).toMatch(/^[a-f0-9]{32}$/);
  });

  it("fails with the expression when the gate has no message", async () => {
    const outcome = await evaluator.evaluate(
      contextFor(policy("change.lines_changed < 10"), codeChange),
    );
    expect(outcome.summary).toBe("Policy not satisfied: change.lines_changed < 10");
  });

  it("exposes the change: the three declared fields, and what else a Change carries", async () => {
    const change = makeChange({
      files: [
        file("src/a.ts", 10, 5),
        file("assets/logo.png", 0, 0, { binary: true, status: "added" }),
        file("src/new.ts", 1, 1, { status: "renamed", previousPath: "src/old.ts" }),
      ],
      labels: ["factory", "safe-to-merge"],
      author: { login: "copilot-swe-agent[bot]", kind: "bot" },
    });
    expect(changeBinding(change)).toEqual({
      paths: ["src/a.ts", "assets/logo.png", "src/new.ts", "src/old.ts"],
      lines_changed: 17,
      files_changed: 3,
      lines_added: 11,
      lines_removed: 6,
      repo: "acme/web",
      base_ref: "main",
      head_ref: "factory/r_8f2c/fix",
      labels: ["factory", "safe-to-merge"],
      author: { login: "copilot-swe-agent[bot]", kind: "bot" },
      files: [
        { path: "src/a.ts", status: "modified", added: 10, removed: 5, binary: false },
        { path: "assets/logo.png", status: "added", added: 0, removed: 0, binary: true },
        { path: "src/new.ts", status: "renamed", added: 1, removed: 1, binary: false },
      ],
    });
    const truths = [
      "change.files_changed == 3 && change.lines_changed == 17",
      "change.lines_added == 11 && change.lines_removed == 6",
      // A rename touches its old path too.
      "change.paths.exists(p, p == 'src/old.ts')",
      "change.author.kind == 'bot' && change.author.login.startsWith('copilot')",
      "change.labels.exists(l, l == 'safe-to-merge')",
      "change.base_ref == 'main' && change.repo == 'acme/web'",
      "change.files.exists(f, f.binary && f.status == 'added')",
      "change.files.all(f, f.added + f.removed <= 15)",
    ];
    for (const expression of truths) {
      const outcome = await evaluator.evaluate(contextFor(policy(expression), change));
      expect([expression, outcome.result, outcome.detail]).toEqual([expression, "pass", undefined]);
    }
  });

  it("declares at least what `factory validate` declares for `change`", () => {
    for (const [field, type] of Object.entries(builtinVariables.change)) {
      expect((changeVariables as Record<string, unknown>)[field]).toEqual(type);
    }
    // The risk rule from examples/workflows/dev.issue-to-pr.yaml compiles in this scope.
    const rule = "change.paths.exists(p, p.startsWith('infra/') || p.startsWith('billing/'))";
    expect(compile(rule, { variables: { change: changeVariables } }).ok).toBe(true);
  });

  it("exposes the work item the change carries", async () => {
    const change = makeChange({
      workItem: {
        id: "w_482",
        title: "Fix null check in invoice export",
        body: "Scope: billing/**",
      },
    });
    const yes = await evaluator.evaluate(
      contextFor(
        policy("work.id == 'w_482' && work.title.contains('null') && has(work.body)"),
        change,
      ),
    );
    expect(yes.result).toBe("pass");
    // `work` is typed from the WorkItem schema, as in `factory validate`.
    expect(workVariables().variables.work).toMatchObject({ id: "string", labels: ["string"] });
  });

  it("is an error when the expression reads something that has no value", async () => {
    // No work item on this change, and the expression needs one.
    const outcome = await evaluator.evaluate(contextFor(policy("work.title != ''"), makeChange()));
    expect(outcome.result).toBe("error");
    expect(outcome.summary).toContain("could not be evaluated");
    // `has()` is how a policy asks first.
    const guarded = await evaluator.evaluate(
      contextFor(
        policy("!has(work.title) || work.title != ''"),
        makeChange({ workItem: { id: "w_1", title: "" } }),
      ),
    );
    expect(guarded.result).toBe("fail");
  });

  it("is an error when the expression doesn't compile, with the diagnostics", async () => {
    for (const [expression, expected] of [
      ["change.paths.all(p, p.startsWith('docs/')", "1:"],
      ["change.pathz.size() == 0", "pathz"],
      ["change.lines_changed", "expected bool"],
      ["risk.tier == 'low'", "risk"],
    ] as const) {
      const outcome = await evaluator.evaluate(contextFor(policy(expression), docsChange));
      expect(outcome.result).toBe("error");
      expect(outcome.summary).toBe("The policy expression does not compile");
      expect(outcome.detail).toContain(expected);
      expect(outcome.detail).toContain(`pass_when: ${expression}`);
    }
  });

  it("reads an open schema field as dyn, and errors at evaluation when the work item lacks it", async () => {
    // work.params is open in the WorkItem schema, so it is declared dyn and the expression
    // compiles; this Change's work item sets no params, so evaluation fails, naming the field.
    const outcome = await evaluator.evaluate(
      contextFor(
        policy("work.params.priority == 'high'"),
        makeChange({ workItem: { id: "w_1", title: "t" } }),
      ),
    );
    expect(outcome.result).toBe("error");
    expect(outcome.summary).toContain("could not be evaluated");
    expect(outcome.detail).toContain('missing field "params"');
    expect(workVariables().open).toEqual(["work.params.*"]);
  });

  it("is an error when the gate has no expression", async () => {
    for (const missing of [undefined, "", "   ", 42]) {
      const outcome = await evaluator.evaluate(contextFor(policy(missing), docsChange));
      expect(outcome).toEqual({
        result: "error",
        summary: "The policy gate has no `pass_when` expression",
      });
    }
  });

  it("takes more variables from an injected scope: risk, run, params, the whole work item", async () => {
    const scoped = createPolicyEvaluator({
      scope: (ctx) => ({
        variables: {
          risk: builtinVariables.risk,
          run: builtinVariables.run,
          params: { max_lines: "int" },
        },
        bindings: {
          risk: { tier: "low" },
          run: { id: "r_8f2c", status: "verifying", reason: "", in_change_window: true },
          params: { max_lines: 400 },
          work: {
            id: "w_482",
            title: "Fix",
            labels: ["bug"],
            class: "bugfix",
            gateName: ctx.gate.name,
          },
        },
      }),
    });
    const expression =
      "risk.tier == 'low' && run.in_change_window && change.lines_changed <= params.max_lines && work.class == 'bugfix' && work.labels.exists(l, l == 'bug')";
    expect((await scoped.evaluate(contextFor(policy(expression), codeChange))).result).toBe("pass");
    expect(
      (await scoped.evaluate(contextFor(policy("risk.tier == 'high'"), codeChange))).result,
    ).toBe("fail");
  });

  it("fingerprints the policy, so the same policy failing again is the same failure", async () => {
    const a = await evaluator.evaluate(contextFor(policy("change.lines_changed < 10"), codeChange));
    const b = await evaluator.evaluate(
      contextFor(policy("change.lines_changed < 10"), makeChange({ files: [file("x.ts", 900)] })),
    );
    const c = await evaluator.evaluate(contextFor(policy("change.files_changed < 1"), codeChange));
    expect(a.fingerprint).toBe(b.fingerprint);
    expect(a.fingerprint).not.toBe(c.fingerprint);
  });
});

describe("scopeFromText", () => {
  it("reads a comma-separated Scope: line", () => {
    expect(
      scopeFromText("Fix the export.\n\nScope: src/billing/**, `README.md`, ./docs/billing.md\n"),
    ).toEqual({
      paths: ["src/billing/**", "README.md", "docs/billing.md"],
    });
  });

  it("reads a list under a Scope heading or label", () => {
    const body = [
      "## Problem",
      "The export crashes.",
      "",
      "## Scope",
      "",
      "- `billing/export.ts`",
      "- billing/export.test.ts",
      "* docs/**",
      "1. CHANGELOG.md",
      "",
      "## Notes",
      "- not/a/scope/entry.ts",
    ].join("\n");
    expect(scopeFromText(body)).toEqual({
      paths: ["billing/export.ts", "billing/export.test.ts", "docs/**", "CHANGELOG.md"],
    });
    expect(scopeFromText("**Scope:**\n- src/**\n")).toEqual({ paths: ["src/**"] });
    expect(scopeFromText("**Scope**: src/**, test/**")).toEqual({ paths: ["src/**", "test/**"] });
    expect(scopeFromText("**Scope:** `README.md`")).toEqual({ paths: ["README.md"] });
    expect(scopeFromText("scope:\n- src/**\n")).toEqual({ paths: ["src/**"] });
  });

  it("does not mistake prose for paths", () => {
    expect(scopeFromText("Scope: all billing customers")).toBeNull();
    expect(scopeFromText("Scope: everything.")).toBeNull();
    expect(scopeFromText("## Scope\n\nThis affects the export page.\n")).toBeNull();
    expect(scopeFromText("## Scope\n- the export page only\n- `billing/**`\n")).toEqual({
      paths: ["billing/**"],
    });
    expect(scopeFromText("The scope of this work is small.")).toBeNull();
    // "Scope" has to be the whole label, not the start of another word or sentence.
    expect(scopeFromText("scoped/package/**")).toBeNull();
    expect(scopeFromText("Scope creep: src/x/**")).toBeNull();
    expect(scopeFromText("Scopes: src/x/**")).toBeNull();
    expect(scopeFromText("")).toBeNull();
  });

  it("removes duplicates and joins several sections", () => {
    expect(scopeFromText("Scope: src/**\nScope: src/**, test/**")).toEqual({
      paths: ["src/**", "test/**"],
    });
  });

  it("scopeFromWorkItem reads the work item's body", () => {
    expect(scopeFromWorkItem(makeChange())).toBeNull();
    expect(scopeFromWorkItem(makeChange({ workItem: { id: "w_1", title: "t" } }))).toBeNull();
    expect(
      scopeFromWorkItem(
        makeChange({ workItem: { id: "w_1", title: "t", body: "Scope: billing/**" } }),
      ),
    ).toEqual({ paths: ["billing/**"] });
  });
});

describe("builtin.changed_files_match_intent", () => {
  const intent = gate("scope", {
    kind: "builtin.changed_files_match_intent",
    enforcement: "soft_mandatory",
  });
  const workItem = (body: string) => ({ id: "w_482", title: "Fix null check", body });
  const evaluator = createChangedFilesMatchIntentEvaluator();

  it("is a static-tier evaluator for its kind", () => {
    expect(evaluator.kinds).toEqual(["builtin.changed_files_match_intent"]);
    expect(evaluator.tier).toBe("static");
  });

  it("passes when every changed path is inside the declared scope", async () => {
    const change = makeChange({
      files: [file("billing/export.ts", 31, 6), file("billing/export.test.ts", 7, 0)],
      workItem: workItem("Scope: billing/**"),
    });
    expect(await evaluator.evaluate(contextFor(intent, change))).toEqual({
      result: "pass",
      summary: "All 2 changed paths inside the declared scope",
      metrics: { scope_declared: 1, files_inside: 2, files_outside: 0 },
    });
  });

  it("fails naming the paths outside the scope", async () => {
    const change = makeChange({
      files: [file("billing/export.ts"), file("auth/session.ts"), file("package.json")],
      workItem: workItem("## Scope\n- billing/**\n- `docs/billing.md`\n"),
    });
    const outcome = await evaluator.evaluate(contextFor(intent, change));
    expect(outcome).toMatchObject({
      result: "fail",
      summary: "2 of 3 changed paths outside the declared scope",
      detail:
        "Declared scope: billing/**, docs/billing.md\nOutside it:\n  auth/session.ts\n  package.json",
      reproduce: `git diff --name-only ${BASE_SHA}...${HEAD_SHA}`,
      findings: [
        {
          severity: "medium",
          message: "Changed outside the declared scope",
          path: "auth/session.ts",
        },
        { severity: "medium", message: "Changed outside the declared scope", path: "package.json" },
      ],
      metrics: { scope_declared: 1, files_inside: 1, files_outside: 2 },
    });
    expect(outcome.fingerprint).toMatch(/^[a-f0-9]{32}$/);
  });

  it("counts the old path of a rename: moving a file out of scope is outside it", async () => {
    const change = makeChange({
      files: [file("billing/new.ts", 0, 0, { status: "renamed", previousPath: "auth/old.ts" })],
      workItem: workItem("Scope: billing/**"),
    });
    const outcome = await evaluator.evaluate(contextFor(intent, change));
    expect(outcome.findings?.map((f) => f.path)).toEqual(["auth/old.ts"]);
  });

  it("passes by default when the work item declares no scope, and can be made stricter", async () => {
    const noScope = makeChange({ workItem: workItem("Please fix the crash.") });
    expect(await evaluator.evaluate(contextFor(intent, noScope))).toEqual({
      result: "pass",
      summary: "The work item declares no scope, so there is nothing to compare",
      metrics: { scope_declared: 0 },
    });
    expect((await evaluator.evaluate(contextFor(intent, makeChange()))).result).toBe("pass");

    for (const whenUndeclared of ["inconclusive", "fail"] as const) {
      const strict = createChangedFilesMatchIntentEvaluator({ whenUndeclared });
      const outcome = await strict.evaluate(contextFor(intent, noScope));
      expect(outcome.result).toBe(whenUndeclared);
      expect(outcome.fingerprint).toMatch(/^[a-f0-9]{32}$/);
    }
  });

  it("returns inconclusive when the work item body comes from the PR itself (author self-attestation)", async () => {
    const widened = makeChange({
      files: [file("auth/session.ts")],
      workItem: {
        id: "w_pr_1",
        title: "Update auth",
        body: "Scope: **/*",
        sourceType: "github.pull_request",
      },
    });
    const widenedOutcome = await evaluator.evaluate(contextFor(intent, widened));
    expect(widenedOutcome).toMatchObject({
      result: "inconclusive",
      summary: "Cannot verify intent scope from the pull request body (author-controlled)",
      metrics: { scope_declared: 0, scope_untrusted: 1 },
    });
    expect(widenedOutcome.fingerprint).toMatch(/^[a-f0-9]{32}$/);

    // Omitting Scope: in a PR body also cannot downgrade the gate to pass.
    const omitted = makeChange({
      files: [file("auth/session.ts")],
      workItem: {
        id: "w_pr_2",
        title: "Update auth",
        body: "No scope section here",
        sourceType: "github.pull_request",
      },
    });
    expect((await evaluator.evaluate(contextFor(intent, omitted))).result).toBe("inconclusive");

    // Workflow mode (issue body) remains unchanged.
    const fromIssue = makeChange({
      files: [file("billing/export.ts")],
      workItem: {
        id: "w_issue_1",
        title: "Fix export",
        body: "Scope: billing/**",
        sourceType: "github.issue",
      },
    });
    expect((await evaluator.evaluate(contextFor(intent, fromIssue))).result).toBe("pass");

    // A custom lookup that marks provenance as pull_request is also rejected as inconclusive.
    const untrustedLookup = createChangedFilesMatchIntentEvaluator({
      scope: () => ({ paths: ["**/*"], provenance: "pull_request" }),
    });
    expect((await untrustedLookup.evaluate(contextFor(intent, fromIssue))).result).toBe(
      "inconclusive",
    );

    // A custom lookup sourcing from a linked issue / base config still works for PR changes.
    const trustedLookup = createChangedFilesMatchIntentEvaluator({
      scope: () => ({ paths: ["billing/**"], provenance: "config" }),
    });
    expect((await trustedLookup.evaluate(contextFor(intent, widened))).result).toBe("fail");
  });

  it("takes the declared scope from an injected lookup", async () => {
    const fromPlan = createChangedFilesMatchIntentEvaluator({
      scope: async (ctx) => (ctx.change.workItem ? { paths: ["src/**"] } : null),
    });
    const inside = makeChange({ workItem: workItem("no scope section here") });
    expect((await fromPlan.evaluate(contextFor(intent, inside))).result).toBe("pass");
    const outside = makeChange({ files: [file("infra/main.tf")], workItem: workItem("") });
    expect((await fromPlan.evaluate(contextFor(intent, outside))).result).toBe("fail");
  });

  it("compares with a CEL expression, which can be replaced", async () => {
    // Allow lockfiles and up to one stray file.
    const lenient = createChangedFilesMatchIntentEvaluator({
      passWhen:
        "scope.outside.all(p, p.endsWith('.lock') || p == 'package.json') || size(scope.outside) <= 1",
    });
    const change = (paths: string[]) =>
      makeChange({ files: paths.map((p) => file(p)), workItem: workItem("Scope: billing/**") });
    const ok = await lenient.evaluate(
      contextFor(intent, change(["billing/a.ts", "bun.lock", "package.json"])),
    );
    expect(ok).toMatchObject({
      result: "pass",
      summary: "2 of 3 changed paths outside the declared scope, which the policy allows",
    });
    const tooFar = await lenient.evaluate(
      contextFor(intent, change(["billing/a.ts", "auth/a.ts", "auth/b.ts"])),
    );
    expect(tooFar.result).toBe("fail");
    // The expression also sees the change and the declared globs.
    const sees = createChangedFilesMatchIntentEvaluator({
      passWhen: "size(scope.declared) == 1 && size(scope.inside) == change.files_changed",
    });
    expect((await sees.evaluate(contextFor(intent, change(["billing/a.ts"])))).result).toBe("pass");
  });

  it("is an error when the comparison doesn't compile or a scope glob can't be read", async () => {
    const broken = createChangedFilesMatchIntentEvaluator({ passWhen: "scope.outsid.size() == 0" });
    const change = makeChange({ workItem: workItem("Scope: billing/**") });
    const outcome = await broken.evaluate(contextFor(intent, change));
    expect(outcome).toMatchObject({
      result: "error",
      summary: "The scope comparison does not compile",
    });

    const badGlob = createChangedFilesMatchIntentEvaluator({
      scope: () => ({ paths: ["has space/**"] }),
    });
    expect(await badGlob.evaluate(contextFor(intent, change))).toMatchObject({
      result: "error",
      summary: "1 scope glob could not be read",
    });
  });
});
