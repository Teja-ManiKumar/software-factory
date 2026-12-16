import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createEffectors } from "@agentrail/effectors";
import { createGitHubClient } from "@agentrail/github";
import { gitChangeOf, latestPull, type ReviewDelivery } from "@agentrail/workflow";
import { expect, it } from "vitest";
import { reviewer, second, setup } from "../../../workflow/test/fixture.ts";
import {
  createReviewBridge,
  createSoloOwnerResolver,
  currentPositions,
  mergeReviewCheck,
} from "../../src/up-reviews.ts";

async function waitingReview() {
  const t = await setup();
  const id = await t.submit();
  await t.drain();
  const head = (await t.view(id)).artifacts.change?.git?.commit;
  if (!head) throw Error("missing change");
  return { t, review: { user: { login: "reviewer", type: "User" }, commit_id: head } };
}

// REV-01: both positions are visible in one response. Observe which decision the bridge forwards.
it("uses the reviewer's latest substantive position on the current head", async () => {
  const { t, review } = await waitingReview();
  const decisions: string[] = [];
  const bridge = createReviewBridge({
    runs: t.engine,
    onWarning: () => {},
    get: async () =>
      Response.json([
        { ...review, id: 10, state: "APPROVED" },
        { ...review, id: 11, state: "CHANGES_REQUESTED", body: "Please add a test." },
      ]),
    coordinator: {
      dismissReview: async () => {},
      finishReviews: async () => {},
      async act(_id, action) {
        if (action.kind === "decide") decisions.push(action.decision);
        return { ok: true, value: undefined };
      },
    },
  });
  await bridge.poll();
  expect(decisions).toEqual(["request_changes"]);
});

// REV-02: a quiet first page has its own ETag; the last page can still gain a review.
it("rechecks the last review page after a 304 on the first page", async () => {
  const { t, review } = await waitingReview();
  let secondPoll = false;
  const next = "https://forge.example/page2";
  const bridge = createReviewBridge({
    runs: t.engine,
    onWarning: () => {},
    coordinator: {
      dismissReview: async () => {},
      finishReviews: async () => {},
      act: async () => ({ ok: true, value: undefined }),
    },
    async get(path, etag) {
      if (path === next)
        return Response.json(secondPoll ? [{ ...review, id: 102, state: "APPROVED" }] : []);
      const headers = { etag: '"first"', link: `<${next}>; rel="next"` };
      if (etag) return new Response(null, { status: 304, headers });
      return Response.json([{ ...review, id: 1, state: "COMMENTED" }], { headers });
    },
  });
  expect(await bridge.poll()).toBe(0);
  secondPoll = true;
  expect(await bridge.poll()).toBe(1);
});

// P1-F5 (REV-01): a later comment takes no position, so the approval before it still counts; a
// dismissed review counts for nothing; another reviewer's changes request goes first.
it("keeps a position through a later comment, and forwards changes requests first", async () => {
  const { t, review } = await waitingReview();
  const decisions: string[] = [];
  const other = { ...review, user: { login: "second", type: "User" } };
  const third = { ...review, user: { login: "third", type: "User" } };
  const bridge = createReviewBridge({
    runs: t.engine,
    onWarning: () => {},
    get: async () =>
      Response.json([
        { ...review, id: 20, state: "APPROVED" },
        { ...review, id: 21, state: "COMMENTED", body: "Nice." },
        { ...third, id: 22, state: "DISMISSED" },
        { ...other, id: 23, state: "CHANGES_REQUESTED", body: "Rename it." },
      ]),
    coordinator: {
      dismissReview: async () => {},
      finishReviews: async () => {},
      async act(_id, action) {
        if (action.kind === "decide") decisions.push(action.decision);
        return { ok: false, error: { code: "not_eligible", message: "probe" } };
      },
    },
  });
  await bridge.poll();
  expect(decisions).toEqual(["request_changes", "approve"]);
});

async function waitingForQuorum(count = 2) {
  const t = await setup({
    approvers: [reviewer, second, { kind: "user", id: "third" }],
    docs: [
      {
        file: ".factory/workflows/two.yaml",
        data: {
          apiVersion: "factory/v1beta1",
          kind: "WorkflowTemplate",
          metadata: { name: "two", version: 1 },
          extends: "dev.issue-to-pr@1",
          spec: { approvals: { review: { count } } },
        },
      },
    ],
  });
  const id = await t.submit({ workflow: "two" });
  await t.drain();
  const head = (await t.view(id)).artifacts.change?.git?.commit;
  const first = {
    id: 1,
    commit_id: head,
    user: { login: reviewer.id, type: "User" },
    state: "APPROVED",
    body: "Looks good.",
  };
  const reviews = [first];
  const connect = () =>
    createReviewBridge({
      runs: t.engine,
      coordinator: t.coordinator,
      onWarning: (msg) => {
        throw Error(msg);
      },
      get: async (path) => Response.json(path.includes("/comments?") ? [] : reviews),
    });
  const bridge = connect();
  expect(await bridge.poll()).toBe(1);
  expect((await t.view(id)).status).toBe("awaiting_approval");
  expect(Object.values((await t.view(id)).approvals)[0]?.decisions[0]?.githubReviewId).toBe(1);
  return { t, id, reviews, first, bridge, connect };
}

it("invalidates a counted vote dismissed between polls, even after a bridge restart", async () => {
  const { t, id, reviews, first, connect } = await waitingForQuorum();
  const bridge = connect();
  first.state = "DISMISSED";
  reviews.push({ ...first, id: 2, user: { login: second.id, type: "User" }, state: "APPROVED" });
  expect(await bridge.poll()).toBe(0);
  await t.drain();
  const reopened = await t.view(id);
  expect(reopened.status).toBe("awaiting_approval");
  expect(Object.values(reopened.approvals).map((a) => a.status)).toEqual(["invalidated", "open"]);
  expect(await bridge.poll()).toBe(1);
  await t.drain();
  expect((await t.view(id)).status).toBe("awaiting_approval");
  expect(await bridge.poll()).toBe(0);
  reviews.push({ ...first, id: 3, state: "APPROVED" });
  expect(await bridge.poll()).toBe(1);
  expect(Object.values((await t.view(id)).approvals).at(-1)?.status).toBe("satisfied");
});

it("replays a still-valid GitHub vote after a dismissal, once per round", async () => {
  const { t, id, reviews, first, bridge } = await waitingForQuorum(3);
  reviews.push({ ...first, id: 2, user: { login: second.id, type: "User" } });
  expect(await bridge.poll()).toBe(1);
  first.state = "DISMISSED";
  expect(await bridge.poll()).toBe(0);
  await t.drain();
  expect(await bridge.poll()).toBe(1);
  expect(await bridge.poll()).toBe(0);
  const current = Object.values((await t.view(id)).approvals).at(-1);
  expect(current?.decisions.map((d) => d.githubReviewId)).toEqual([2]);
  expect((await t.checkLog()).matches).toBe(true);
});

it("delivers a later changes request from a reviewer whose GitHub vote was already counted", async () => {
  const { t, reviews, first, bridge } = await waitingForQuorum();
  reviews.push({
    ...first,
    id: 2,
    state: "CHANGES_REQUESTED",
    body: "Please cover the null case.",
  });
  expect(await bridge.poll()).toBe(1);
  await t.drain();
  expect(t.executor.requests.at(-1)?.feedback).toMatchObject({
    cause: "changes_requested",
    text: "Please cover the null case.",
  });
});

it("keeps pending guidance when a dismissal invalidates an open round", async () => {
  const { t, id, first, bridge } = await waitingForQuorum();
  const approval = Object.values((await t.view(id)).approvals)[0];
  if (!approval) throw Error("missing approval");
  const message = "Cover the empty input case.";
  const via: ReviewDelivery = { channel: "github_review", reviewApprovalId: approval.approvalId };
  const result = await t.coordinator.act(id, { kind: "guide", message }, second, "remark", via);
  expect(result.ok).toBe(true);
  first.state = "DISMISSED";
  await bridge.poll();
  await t.drain();
  expect(Object.values((await t.view(id)).approvals).map((a) => a.status)).toEqual([
    "invalidated",
    "open",
  ]);
  await bridge.poll();
  await t.drain();
  expect(t.executor.requests.at(-1)?.feedback).toEqual({ cause: "guidance", text: message });
  expect((await t.checkLog()).matches).toBe(true);
});

async function satisfiedMerge(unavailable = false) {
  const { t, id, first, reviews, bridge } = await waitingForQuorum();
  reviews.push({ ...first, id: 2, user: { login: second.id, type: "User" } });
  expect(await bridge.poll()).toBe(1);
  const view = await t.view(id);
  const approval = Object.values(view.approvals)[0];
  const change = gitChangeOf(view);
  const pull = latestPull(view);
  if (approval?.status !== "satisfied" || !change || !pull) throw Error("missing approval or PR");
  const writes: string[] = [];
  const reads: string[] = [];
  const client = createGitHubClient({
    baseUrl: "https://forge.example",
    tokenProvider: { getToken: async () => ({ ok: true, value: "test-token-merge" }) },
    async fetch(url, init) {
      if (url.pathname === "/graphql") {
        if (String(init.body).includes("enqueuePullRequest")) {
          writes.push("enqueue");
          return Response.json({
            data: { enqueuePullRequest: { mergeQueueEntry: { id: "entry" } } },
          });
        }
        return Response.json({
          data: {
            repository: {
              pullRequest: {
                ...pull,
                id: "pr",
                headRefOid: change.git.headSha,
                baseRefName: "main",
                baseRefOid: change.git.baseSha,
                merged: false,
                isDraft: false,
                mergeCommit: null,
                mergeQueue: { id: "queue" },
                mergeQueueEntry: null,
                autoMergeRequest: null,
              },
            },
          },
        });
      }
      reads.push(url.pathname + url.search);
      if (url.searchParams.has("page"))
        return unavailable ? new Response(null, { status: 503 }) : Response.json(reviews.slice(1));
      return Response.json([first], { headers: { link: `<${url}&page=2>; rel="next"` } });
    },
  });
  const merge = createEffectors({
    client,
    owner: "acme",
    botLogin: "factory[bot]",
    runBaseUrl: "https://factory.example",
    verifyMergeApproval: mergeReviewCheck({ github: client, view: async () => view }),
  }).find((e) => e.name === "github.merge_pull_request");
  if (!merge) throw Error("missing merge");
  const submit = () =>
    merge.apply(
      {
        runId: id,
        effect: merge.name,
        stage: { id: "merge", attempt: 1 },
        idempotencyKey: "merge",
        workItem: view.workItem,
        approval,
        change,
        params: { number: pull.number },
      },
      new AbortController().signal,
    );
  return { submit, reviews, first, approval, writes, reads };
}

it("refuses enqueue after a counted dismissal even if an unrecorded reviewer approves", async () => {
  const { submit, reviews, first, writes, reads } = await satisfiedMerge();
  first.state = "DISMISSED";
  reviews.push({ ...first, id: 3, user: { login: "third", type: "User" }, state: "APPROVED" });
  expect(await submit()).toMatchObject({ ok: false, error: { code: "review_quorum_lost" } });
  expect(reads).toHaveLength(2);
  expect(writes).toEqual([]);
});

it("enqueues when a surviving GitHub vote and a recorded web vote still fill quorum", async () => {
  const { submit, first, approval, writes } = await satisfiedMerge();
  // Model a surplus eligible decision in the journal. The simple fixture closes at two.
  approval.decisions.push({
    actor: { kind: "user", id: "third" },
    channel: "web",
    decision: "approve",
    at: "2026-11-25T10:00:00.000Z",
  });
  first.state = "DISMISSED";
  expect(await submit()).toMatchObject({ ok: true, result: { status: "queued" } });
  expect(writes).toEqual(["enqueue"]);
});

it("refuses a wrong-head vote or a later request for changes on another page", async () => {
  const { submit, first, reviews, writes } = await satisfiedMerge();
  const head = first.commit_id;
  first.commit_id = "b".repeat(40);
  expect(await submit()).toMatchObject({ ok: false, error: { code: "review_quorum_lost" } });
  first.commit_id = head;
  reviews.push({ ...first, id: 3, state: "CHANGES_REQUESTED" });
  expect(await submit()).toMatchObject({ ok: false, error: { code: "review_quorum_lost" } });
  expect(writes).toEqual([]);
});

it("does not consult GitHub reviews for a web-only approval", async () => {
  const { submit, approval, reads } = await satisfiedMerge();
  for (const vote of approval.decisions) {
    vote.channel = "web";
    delete vote.githubReviewId;
  }
  expect(await submit()).toMatchObject({ ok: true });
  expect(reads).toEqual([]);
});

it("refuses to enqueue and retries when the last review page is unavailable", async () => {
  const { submit, writes } = await satisfiedMerge(true);
  expect(await submit()).toMatchObject({
    ok: false,
    retryable: true,
    error: { code: "review_read_failed" },
  });
  expect(writes).toEqual([]);
});

it("cannot substitute an unrecorded reapproval for a dismissed legacy vote", async () => {
  const { submit, approval, first, reviews, writes } = await satisfiedMerge();
  const vote = approval.decisions.find((d) => d.githubReviewId === first.id);
  if (!vote) throw Error("missing vote");
  delete vote.githubReviewId;
  reviews.push({ ...first, id: 3 });
  first.state = "DISMISSED";
  expect(await submit()).toMatchObject({ ok: false, error: { code: "review_quorum_lost" } });
  expect(writes).toEqual([]);
});

for (const state of ["CHANGES_REQUESTED", "COMMENTED"]) {
  it(`follows the normal stage order after ${state} sends a reopened review back to the agent`, async () => {
    const { t, id, first, reviews, bridge } = await waitingForQuorum();
    const merge = t.effectors.find((e) => e.name === "github.merge_pull_request");
    if (!merge) throw Error("missing merge");
    merge.apply = async () => ({
      ok: false,
      retryable: false,
      error: { code: "review_quorum_lost", message: "The approval was dismissed." },
    });
    expect((await t.decide(id, "approve", second)).ok).toBe(true);
    await t.drain();
    expect((await t.view(id)).approvalRecheck?.effectStage).toBe("merge");
    first.state = "DISMISSED";
    reviews.push({ ...first, id: 3, state, body: "Please handle empty input." });
    expect(await bridge.poll()).toBe(1);
    const view = await t.view(id);
    expect(view.current.kind).toBe("agent");
    expect(view.approvalRecheck).toBeUndefined();
    expect((await t.checkLog()).matches).toBe(true);
  });
}

it("prevents recycled-login impersonation in solo mode when reviews carry numeric GitHub ids", async () => {
  const { t, review } = await waitingReview();
  const [runId] = await t.engine.active();
  if (!runId) throw Error("missing active run");
  const warnings: string[] = [];
  const reviews = [
    {
      ...review,
      id: 100,
      user: { login: reviewer.id, id: 99999, type: "User" },
      state: "APPROVED",
    },
  ];
  const bridge = createReviewBridge({
    runs: t.engine,
    coordinator: t.coordinator,
    identities: {
      [reviewer.id]: reviewer,
      "github:12345": reviewer,
    },
    onWarning: (msg) => warnings.push(msg),
    get: async (path) => Response.json(path.includes("/comments?") ? [] : reviews),
  });

  // Recycled login with a different numeric id is refused, not attributed to the victim principal.
  expect(await bridge.poll()).toBe(0);
  expect(warnings.join(" ")).toMatch(/not an (?:eligible )?approver|not_eligible/i);

  // Keeping distinct numeric ids separate prevents a recycled login from overwriting a prior position.
  const positions = currentPositions([
    {
      id: 1,
      user: { login: reviewer.id, id: 12345, type: "User" },
      state: "CHANGES_REQUESTED",
      commit_id: review.commit_id,
    },
    {
      id: 2,
      user: { login: reviewer.id, id: 99999, type: "User" },
      state: "APPROVED",
      commit_id: review.commit_id,
    },
  ]);
  expect(positions.map((r) => r.id)).toEqual([1, 2]);

  // The genuine reviewer's numeric id still approves even after a GitHub login rename.
  reviews.push({
    ...review,
    id: 101,
    user: { login: "reviewer-renamed", id: 12345, type: "User" },
    state: "APPROVED",
  });
  expect(await bridge.poll()).toBe(1);
  expect(Object.values((await t.view(runId)).approvals)[0]?.decisions[0]?.githubLogin).toBe(
    "reviewer-renamed",
  );
});

it("enforces login exclusions on solo guidance and post-approval contributor independence", async () => {
  const { t, review } = await waitingReview();
  const id = (await t.engine.active())[0];
  if (!id) throw Error("missing active run");
  const approval = Object.values((await t.view(id)).approvals)[0];
  if (!approval) throw Error("missing approval");

  // Solo guidance from a numeric-id eligible principal whose GitHub login is the requester is refused.
  const guidanceVia: ReviewDelivery = {
    channel: "github_review",
    reviewApprovalId: approval.approvalId,
    authenticatedBy: { kind: "github", login: "requester", id: 12345 },
  };
  const refusedGuidance = await t.coordinator.act(
    id,
    { kind: "guide", message: "Requester trying to steer via numeric-id review guidance." },
    reviewer,
    "guidance-excluded-login",
    guidanceVia,
  );
  expect(refusedGuidance.ok).toBe(false);

  // An approval cast by a numeric-id principal records its GitHub login proof so a later
  // contributor entry under that login is detected by mergeReviewCheck / independence checks.
  const reviews = [
    {
      ...review,
      id: 201,
      user: { login: "reviewer-login", id: 12345, type: "User" },
      state: "APPROVED",
    },
  ];
  const bridge = createReviewBridge({
    get: async () => new Response(JSON.stringify(reviews), { status: 200 }),
    runs: t.engine,
    coordinator: t.coordinator,
    identities: { "github:12345": reviewer },
    onWarning: () => {},
  });
  expect(await bridge.poll()).toBe(1);
  const after = await t.view(id);
  const recorded = Object.values(after.approvals)[0];
  expect(recorded?.status).toBe("satisfied");
  expect(recorded?.decisions[0]?.githubLogin).toBe("reviewer-login");

  // If the same reviewer is subsequently recorded as a contributor by GitHub login,
  // mergeReviewCheck refuses to treat the numeric-id vote as independent quorum.
  const github = createGitHubClient({
    baseUrl: "https://api.github.example",
    tokenProvider: { getToken: async () => ({ ok: true as const, value: "t" }) },
    fetch: async () =>
      new Response(JSON.stringify(reviews), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
  });
  const verify = mergeReviewCheck({
    github,
    view: async (runId) => {
      const v = await t.view(runId);
      return { ...v, contributors: [{ kind: "user", id: "reviewer-login" }] };
    },
    identities: { "github:12345": reviewer },
  });
  const change = gitChangeOf(after);
  const pull = latestPull(after);
  if (!change || !pull || !recorded) throw Error("missing change or pull");
  const checked = await verify(
    {
      runId: id,
      stage: { id: "merge", attempt: 1 },
      idempotencyKey: "k",
      effect: "github.merge_pr",
      workItem: after.workItem,
      params: {},
      change,
      approval: {
        approvalId: recorded.approvalId,
        bindsTo: recorded.bindsTo,
      },
    },
    pull.number,
    new AbortController().signal,
  );
  expect(checked?.ok).toBe(false);
  expect(checked?.error.code).toBe("review_quorum_lost");
});

it("pins solo owner numeric id per host across restarts and retries transient lookup failures without dropping reviews", async () => {
  const stateDir = mkdtempSync(join(tmpdir(), "sf-solo-owner-pin-"));
  try {
    const { t, review } = await waitingReview();
    let lookups = 0;
    const warnings: string[] = [];
    const resolver = createSoloOwnerResolver({
      owner: reviewer,
      host: "github.com",
      stateDir,
      get: async () => {
        lookups++;
        if (lookups === 1) throw Error("GitHub HTTP 503");
        return new Response(JSON.stringify({ id: 12345, login: reviewer.id }), { status: 200 });
      },
      warn: (m) => warnings.push(m),
    });
    const reviews = [
      {
        ...review,
        id: 301,
        user: { login: reviewer.id, id: 12345, type: "User" },
        state: "APPROVED",
      },
    ];
    const bridge = createReviewBridge({
      get: async () => new Response(JSON.stringify(reviews), { status: 200 }),
      host: "github.com",
      runs: t.engine,
      coordinator: t.coordinator,
      identities: resolver.identities,
      ensureIdentities: resolver.ensure,
      onWarning: (m) => warnings.push(m),
    });

    // Transient outage: poll keeps review pending (0 decided, not marked done).
    expect(await bridge.poll()).toBe(0);
    expect(warnings.some((w) => w.includes("keeping GitHub reviews pending"))).toBe(true);

    // Recovery: next poll resolves & pins github:github.com:12345 and records the pending review.
    expect(await bridge.poll()).toBe(1);
    expect(resolver.identities["github:github.com:12345"]).toEqual(reviewer);

    // Restart on the same host with a recycled login (GitHub would now return 99999): persisted pin is reused.
    let restartLookups = 0;
    const restarted = createSoloOwnerResolver({
      owner: reviewer,
      host: "github.com",
      stateDir,
      get: async () => {
        restartLookups++;
        return new Response(JSON.stringify({ id: 99999, login: reviewer.id }), { status: 200 });
      },
    });
    expect(await restarted.ensure()).toBe(true);
    expect(restartLookups).toBe(0);
    expect(restarted.identities["github:github.com:12345"]).toEqual(reviewer);
    expect(restarted.identities["github:github.com:99999"]).toBeUndefined();

    // Switching to another GitHub host with the same stateDir does NOT reuse github.com's pin.
    let otherHostLookups = 0;
    const otherHost = createSoloOwnerResolver({
      owner: reviewer,
      host: "ghe.example.test",
      stateDir,
      get: async () => {
        otherHostLookups++;
        return new Response(JSON.stringify({ id: 54321, login: reviewer.id }), { status: 200 });
      },
    });
    expect(await otherHost.ensure()).toBe(true);
    expect(otherHostLookups).toBe(1);
    expect(otherHost.identities["github:ghe.example.test:12345"]).toBeUndefined();
    expect(otherHost.identities["github:ghe.example.test:54321"]).toEqual(reviewer);
  } finally {
    rmSync(stateDir, { recursive: true, force: true });
  }
});

it("keeps reviews pending until pin persistence succeeds and ignores prototype keys and legacy hostless pins", async () => {
  const root = mkdtempSync(join(tmpdir(), "sf-solo-owner-persist-"));
  const blockedStateDir = join(root, "blocked-state");
  try {
    // 1. Force pin write failure by blocking stateDir with a regular file.
    writeFileSync(blockedStateDir, "blocker", "utf8");
    const { t, review } = await waitingReview();
    const warnings: string[] = [];
    const resolver = createSoloOwnerResolver({
      owner: reviewer,
      host: "github.com",
      stateDir: blockedStateDir,
      get: async () =>
        new Response(JSON.stringify({ id: 111, login: reviewer.id }), { status: 200 }),
      warn: (m) => warnings.push(m),
    });
    const bridge = createReviewBridge({
      get: async () =>
        new Response(
          JSON.stringify([
            {
              ...review,
              id: 401,
              user: { login: reviewer.id, id: 111, type: "User" },
              state: "APPROVED",
            },
          ]),
          { status: 200 },
        ),
      host: "github.com",
      runs: t.engine,
      coordinator: t.coordinator,
      identities: resolver.identities,
      ensureIdentities: resolver.ensure,
      onWarning: (m) => warnings.push(m),
    });

    // Persistence fails: identity stays unresolved and reviews stay pending.
    expect(await bridge.poll()).toBe(0);
    expect(resolver.identities["github:github.com:111"]).toBeUndefined();

    // Restore storage access: next poll persists ID 111 and releases the pending review.
    rmSync(blockedStateDir, { force: true });
    expect(await bridge.poll()).toBe(1);
    expect(resolver.identities["github:github.com:111"]).toEqual(reviewer);

    // Restart cannot replace persisted ID 111 with ID 222.
    const restarted = createSoloOwnerResolver({
      owner: reviewer,
      host: "github.com",
      stateDir: blockedStateDir,
      get: async () =>
        new Response(JSON.stringify({ id: 222, login: reviewer.id }), { status: 200 }),
    });
    expect(await restarted.ensure()).toBe(true);
    expect(restarted.identities["github:github.com:111"]).toEqual(reviewer);
    expect(restarted.identities["github:github.com:222"]).toBeUndefined();

    // 2. Explicit --owner-github-id also stays unresolved until persistence succeeds.
    const blockedExplicitDir = join(root, "blocked-explicit");
    writeFileSync(blockedExplicitDir, "blocker", "utf8");
    const explicit = createSoloOwnerResolver({
      owner: reviewer,
      host: "github.com",
      ownerGithubId: 777,
      stateDir: blockedExplicitDir,
    });
    expect(explicit.identities["github:github.com:777"]).toBeUndefined();
    expect(await explicit.ensure()).toBe(false);
    rmSync(blockedExplicitDir, { force: true });
    expect(await explicit.ensure()).toBe(true);
    expect(explicit.identities["github:github.com:777"]).toEqual(reviewer);

    // 3. Prototype property login (`constructor`) and legacy hostless pins must re-resolve.
    const protoDir = join(root, "proto-state");
    const ctorOwner = { kind: "user" as const, id: "constructor" };
    let ctorLookups = 0;
    const ctorResolver = createSoloOwnerResolver({
      owner: ctorOwner,
      host: "github.com",
      stateDir: protoDir,
      get: async () => {
        ctorLookups++;
        return new Response(JSON.stringify({ id: 888, login: "constructor" }), { status: 200 });
      },
    });
    expect(await ctorResolver.ensure()).toBe(true);
    expect(ctorLookups).toBe(1);
    expect(ctorResolver.identities["github:github.com:888"]).toEqual(ctorOwner);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

it("supersedes earlier approvals in currentPositions across mixed numeric-id and login-only reviews", () => {
  const idThenLogin = currentPositions([
    { id: 1, user: { login: "alice", id: 100 }, state: "APPROVED", commit_id: "abc" },
    { id: 2, user: { login: "alice" }, state: "CHANGES_REQUESTED", commit_id: "abc" },
  ]);
  expect(idThenLogin.map((r) => [r.id, r.state])).toEqual([[2, "CHANGES_REQUESTED"]]);

  const loginThenId = currentPositions([
    { id: 3, user: { login: "alice" }, state: "APPROVED", commit_id: "abc" },
    { id: 4, user: { login: "alice", id: 100 }, state: "CHANGES_REQUESTED", commit_id: "abc" },
  ]);
  expect(loginThenId.map((r) => [r.id, r.state])).toEqual([[4, "CHANGES_REQUESTED"]]);

  const distinctIds = currentPositions([
    { id: 5, user: { login: "alice", id: 100 }, state: "APPROVED", commit_id: "abc" },
    { id: 6, user: { login: "alice", id: 200 }, state: "APPROVED", commit_id: "abc" },
  ]);
  expect(distinctIds.map((r) => r.id)).toEqual([5, 6]);
});
