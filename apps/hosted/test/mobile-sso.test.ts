import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import {
  MOBILE_URL_SCHEME,
  type MobileAuthResponse,
  HOSTED_MOBILE_ROUTES as routes,
} from "@agentrail/contracts";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { type Fixture, fixture } from "./fixture.ts";

const verifier = "~".repeat(43);
const start = {
  providerId: "test-provider",
  codeChallenge: createHash("sha256").update(verifier).digest("base64url"),
  codeChallengeMethod: "S256",
  state: "test-state-123456789",
  redirectUri: `${MOBILE_URL_SCHEME}://auth/callback`,
  deviceId: "phone",
  deviceName: "Test phone",
  platform: "ios",
};
let f: Fixture;
let userId: string;
beforeEach(async () => {
  f = await fixture({
    mobileSso: {
      providers: [
        {
          id: start.providerId,
          label: "Test IdP",
          kind: "oidc",
          authorizeUrl: (_id, url) => url,
          authenticate: async (req) =>
            req.headers.get("x-test-proof") === "test-proof" ? userId : undefined,
        },
      ],
    },
  });
  const account = (await f.client().register()) as { user: { id: string } };
  userId = account.user.id;
});
afterEach(async () => {
  await f.close();
});

async function grant() {
  const started = await f.client().request("POST", routes.ssoStart, start);
  expect(started.status).toBe(200);
  const setCookie = started.headers.get("set-cookie") ?? "";
  expect(setCookie).toMatch(
    /^__Host-sf_mobile_sso=[A-Za-z0-9_-]{43}; HttpOnly; SameSite=Lax; Path=\/; Max-Age=300; Secure$/,
  );
  const cookie = setCookie.split(";")[0] ?? "";
  const result = (await started.json()) as {
    authorizeUrl: string;
    transactionId: string;
    expiresAt: string;
  };
  expect(Date.parse(result.expiresAt) - Date.now()).toBeGreaterThan(295_000);
  const denied = await f.app.fetch(
    new Request(result.authorizeUrl + "&userId=" + userId, { headers: { cookie } }),
  );
  expect(denied.status).toBe(302);
  const deniedTarget = new URL(denied.headers.get("location")!);
  expect(deniedTarget.href.split("?")[0]).toBe(start.redirectUri);
  expect(deniedTarget.searchParams.get("error")).toBe("access_denied");
  expect(deniedTarget.searchParams.get("state")).toBe(start.state);
  expect(deniedTarget.searchParams.get("code")).toBeNull();
  const response = await f.app.fetch(
    new Request(result.authorizeUrl, { headers: { "x-test-proof": "test-proof", cookie } }),
  );
  expect(response.status).toBe(302);
  expect(response.headers.get("set-cookie")).toContain("__Host-sf_mobile_sso=;");
  expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
  const target = new URL(response.headers.get("location")!);
  expect(target.href.split("?")[0]).toBe(start.redirectUri);
  expect(target.searchParams.get("state")).toBe(start.state);
  await expect(f.app.completeMobileSsoTransaction(result.transactionId, userId)).rejects.toThrow();
  return {
    code: target.searchParams.get("code")!,
    codeVerifier: verifier,
    state: start.state,
    deviceId: start.deviceId,
  };
}
it("exchanges an authenticated browser grant once, even when two requests race", async () => {
  const metadata = await f
    .client()
    .json<{ user: unknown; ssoProviders: unknown[] }>("GET", "/api/hosted/session");
  expect(metadata.user).toBeNull();
  expect(metadata.ssoProviders).toEqual([
    { id: start.providerId, label: "Test IdP", kind: "oidc", surface: "mobile" },
  ]);
  const body = await grant();
  const responses = await Promise.all(
    [1, 2].map(() => f.client().request("POST", routes.ssoExchange, body)),
  );
  expect(responses.map((r) => r.status).sort()).toEqual([200, 401]);
  const auth = (await responses.find((r) => r.ok)!.json()) as MobileAuthResponse;
  expect(auth.user.id).toBe(userId);
  expect(
    (await f.client().request("POST", routes.refresh, { refreshToken: auth.refreshToken })).status,
  ).toBe(200);
});
it("rejects incorrect verifier, state and installation bindings", async () => {
  for (const wrong of [
    { codeVerifier: "a".repeat(43) },
    { state: "a".repeat(16) },
    { deviceId: "tablet" },
  ])
    expect(
      (await f.client().request("POST", routes.ssoExchange, { ...(await grant()), ...wrong }))
        .status,
    ).toBe(401);
});
it("expires grants at 60 seconds and pending transactions at five minutes", async () => {
  const { transactionId } = await f
    .client()
    .json<{ transactionId: string }>("POST", routes.ssoStart, start);
  const body = await grant();
  const now = Date.now();
  const clock = vi.spyOn(Date, "now").mockReturnValue(now + 60_000);
  try {
    expect((await f.client().request("POST", routes.ssoExchange, body)).status).toBe(401);
    clock.mockReturnValue(now + 300_000);
    await expect(f.app.completeMobileSsoTransaction(transactionId, userId)).rejects.toThrow();
  } finally {
    clock.mockRestore();
  }
});
it("rejects other redirects and cookies on credential exchanges", async () => {
  expect(
    (
      await f.client().request("POST", routes.ssoStart, {
        ...start,
        redirectUri: "https://other.test/auth/callback",
      })
    ).status,
  ).toBe(400);
  const browser = f.client();
  await browser.register("other@example.test");
  for (const path of [routes.ssoStart, routes.ssoExchange])
    expect(await (await browser.request("POST", path, start)).json()).toMatchObject({
      error: "Hosted cookies and mobile credentials cannot be combined",
    });
});

it("returns 404 when no mobile SSO providers are configured and throttles sso start per IP", async () => {
  const plain = await fixture();
  try {
    expect((await plain.client().request("POST", routes.ssoStart, start)).status).toBe(404);
  } finally {
    await plain.close();
  }
  const attempt = (ip: string) =>
    f.app.fetch(
      new Request(f.origin + routes.ssoStart, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(start),
      }),
      { incoming: { socket: { remoteAddress: ip } } },
    );
  for (let i = 0; i < 10; i++) expect((await attempt("198.51.100.10")).status).toBe(200);
  expect((await attempt("198.51.100.10")).status).toBe(429);
  expect((await attempt("198.51.100.11")).status).toBe(200);
});

it("refuses mobile SSO callback without the matching __Host- initiator cookie and stores binding hash-only", async () => {
  const first = await f.client().request("POST", routes.ssoStart, start);
  expect(first.status).toBe(200);
  const firstCookie = (first.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
  const firstValue = firstCookie.split("=")[1] ?? "";
  expect(firstValue).toMatch(/^[A-Za-z0-9_-]{43}$/);
  const firstBody = (await first.json()) as { authorizeUrl: string; transactionId: string };

  const db = await readFile(join(f.dir, "catalog.sqlite"));
  expect(db.includes(firstValue)).toBe(false);

  // Callback with no cookie is refused even with valid provider proof.
  const noCookie = await f.app.fetch(
    new Request(firstBody.authorizeUrl, { headers: { "x-test-proof": "test-proof" } }),
  );
  expect(noCookie.status).toBe(401);

  // Callback with another transaction's binding cookie is refused (login-CSRF defense).
  const second = await f.client().request("POST", routes.ssoStart, start);
  expect(second.status).toBe(200);
  const secondCookie = (second.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
  const wrongCookie = await f.app.fetch(
    new Request(firstBody.authorizeUrl, {
      headers: { "x-test-proof": "test-proof", cookie: secondCookie },
    }),
  );
  expect(wrongCookie.status).toBe(401);

  // Duplicate binding cookies are also refused.
  const duplicateCookie = await f.app.fetch(
    new Request(firstBody.authorizeUrl, {
      headers: { "x-test-proof": "test-proof", cookie: `${firstCookie}; ${secondCookie}` },
    }),
  );
  expect(duplicateCookie.status).toBe(401);

  // The genuine initiator cookie still completes the transaction.
  const valid = await f.app.fetch(
    new Request(firstBody.authorizeUrl, {
      headers: { "x-test-proof": "test-proof", cookie: firstCookie },
    }),
  );
  expect(valid.status).toBe(302);
  const validLocation = valid.headers.get("location");
  expect(validLocation).toBeTruthy();
  expect(new URL(validLocation ?? "").searchParams.get("code")).toBeTruthy();
});
