import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { fail } from "./model.ts";
export const sessionName = "sf_hosted_session",
  workspaceName = "sf_hosted_workspace";
/** Constant-time comparison of two stored hash strings. */
export function sameHash(a: string, b: string) {
  const x = Buffer.from(a),
    y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}
export function passwordHash(password: string) {
  const salt = randomBytes(16).toString("hex");
  return `${salt}.${scryptSync(password, salt, 64).toString("hex")}`;
}
/**
 * Hash of a throwaway password, verified against when an account does not
 * exist, so unknown-account logins cost the same scrypt work as known ones
 * and account existence is not leaked by response timing. The salt and hash
 * are fixed zeros in valid hex lengths; no password matches it in practice.
 */
export const dummyPasswordHash = `${"0".repeat(32)}.${"0".repeat(128)}`;
export function matchesPassword(password: string, stored: string) {
  const [salt, hash] = stored.split(".");
  // timingSafeEqual throws on length mismatch; a malformed stored hash must
  // be a failed verification, not a 500. Real hashes are 64 bytes (128 hex):
  // length alone is not enough, since Buffer.from(hash, "hex") stops at the
  // first non-hex character and can decode a 128-char string to <64 bytes.
  if (!salt || !hash || !/^[0-9a-f]{128}$/i.test(hash)) return false;
  const expected = Buffer.from(hash, "hex");
  if (expected.length !== 64) return false;
  return timingSafeEqual(scryptSync(password, salt, 64), expected);
}
export function security() {
  const e = process.env;
  if (
    !e.HOSTED_SESSION_SECRET &&
    e.NODE_ENV === "production" &&
    e.HOSTED_ALLOW_EPHEMERAL_SESSION_SECRET !== "1"
  )
    throw Error("HOSTED_SESSION_SECRET is required");
  const secret = e.HOSTED_SESSION_SECRET || randomBytes(32);
  const configured =
    e.HOSTED_PUBLIC_ORIGIN ||
    (e.RENDER_EXTERNAL_HOSTNAME && `https://${e.RENDER_EXTERNAL_HOSTNAME}`);
  const origin = configured ? new URL(configured) : undefined;
  if (
    origin &&
    (!["http:", "https:"].includes(origin.protocol) || origin.href !== `${origin.origin}/`)
  )
    throw Error("Invalid public origin");
  const sign = (name: string, value: string) =>
    createHmac("sha256", secret).update(`${name}=${value}`).digest("base64url");
  return {
    origin(req: Request, externalCallback = false) {
      const url = new URL(req.url),
        host = req.headers.get("host") ?? url.host;
      const local = /^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/.test(host);
      if (origin ? host !== origin.host : !local) fail(403, "Host not allowed");
      const proto =
        e.TRUST_PROXY === "1" && req.headers.get("x-forwarded-proto") === "https"
          ? "https:"
          : url.protocol;
      const external = origin?.origin ?? `${proto}//${host}`;
      if (
        !externalCallback &&
        !["GET", "HEAD", "OPTIONS"].includes(req.method) &&
        req.headers.get("origin") !== external
      )
        fail(403, "Origin not allowed");
      return external;
    },
    read(req: Request, name: string) {
      const cookie = req.headers
        .get("cookie")
        ?.split(/;\s*/)
        .find((v) => v.startsWith(`${name}=`))
        ?.slice(name.length + 1);
      if (!cookie) return;
      const [value, sig, ...extra] = cookie.split(".");
      if (!value || !sig || extra.length) return;
      const expected = Buffer.from(sign(name, value)),
        received = Buffer.from(sig);
      return expected.length === received.length && timingSafeEqual(expected, received)
        ? value
        : undefined;
    },
    isHttps(req: Request) {
      if (origin) return origin.protocol === "https:";
      if (e.TRUST_PROXY === "1" && req.headers.get("x-forwarded-proto") === "https") return true;
      return new URL(req.url).protocol === "https:";
    },
    cookie(name: string, value: string, origin: string) {
      const secure = origin.startsWith("https:") || e.NODE_ENV === "production";
      return `${name}=${value ? `${value}.${sign(name, value)}` : ""}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${value ? 604800 : 0}${secure ? "; Secure" : ""}`;
    },
  };
}

// Node and Bun pass the transport context as the second fetch argument.
export interface TransportPeer {
  incoming?: { socket?: { remoteAddress?: string }; rawHeaders?: string[] };
  requestIP?: (request: Request) => { address: string } | null;
}
export function clientIp(req: Request, peer?: TransportPeer) {
  // A trusted last-hop proxy appends its observed peer to the forwarded chain.
  const forwarded =
    process.env.TRUST_PROXY === "1" &&
    req.headers.get("x-forwarded-for")?.split(",").at(-1)?.trim();
  return (
    forwarded ||
    peer?.incoming?.socket?.remoteAddress ||
    peer?.requestIP?.(req)?.address ||
    "unknown"
  );
}
export function bearerCredential(req: Request, peer?: TransportPeer) {
  const value = req.headers.get("authorization");
  if (value === null) return;
  const raw = peer?.incoming?.rawHeaders;
  if (raw && raw.filter((v, i) => i % 2 === 0 && v.toLowerCase() === "authorization").length > 1)
    fail(400, "Duplicate Authorization");
  const match = /^Bearer ([a-z0-9._~-]+)$/i.exec(value);
  if (!match) fail(400, "Invalid Authorization");
  return match[1]!;
}
