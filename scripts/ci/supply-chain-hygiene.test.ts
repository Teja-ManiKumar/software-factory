import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const DEP_FIELDS = ["dependencies", "devDependencies", "optionalDependencies"] as const;

function findPackageManifests(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "dist") continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) findPackageManifests(full, out);
    else if (entry.name === "package.json") out.push(full);
  }
  return out;
}

describe("supply-chain hygiene (#134)", () => {
  it("pins exact dependency versions with a single version per shared package", () => {
    const loose: string[] = [];
    const seen = new Map<string, Map<string, string[]>>();

    for (const file of findPackageManifests(ROOT).sort()) {
      const rel = file.slice(ROOT.length).replaceAll("\\", "/");
      const pkg = JSON.parse(readFileSync(file, "utf8")) as Partial<
        Record<(typeof DEP_FIELDS)[number], Record<string, string>>
      >;
      for (const field of DEP_FIELDS) {
        for (const [name, version] of Object.entries(pkg[field] ?? {})) {
          if (version.startsWith("workspace:") || version.startsWith("file:")) continue;
          if (!EXACT_SEMVER.test(version)) {
            loose.push(`${rel} [${field}] ${name}: ${version}`);
          }
          let versions = seen.get(name);
          if (!versions) {
            versions = new Map();
            seen.set(name, versions);
          }
          const files = versions.get(version) ?? [];
          files.push(rel);
          versions.set(version, files);
        }
      }
    }

    const divergent: string[] = [];
    for (const [name, versions] of [...seen.entries()].sort()) {
      if (versions.size > 1) {
        const detail = [...versions.entries()]
          .map(([v, files]) => `${v} (${files.join(", ")})`)
          .join(" vs ");
        divergent.push(`${name}: ${detail}`);
      }
    }

    expect(loose).toEqual([]);
    expect(divergent).toEqual([]);
  });

  it("keeps the Go toolchain version aligned across go.mod files and Dockerfiles", () => {
    const readGoMod = (rel: string) => {
      const match = readFileSync(join(ROOT, rel), "utf8").match(/^go\s+(\d+\.\d+\.\d+)$/m);
      const version = match?.[1];
      expect(version, `missing go directive in ${rel}`).toBeDefined();
      return version;
    };

    const canonical = readGoMod("go/factory-net/go.mod");
    expect(readGoMod("go/cel-wasm/go.mod")).toBe(canonical);
    expect(readGoMod("spikes/cel/suite/go.mod")).toBe(canonical);

    const dockerfiles = [
      "Dockerfile.runner",
      "go/factory-net/Dockerfile.gateway",
      "action/runner/Dockerfile.go",
    ];
    for (const rel of dockerfiles) {
      const content = readFileSync(join(ROOT, rel), "utf8");
      const matches = [...content.matchAll(/^FROM\s+(?:--\S+\s+)*golang:(\d+\.\d+\.\d+)-/gm)];
      expect(matches.length, `missing golang FROM in ${rel}`).toBeGreaterThan(0);
      for (const m of matches) {
        expect(m[1], `Go version mismatch in ${rel}`).toBe(canonical);
      }
    }
  });

  it("runs all verifier and agent runner Dockerfiles under action/runner/ as a non-root USER", () => {
    const dockerfiles = [
      "action/runner/Dockerfile",
      "action/runner/Dockerfile.agent",
      "action/runner/Dockerfile.node",
      "action/runner/Dockerfile.python",
      "action/runner/Dockerfile.go",
      "action/runner/Dockerfile.rust",
    ];
    for (const rel of dockerfiles) {
      const lines = readFileSync(join(ROOT, rel), "utf8")
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0 && !line.startsWith("#"));
      let lastFrom = -1;
      for (let i = 0; i < lines.length; i++) {
        if (/^FROM\s+/i.test(lines[i] ?? "")) lastFrom = i;
      }
      expect(lastFrom, `missing FROM directive in ${rel}`).toBeGreaterThanOrEqual(0);
      const finalStageLines = lines.slice(lastFrom + 1);
      const userLines = finalStageLines.filter((line) => /^USER\s+/i.test(line));
      expect(userLines.length, `missing USER directive in final stage of ${rel}`).toBeGreaterThan(
        0,
      );
      const lastUser = userLines.at(-1);
      expect(lastUser, `missing USER directive in final stage of ${rel}`).toBeDefined();
      const userSpec = (lastUser ?? "").replace(/^USER\s+/i, "").trim();
      const userOnly = (userSpec.split(":", 1)[0] ?? "").trim();
      expect(userOnly.length, `empty USER directive in final stage of ${rel}`).toBeGreaterThan(0);
      expect(userOnly, `${rel} must not run as root`).not.toMatch(/^(?:root|0+)$/i);
    }
  });
});
