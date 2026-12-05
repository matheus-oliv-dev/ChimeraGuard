import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  fetchEpssScores,
  loadOpenVexStatements,
  matchVexStatement,
} from "../../src/lib/security/epss-vex-analyzer.ts";
import { auditProjectDependencies } from "../../src/lib/security/dependency-supply-chain-analyzer.ts";

describe("epss-vex-analyzer", () => {
  it("fetches EPSS scores via mocked fetch and caches them for offline reuse", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "chimera-epss-"));
    try {
      let callCount = 0;
      const mockFetch: typeof fetch = async () => {
        callCount++;
        return new Response(
          JSON.stringify({
            status: "OK",
            data: [{ cve: "CVE-2024-99999", epss: "0.9123", percentile: "0.995", date: "2026-12-01" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      };

      const onlineMap = await fetchEpssScores(["cve-2024-99999"], {
        cacheDir: tmpDir,
        fetchImpl: mockFetch,
      });
      expect(callCount).toBe(1);
      expect(onlineMap.get("CVE-2024-99999")?.epss).toBeCloseTo(0.9123, 4);

      const offlineMap = await fetchEpssScores(["CVE-2024-99999"], {
        offline: true,
        cacheDir: tmpDir,
      });
      expect(offlineMap.get("CVE-2024-99999")?.percentile).toBeCloseTo(0.995, 3);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("loads OpenVEX statements and matches by CVE/alias and PURL", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "chimera-vex-"));
    try {
      fs.mkdirSync(path.join(tmpDir, ".chimeraguard"), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, ".chimeraguard", "vex.json"),
        JSON.stringify({
          statements: [
            {
              vulnerability: { name: "GHSA-test-1234" },
              products: [{ "@id": "pkg:npm/demo-pkg@1.0.0" }],
              status: "not_affected",
              justification: "vulnerable_code_not_in_execute_path",
            },
          ],
        }),
        "utf8"
      );

      const statements = loadOpenVexStatements(tmpDir);
      expect(statements).toHaveLength(1);
      const match = matchVexStatement(
        { id: "GHSA-test-1234", packageName: "demo-pkg", ecosystem: "npm" },
        statements
      );
      expect(match?.status).toBe("not_affected");
      expect(match?.justification).toBe("vulnerable_code_not_in_execute_path");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("suppresses not_affected vulnerabilities in auditProjectDependencies and enriches EPSS", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "chimera-deps-vex-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "package.json"),
        JSON.stringify({ name: "vex-test", dependencies: { "demo-pkg": "1.0.0", "live-pkg": "2.0.0" } }),
        "utf8"
      );
      fs.writeFileSync(
        path.join(tmpDir, "package-lock.json"),
        JSON.stringify({
          name: "vex-test",
          lockfileVersion: 3,
          packages: {
            "": { dependencies: { "demo-pkg": "1.0.0", "live-pkg": "2.0.0" } },
            "node_modules/demo-pkg": { version: "1.0.0" },
            "node_modules/live-pkg": { version: "2.0.0" },
          },
        }),
        "utf8"
      );
      fs.mkdirSync(path.join(tmpDir, ".chimeraguard"), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, ".chimeraguard", "vex.json"),
        JSON.stringify({
          statements: [
            {
              vulnerability: "CVE-2025-0001",
              products: ["pkg:npm/demo-pkg@1.0.0"],
              status: "not_affected",
              justification: "component_not_present",
            },
          ],
        }),
        "utf8"
      );

      const mockFetch: typeof fetch = async (input) => {
        const url = String(input);
        if (url.includes("api.osv.dev/v1/querybatch")) {
          return new Response(
            JSON.stringify({
              results: [{ vulns: [{ id: "GHSA-demo-1" }] }, { vulns: [{ id: "GHSA-live-2" }] }],
            }),
            { status: 200 }
          );
        }
        if (url.includes("api.osv.dev/v1/vulns/GHSA-demo-1")) {
          return new Response(
            JSON.stringify({ id: "GHSA-demo-1", aliases: ["CVE-2025-0001"], summary: "Suppressed demo" }),
            { status: 200 }
          );
        }
        if (url.includes("api.osv.dev/v1/vulns/GHSA-live-2")) {
          return new Response(
            JSON.stringify({ id: "GHSA-live-2", aliases: ["CVE-2025-0002"], summary: "Active live vuln" }),
            { status: 200 }
          );
        }
        if (url.includes("api.first.org/data/v1/epss")) {
          return new Response(
            JSON.stringify({
              data: [
                { cve: "CVE-2025-0001", epss: "0.10", percentile: "0.20" },
                { cve: "CVE-2025-0002", epss: "0.85", percentile: "0.98" },
              ],
            }),
            { status: 200 }
          );
        }
        return new Response("{}", { status: 404 });
      };

      const report = await auditProjectDependencies(tmpDir, {
        cacheDir: path.join(tmpDir, "cache"),
        fetchImpl: mockFetch,
      });

      expect(report.vulnerabilities).toHaveLength(1);
      expect(report.vulnerabilities[0].packageName).toBe("live-pkg");
      expect(report.vulnerabilities[0].epssScore).toBeCloseTo(0.85, 2);
      expect(report.summary.suppressedCount).toBe(1);
      expect(report.summary.highEpssCount).toBe(1);
      expect(report.suppressedVulnerabilities?.[0].packageName).toBe("demo-pkg");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
