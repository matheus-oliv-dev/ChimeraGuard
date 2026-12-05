import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runUnifiedSquadAudit } from "../../src/lib/security/squad-orchestrator.ts";
import { convertSquadReportToSarif } from "../../src/lib/security/sarif-formatter.ts";
import type { UniversalAuditReport } from "../../src/scanner/universal-web-scanner.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-squad-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("🛡️ Unified Multi-Agent Security Squad Orchestrator", () => {
  it("executa os 8 agentes, correlaciona cadeias de ataque entre camadas e gera SARIF v2.1.0", async () => {
    const projectDir = createTempDir();
    const cacheDir = createTempDir();

    fs.writeFileSync(
      path.join(projectDir, "Dockerfile"),
      "FROM node:latest\nENV SECRET_KEY=hardcoded_docker_secret\n",
      "utf-8"
    );
    fs.writeFileSync(
      path.join(projectDir, "package.json"),
      JSON.stringify({ name: "vuln-app", dependencies: { lodash: "4.17.20" } }),
      "utf-8"
    );
    fs.writeFileSync(
      path.join(projectDir, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": { dependencies: { lodash: "4.17.20" } },
          "node_modules/lodash": {
            version: "4.17.20",
            resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
            integrity: "sha512-ok",
          },
        },
      }),
      "utf-8"
    );
    fs.mkdirSync(path.join(projectDir, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(projectDir, "src", "app.ts"),
      `export function show(el: HTMLElement, x: string) { el.innerHTML = x; }\n`,
      "utf-8"
    );
    fs.mkdirSync(path.join(projectDir, "supabase", "migrations"), { recursive: true });
    fs.writeFileSync(
      path.join(projectDir, "supabase", "migrations", "001.sql"),
      "CREATE TABLE public.orders (id int);",
      "utf-8"
    );

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/querybatch")) {
        return new Response(
          JSON.stringify({ results: [{ vulns: [{ id: "GHSA-crit-0001" }] }] }),
          { status: 200 }
        );
      }
      if (url.endsWith("/GHSA-crit-0001")) {
        return new Response(
          JSON.stringify({
            id: "GHSA-crit-0001",
            summary: "Critical RCE in lodash test",
            database_specific: { severity: "CRITICAL" },
          }),
          { status: 200 }
        );
      }
      return new Response("Not found", { status: 404 });
    };

    const mockEdgeAudit = async (url: string): Promise<UniversalAuditReport> => ({
      targetUrl: url,
      httpStatus: 200,
      serverDetected: "nginx",
      versionExposed: false,
      securityHeaders: {
        csp: { present: false },
        xFrameOptions: { present: false },
        xContentTypeOptions: { present: true },
        permissionsPolicy: { present: true },
        hsts: { present: false },
        referrerPolicy: { present: true },
        coop: { present: true },
      },
      burpInspection: {
        cookies: [],
        cors: {
          hasWildcardWithCredentials: false,
          hasInsecureOriginReflection: false,
          isMissingVaryOrigin: false,
          issues: [],
          severity: "PASSED",
        },
        findingsCount: 0,
      },
      attackChain: {} as UniversalAuditReport["attackChain"],
      remediationSnippets: [],
      overallStatus: "ACTION_REQUIRED",
    });

    const report = await runUnifiedSquadAudit({
      targetDir: projectDir,
      targetUrl: "https://staging.example.com",
      cacheDir,
      fetchImpl: mockFetch,
      edgeAuditImpl: mockEdgeAudit,
    });

    expect(report.agents).toHaveLength(8);
    expect(report.overallStatus).toBe("CRITICAL");
    expect(report.correlatedRisks.map((c) => c.id)).toEqual(
      expect.arrayContaining(["CHAIN-XSS-NO-CSP", "CHAIN-ROOT-RCE", "CHAIN-SECRET-CI-DB"])
    );

    const sarif = convertSquadReportToSarif(report, "1.6.0");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].results.length).toBeGreaterThanOrEqual(
      report.findings.length + report.correlatedRisks.length
    );
  });

  it("bloqueia alvo proibido pelo ScopeGuard antes de chamar edgeAuditImpl", async () => {
    const projectDir = createTempDir();
    let edgeCalled = false;

    const report = await runUnifiedSquadAudit({
      targetDir: projectDir,
      targetUrl: "https://www.gov.br",
      agents: ["edge"],
      edgeAuditImpl: async () => {
        edgeCalled = true;
        throw new Error("Não deveria executar");
      },
    });

    expect(edgeCalled).toBe(false);
    expect(report.agents[0].status).toBe("BLOCKED");
    expect(report.findings[0].id).toBe("EDGE-SCOPE-BLOCKED");
  });

  it("executa apenas os agentes selecionados via filtro", async () => {
    const projectDir = createTempDir();
    const report = await runUnifiedSquadAudit({
      targetDir: projectDir,
      agents: ["infra", "db"],
    });

    expect(report.agents.map((a) => a.id)).toEqual(["infra", "db"]);
  });
});
