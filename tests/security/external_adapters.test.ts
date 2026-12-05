import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  detectInstalledExternalTools,
  parseGitleaksJson,
  parseNucleiJsonl,
  parseSemgrepJson,
  parseTrivyJson,
  runExternalAdapters,
  type ExternalExecFn,
} from "../../src/lib/security/external-adapters.ts";
import { runUnifiedSquadAudit } from "../../src/lib/security/squad-orchestrator.ts";
import { convertAdaptersReportToSarif } from "../../src/lib/security/sarif-formatter.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-adapters-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("🔌 Hybrid External Security Tool Adapters", () => {
  it("normaliza saídas JSON/JSONL de Semgrep, Trivy, Gitleaks (com redação) e Nuclei", () => {
    const semgrepOut = JSON.stringify({
      results: [
        {
          check_id: "javascript.lang.security.audit.eval",
          path: "src/app.ts",
          start: { line: 14 },
          extra: {
            message: "Dangerous eval usage",
            severity: "ERROR",
            lines: "eval(userInput)",
            metadata: { impact: "HIGH", cwe: ["CWE-95: Eval Injection"] },
          },
        },
      ],
    });
    const sg = parseSemgrepJson(semgrepOut);
    expect(sg).toHaveLength(1);
    expect(sg[0]).toMatchObject({
      agent: "code",
      category: "SEMGREP_SAST",
      severity: "CRITICAL",
      cwe: "CWE-95",
    });

    const trivyOut = JSON.stringify({
      Results: [
        {
          Target: "package-lock.json",
          Vulnerabilities: [
            {
              VulnerabilityID: "CVE-2026-7777",
              PkgName: "express",
              InstalledVersion: "4.18.0",
              FixedVersion: "4.21.0",
              Severity: "CRITICAL",
              Title: "Express RCE",
            },
          ],
          Misconfigurations: [
            {
              ID: "DS002",
              Title: "Image user should not be 'root'",
              Severity: "HIGH",
              Message: "Specify at least 1 USER command",
              CauseMetadata: { StartLine: 5 },
            },
          ],
        },
      ],
    });
    const tv = parseTrivyJson(trivyOut);
    expect(tv).toHaveLength(2);
    expect(tv[0]).toMatchObject({ agent: "deps", severity: "CRITICAL" });
    expect(tv[1]).toMatchObject({ agent: "infra", severity: "HIGH" });

    const gitleaksOut = JSON.stringify([
      {
        RuleID: "aws-access-token",
        Description: "AWS Access Key",
        File: "src/config.ts",
        StartLine: 3,
        Secret: "AKIAIOSFODNN7EXAMPLE",
      },
    ]);
    const gl = parseGitleaksJson(gitleaksOut);
    expect(gl).toHaveLength(1);
    expect(gl[0].agent).toBe("secrets");
    expect(gl[0].evidence).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(gl[0].evidence).toContain("AKIA...MPLE");

    const nucleiOut = `${JSON.stringify({
      "template-id": "exposed-env",
      "matched-at": "https://staging.example.com/.env",
      "matcher-name": "dotenv",
      info: {
        name: "Exposed .env file",
        severity: "critical",
        classification: { "cve-id": ["CVE-2026-0001"] },
      },
    })}\n`;
    const nc = parseNucleiJsonl(nucleiOut);
    expect(nc).toHaveLength(1);
    expect(nc[0]).toMatchObject({
      agent: "edge",
      category: "NUCLEI_DAST",
      severity: "CRITICAL",
      cwe: "CVE-2026-0001",
    });
  });

  it("detecta ferramentas instaladas/ausentes, aplica ScopeGuard no Nuclei e exporta SARIF", async () => {
    const dir = createTempDir();
    let nucleiInvoked = false;

    const mockExec: ExternalExecFn = async (cmd, args) => {
      if (args[0] === "--version" || args[0] === "version" || args[0] === "-version") {
        if (cmd === "trivy") return { stdout: "Version: 0.58.0", stderr: "", exitCode: 0 };
        if (cmd === "nuclei") return { stdout: "Nuclei Engine Version: v3.3.0", stderr: "", exitCode: 0 };
        return { stdout: "", stderr: "", exitCode: 127, notFound: true };
      }
      if (cmd === "trivy") {
        return {
          stdout: JSON.stringify({
            Results: [
              {
                Target: "package-lock.json",
                Vulnerabilities: [
                  {
                    VulnerabilityID: "CVE-2026-8888",
                    PkgName: "lodash",
                    InstalledVersion: "4.17.20",
                    FixedVersion: "4.17.21",
                    Severity: "CRITICAL",
                  },
                ],
              },
            ],
          }),
          stderr: "",
          exitCode: 0,
        };
      }
      if (cmd === "nuclei") {
        nucleiInvoked = true;
      }
      return { stdout: "", stderr: "", exitCode: 0 };
    };

    const statuses = await detectInstalledExternalTools({ execImpl: mockExec, cwd: dir });
    expect(statuses.find((s) => s.tool === "trivy")?.available).toBe(true);
    expect(statuses.find((s) => s.tool === "semgrep")?.available).toBe(false);

    // Nuclei contra domínio bloqueado (.gov.br) NÃO deve invocar execImpl
    const report = await runExternalAdapters({
      targetDir: dir,
      targetUrl: "https://www.gov.br",
      execImpl: mockExec,
    });

    expect(nucleiInvoked).toBe(false);
    expect(report.summaries.find((s) => s.tool === "semgrep")?.status).toBe("NOT_INSTALLED");
    expect(report.summaries.find((s) => s.tool === "trivy")?.status).toBe("FAILED");
    expect(report.summaries.find((s) => s.tool === "nuclei")?.status).toBe("BLOCKED");
    expect(report.findings).toHaveLength(1);

    const sarif = convertAdaptersReportToSarif(report, "1.6.0");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs[0].results).toHaveLength(1);
  });

  it("integra adaptadores externos ao squad e correlaciona Trivy CRITICAL + Dockerfile root em CHAIN-ROOT-RCE", async () => {
    const dir = createTempDir();
    fs.writeFileSync(path.join(dir, "Dockerfile"), "FROM node:22-alpine\n", "utf-8");

    const mockExec: ExternalExecFn = async (cmd, args) => {
      if (args[0] === "--version") {
        if (cmd === "trivy") return { stdout: "Version: 0.58.0", stderr: "", exitCode: 0 };
        return { stdout: "", stderr: "", exitCode: 127, notFound: true };
      }
      if (cmd === "trivy") {
        return {
          stdout: JSON.stringify({
            Results: [
              {
                Target: "package-lock.json",
                Vulnerabilities: [
                  {
                    VulnerabilityID: "CVE-2026-9999",
                    PkgName: "evil",
                    InstalledVersion: "1.0.0",
                    Severity: "CRITICAL",
                  },
                ],
              },
            ],
          }),
          stderr: "",
          exitCode: 0,
        };
      }
      return { stdout: "", stderr: "", exitCode: 0 };
    };

    const squadReport = await runUnifiedSquadAudit({
      targetDir: dir,
      agents: ["infra"],
      withAdapters: true,
      adapterTools: ["trivy"],
      execImpl: mockExec,
    });

    expect(squadReport.externalAdapters).toHaveLength(1);
    expect(squadReport.correlatedRisks.map((c) => c.id)).toContain("CHAIN-ROOT-RCE");
  });
});
