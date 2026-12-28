import { describe, expect, it } from "vitest";
import {
  buildPurpleTeamScorecard,
  exportSigmaBundleYaml,
  generateBlueCountermeasureForFinding,
} from "../../src/lib/security/blue-team-rules.ts";
import type { RedProbeReport } from "../../src/lib/security/red-team-prober.ts";

describe("🔵🟣 Blue Team Detection Rules & Purple Team Scorecard", () => {
  it("gera contramedidas Sigma YAML, Cloudflare WAF, ModSecurity, Nginx e mapeamento LGPD", () => {
    const cm = generateBlueCountermeasureForFinding({
      category: "CORS_ORIGIN_REFLECTION",
      title: "Reflexão permissiva de Origin CORS",
      cwe: "CWE-942",
      mitreTechnique: "T1539",
    });

    expect(cm.id).toMatch(/^blue-/);
    expect(cm.sigmaRuleYaml).toContain("title: ChimeraGuard -");
    expect(cm.sigmaRuleYaml).toContain("attack.t1539");
    expect(cm.cloudflareWafExpr).toContain("origin");
    expect(cm.modSecurityRule).toContain("SecRule");
    expect(cm.nginxSnippet).toContain("Access-Control-Allow-Origin");
    expect(cm.lgpdMapping).toContain("LGPD");
  });

  it("constrói PurpleTeamScorecard consolidando BLOCKED, EXPOSED e HARDENED e exporta bundle Sigma", () => {
    const mockRedReport: RedProbeReport = {
      probeId: "api-probe",
      targetUrl: "https://api.example.com",
      attestation: {
        attestationId: "att-1",
        legalBasis: "OWNER_CONSENT",
        authorizedTarget: "https://api.example.com",
        nonDestructiveOnly: true,
        dataMinimizationEnabled: true,
        recordedAt: new Date().toISOString(),
        attestationSha256: "a".repeat(64),
      },
      totalVectorsTested: 2,
      blockedCount: 1,
      exposedCount: 1,
      blueDefenseRatePercent: 50,
      piiRedactionsCount: 0,
      findings: [
        {
          id: "red-1",
          probeId: "api-probe",
          vector: "JWT_ALG_NONE_ACCEPTANCE",
          mitreTechnique: "T1078",
          owaspRef: "API2:2023",
          cwe: "CWE-347",
          lgpdArticle: "LGPD Art. 46",
          severity: "INFO",
          purpleVerdict: "BLOCKED",
          title: "JWT alg:none bloqueado",
          evidence: "401",
          remediation: "ok",
          evidenceSha256: "b".repeat(64),
        },
        {
          id: "red-2",
          probeId: "api-probe",
          vector: "CORS_ORIGIN_REFLECTION",
          mitreTechnique: "T1539",
          owaspRef: "API8:2023",
          cwe: "CWE-942",
          lgpdArticle: "LGPD Art. 46",
          severity: "HIGH",
          purpleVerdict: "EXPOSED",
          title: "CORS permissivo",
          evidence: "reflected",
          remediation: "fix",
          evidenceSha256: "c".repeat(64),
        },
      ],
      durationMs: 10,
    };

    const scorecard = buildPurpleTeamScorecard({
      target: "https://api.example.com",
      redReports: [mockRedReport],
      taskFindings: [
        {
          id: "fnd-1",
          category: "EDGE_HEADER",
          title: "CSP ausente",
          severity: "HIGH",
          target: "https://api.example.com",
          verificationStatus: "FIXED",
        },
      ],
    });

    expect(scorecard.totalVectors).toBe(3);
    expect(scorecard.blockedCount).toBe(1);
    expect(scorecard.exposedCount).toBe(1);
    expect(scorecard.hardenedCount).toBe(1);
    expect(scorecard.blueDefenseScore).toBe(67);
    expect(scorecard.lgpdReadiness.piiScrubbingActive).toBe(true);
    expect(scorecard.countermeasures.length).toBeGreaterThanOrEqual(2);

    const yaml = exportSigmaBundleYaml(scorecard.countermeasures);
    expect(yaml).toContain("---");
    expect(yaml).toContain("attack.t1539");
  });
});
