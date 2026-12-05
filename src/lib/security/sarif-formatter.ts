/**
 * OASIS SARIF v2.1.0 Formatter (Static Analysis Results Interchange Format)
 * Converte achados de segurança do ChimeraGuard no padrão oficial aceito pelo
 * GitHub Code Scanning, SonarQube, DefectDojo e AWS Security Hub.
 */

import { type SecretFinding, type SecretScanReport } from "./local-secret-scanner.ts";
import { type DependencyAuditReport } from "./dependency-supply-chain-analyzer.ts";
import { type InfraAuditReport } from "./infra-iac-analyzer.ts";
import { type UnifiedSquadReport } from "./squad-orchestrator.ts";
import { type ExternalAdaptersReport } from "./external-adapters.ts";
import { type RepoTrustReport } from "./repo-trust-analyzer.ts";

export interface SarifRule {
  id: string;
  name?: string;
  shortDescription: {
    text: string;
  };
  defaultConfiguration?: {
    level: "error" | "warning" | "note";
  };
  helpUri?: string;
}

export interface SarifResult {
  ruleId: string;
  level: "error" | "warning" | "note";
  message: {
    text: string;
  };
  locations: Array<{
    physicalLocation: {
      artifactLocation: {
        uri: string;
        uriBaseId?: string;
      };
      region: {
        startLine: number;
        startColumn?: number;
        snippet?: {
          text: string;
        };
      };
    };
  }>;
}

export interface SarifLog {
  $schema: string;
  version: string;
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: SarifRule[];
      };
    };
    results: SarifResult[];
  }>;
}

function mapSeverityToSarifLevel(severity: SecretFinding["severity"]): "error" | "warning" | "note" {
  switch (severity) {
    case "CRITICAL":
    case "HIGH":
      return "error";
    case "MEDIUM":
      return "warning";
    case "LOW":
    default:
      return "note";
  }
}

/**
 * Converte um relatório de varredura de segredos (SAST) em um documento SARIF v2.1.0
 */
export function convertSecretReportToSarif(
  report: SecretScanReport,
  version: string = "1.4.1"
): SarifLog {
  const ruleMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);

    // Registra a regra se ainda não foi registrada
    if (!ruleMap.has(finding.ruleId)) {
      ruleMap.set(finding.ruleId, {
        id: finding.ruleId,
        name: finding.category,
        shortDescription: {
          text: finding.description,
        },
        defaultConfiguration: {
          level,
        },
        helpUri: "https://chimera-guard.vercel.app/docs/rules/" + finding.ruleId,
      });
    }

    // Cria o resultado com localização precisa no código
    results.push({
      ruleId: finding.ruleId,
      level,
      message: {
        text: `${finding.description} detected in ${finding.filePath}:${finding.lineNumber}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.filePath.replace(/\\/g, "/"),
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: {
                text: finding.snippet,
              },
            },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}

/**
 * Converte um relatório de auditoria de dependências & supply chain no padrão OASIS SARIF v2.1.0
 */
export function convertDependencyReportToSarif(
  report: DependencyAuditReport,
  version: string = "2.0.0"
): SarifLog {
  const ruleMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const vuln of report.vulnerabilities) {
    const level = mapSeverityToSarifLevel(vuln.severity);
    if (!ruleMap.has(vuln.id)) {
      ruleMap.set(vuln.id, {
        id: vuln.id,
        name: vuln.isMalicious ? "MALICIOUS_PACKAGE" : "DEPENDENCY_VULNERABILITY",
        shortDescription: {
          text: vuln.summary.slice(0, 140),
        },
        defaultConfiguration: { level },
        helpUri: `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`,
      });
    }

    const badges: string[] = [];
    if (vuln.isMalicious) badges.push("[MALICIOUS]");
    if (vuln.inCisaKev) badges.push("[CISA KEV]");
    const cveText = vuln.cveIds.length > 0 ? ` (${vuln.cveIds.join(", ")})` : "";
    const fixText = vuln.fixedVersion ? ` | Fix: >= ${vuln.fixedVersion}` : "";

    results.push({
      ruleId: vuln.id,
      level,
      message: {
        text: `${badges.join(" ")} ${vuln.packageName}@${vuln.installedVersion}${cveText}: ${vuln.summary}${fixText}`.trim(),
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: vuln.sourceFile.replace(/\\/g, "/"),
            },
            region: {
              startLine: 1,
            },
          },
        },
      ],
    });
  }

  for (const finding of report.supplyChainFindings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: finding.category,
        shortDescription: {
          text: finding.title,
        },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${finding.id}`,
      });
    }

    const severityRankLevel = level;
    results.push({
      ruleId: finding.id,
      level: severityRankLevel,
      message: {
        text: `${finding.title} — ${finding.evidence}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.filePath.replace(/\\/g, "/"),
            },
            region: {
              startLine: 1,
              snippet: {
                text: finding.evidence,
              },
            },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}

/**
 * Converte um relatório de auditoria Infra/IaC no padrão OASIS SARIF v2.1.0
 */
export function convertInfraReportToSarif(
  report: InfraAuditReport,
  version: string = "2.0.0"
): SarifLog {
  const ruleMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: finding.category,
        shortDescription: { text: finding.title },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${finding.id}`,
      });
    }

    results.push({
      ruleId: finding.id,
      level,
      message: {
        text: `${finding.title} (${finding.cwe}) — ${finding.evidence}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.filePath.replace(/\\/g, "/"),
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: { text: finding.evidence },
            },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}

/**
 * Converte um relatório unificado do Esquadrão Multi-Agente (`chimeraguard squad`) em OASIS SARIF v2.1.0
 */
export function convertSquadReportToSarif(
  report: UnifiedSquadReport,
  version: string = "2.0.0"
): SarifLog {
  const ruleMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const finding of report.findings) {
    const level: "error" | "warning" | "note" =
      finding.severity === "CRITICAL" || finding.severity === "HIGH"
        ? "error"
        : finding.severity === "MEDIUM"
          ? "warning"
          : "note";

    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: `${finding.agent.toUpperCase()}_${finding.category}`,
        shortDescription: { text: finding.title },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${encodeURIComponent(finding.id)}`,
      });
    }

    results.push({
      ruleId: finding.id,
      level,
      message: {
        text: `[${finding.agent.toUpperCase()}] ${finding.title} — ${finding.evidence}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.fileOrTarget.replace(/\\/g, "/"),
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: { text: finding.evidence },
            },
          },
        },
      ],
    });
  }

  for (const chain of report.correlatedRisks) {
    if (!ruleMap.has(chain.id)) {
      ruleMap.set(chain.id, {
        id: chain.id,
        name: "CORRELATED_ATTACK_CHAIN",
        shortDescription: { text: chain.title },
        defaultConfiguration: { level: "error" },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${chain.id}`,
      });
    }

    results.push({
      ruleId: chain.id,
      level: "error",
      message: {
        text: `[CORRELATED CHAIN: ${chain.involvedAgents.join(" + ")}] ${chain.title} — ${chain.explanation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: "." },
            region: { startLine: 1 },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}

/**
 * Converte um relatório dos Adaptadores Híbridos (`chimeraguard adapters`) em OASIS SARIF v2.1.0
 */
export function convertAdaptersReportToSarif(
  report: ExternalAdaptersReport,
  version: string = "2.0.0"
): SarifLog {
  const ruleMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const finding of report.findings) {
    const level: "error" | "warning" | "note" =
      finding.severity === "CRITICAL" || finding.severity === "HIGH"
        ? "error"
        : finding.severity === "MEDIUM"
          ? "warning"
          : "note";

    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: finding.category,
        shortDescription: { text: finding.title },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${encodeURIComponent(finding.id)}`,
      });
    }

    results.push({
      ruleId: finding.id,
      level,
      message: {
        text: `[${finding.category}] ${finding.title} — ${finding.evidence}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.fileOrTarget.replace(/\\/g, "/"),
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: { text: finding.evidence },
            },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}

/**
 * Converte um relatório de quarentena (`chimeraguard trust`) em OASIS SARIF v2.1.0
 */
export function convertRepoTrustReportToSarif(
  report: RepoTrustReport,
  version: string = "2.0.0"
): SarifLog {
  const ruleMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: finding.category,
        shortDescription: { text: finding.title },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${encodeURIComponent(finding.id)}`,
      });
    }

    results.push({
      ruleId: finding.id,
      level,
      message: {
        text: `[TRUST/${finding.category}] ${finding.title} (${finding.cwe}) — ${finding.evidence}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.filePath.replace(/\\/g, "/"),
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: { text: finding.evidence },
            },
          },
        },
      ],
    });
  }

  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values()),
          },
        },
        results,
      },
    ],
  };
}
