/**
 * Unified Multi-Agent Security Orchestrator (`chimeraguard squad`)
 * Coordena os 8 agentes especialistas (Secrets, Code, Deps, Infra, DB, Browser, AI, Edge),
 * correlaciona cadeias de ataque entre camadas e consolida em um único relatório/SARIF.
 */

import fs from "node:fs";
import path from "node:path";
import { detectLocalTechStack, type TechStackInfo } from "../../agents/polyglot/detector.ts";
import { runPolyglotAudit } from "../../agents/polyglot/engine.ts";
import { auditUniversalEndpoint, type UniversalAuditReport } from "../../scanner/universal-web-scanner.ts";
import { loadObsidianConfig, type ObsidianConfig } from "../config/obsidian-config.ts";
import { auditProjectDependencies } from "./dependency-supply-chain-analyzer.ts";
import { auditProjectInfra } from "./infra-iac-analyzer.ts";
import {
  auditAiLlmSecurity,
  auditBrowserHardening,
  auditDatabaseSecurity,
} from "./internal-agents-analyzer.ts";
import { scanDirectoryForSecrets } from "./local-secret-scanner.ts";
import { validateTargetScope } from "./scope-guard.ts";
import {
  runExternalAdapters,
  type AdapterRunSummary,
  type ExternalExecFn,
  type ExternalToolName,
} from "./external-adapters.ts";
import { getChangedFiles, normalizeRepoRelPath } from "./git-diff-helper.ts";

export type SquadAgentId =
  | "secrets"
  | "code"
  | "deps"
  | "infra"
  | "db"
  | "browser"
  | "ai"
  | "edge";

export interface UnifiedSecurityFinding {
  id: string;
  agent: SquadAgentId;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  title: string;
  fileOrTarget: string;
  lineNumber?: number;
  cwe?: string;
  evidence: string;
  remediation: string;
}

export interface SquadAgentSummary {
  id: SquadAgentId;
  name: string;
  scope: "INTERNAL" | "EXTERNAL";
  status: "PASSED" | "WARNING" | "FAILED" | "SKIPPED" | "BLOCKED";
  itemsScanned: number;
  findingsCount: number;
  criticalCount: number;
  highCount: number;
  durationMs: number;
  summary: string;
}

export interface CorrelatedRiskChain {
  id: string;
  severity: "CRITICAL" | "HIGH";
  title: string;
  involvedAgents: SquadAgentId[];
  explanation: string;
  remediation: string;
}

export interface SquadAuditOptions {
  targetDir?: string;
  targetUrl?: string;
  agents?: SquadAgentId[];
  offline?: boolean;
  includeDev?: boolean;
  includeTests?: boolean;
  cacheDir?: string;
  fetchImpl?: typeof fetch;
  config?: ObsidianConfig;
  edgeAuditImpl?: (url: string) => Promise<UniversalAuditReport>;
  withAdapters?: boolean;
  adapterTools?: ExternalToolName[];
  execImpl?: ExternalExecFn;
  changedOnly?: boolean;
  baseRef?: string;
  changedFilesOverride?: string[];
  vexPath?: string;
}

export interface UnifiedSquadReport {
  directory: string;
  targetUrl: string | null;
  scannedAt: string;
  techStack: TechStackInfo;
  agents: SquadAgentSummary[];
  externalAdapters?: AdapterRunSummary[];
  findings: UnifiedSecurityFinding[];
  correlatedRisks: CorrelatedRiskChain[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    totalFindings: number;
    correlatedChainsCount: number;
  };
  riskScore: number;
  securityGrade: "A+" | "A" | "B" | "C" | "D" | "F";
  overallStatus: "SECURE" | "WARNING" | "VULNERABLE" | "CRITICAL";
  incremental?: {
    enabled: boolean;
    baseRef?: string;
    changedFilesCount: number;
    changedFiles: string[];
    filteredOutCount: number;
  };
  durationMs: number;
}

const ALL_AGENTS: SquadAgentId[] = [
  "secrets",
  "code",
  "deps",
  "infra",
  "db",
  "browser",
  "ai",
  "edge",
];

const SEVERITY_RANK: Record<UnifiedSecurityFinding["severity"], number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

function isTestPath(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, "/").toLowerCase();
  return (
    norm.startsWith("tests/") ||
    norm.includes("/tests/") ||
    norm.startsWith("__tests__/") ||
    /\.(?:test|spec)\.[a-z0-9]+$/i.test(norm)
  );
}

function isDotEnvGitIgnored(targetDir: string): boolean {
  try {
    const gitignorePath = path.join(targetDir, ".gitignore");
    if (!fs.existsSync(gitignorePath)) return false;
    const content = fs.readFileSync(gitignorePath, "utf-8");
    return /^\s*\.env\b/m.test(content);
  } catch {
    return false;
  }
}

function buildAgentSummary(
  id: SquadAgentId,
  name: string,
  scope: "INTERNAL" | "EXTERNAL",
  itemsScanned: number,
  findings: UnifiedSecurityFinding[],
  durationMs: number,
  summary: string
): SquadAgentSummary {
  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const nonInfoCount = findings.filter((f) => f.severity !== "INFO").length;
  const status: SquadAgentSummary["status"] =
    criticalCount > 0 || highCount > 0
      ? "FAILED"
      : nonInfoCount > 0
        ? "WARNING"
        : "PASSED";

  return {
    id,
    name,
    scope,
    status,
    itemsScanned,
    findingsCount: findings.length,
    criticalCount,
    highCount,
    durationMs,
    summary,
  };
}

/**
 * Correlaciona achados entre múltiplos agentes (interno + externo) para detectar cadeias de ataque compostas.
 */
export function correlateCrossLayerRisks(
  findings: UnifiedSecurityFinding[]
): CorrelatedRiskChain[] {
  const chains: CorrelatedRiskChain[] = [];

  const hasBrowserOrCodeXss = findings.some(
    (f) =>
      (f.agent === "browser" || f.agent === "code") &&
      (f.id.startsWith("DOM-") || f.id === "JS-01" || /xss|innerHTML|document\.write/i.test(f.title))
  );
  const hasEdgeMissingCsp = findings.some(
    (f) => f.agent === "edge" && (f.id === "EDGE-MISSING-CSP" || f.id === "EDGE-COOKIE-INSECURE")
  );

  if (hasBrowserOrCodeXss && hasEdgeMissingCsp) {
    chains.push({
      id: "CHAIN-XSS-NO-CSP",
      severity: "CRITICAL",
      title: "Cadeia XSS -> Sequestro de Sessão (DOM Sink no código + CSP/Cookie ausente na borda)",
      involvedAgents: ["browser", "edge"],
      explanation:
        "Há sinks XSS no frontend/código sem proteção compensatória de Content-Security-Policy ou flags HttpOnly na borda HTTP.",
      remediation:
        "Elimine os DOM sinks inseguros (use textContent/DOMPurify) e configure CSP restritiva + cookies HttpOnly/Secure.",
    });
  }

  const hasContainerRootOrPriv = findings.some(
    (f) =>
      f.agent === "infra" &&
      (f.id === "DOCKER-ROOT-USER" || f.id === "COMPOSE-PRIVILEGED" || f.id === "K8S-PRIVILEGED")
  );
  const hasCriticalOrMaliciousDep = findings.some(
    (f) =>
      f.agent === "deps" &&
      (f.severity === "CRITICAL" || f.category === "MALICIOUS_PACKAGE" || f.category === "MALICIOUS_SCRIPT")
  );

  if (hasContainerRootOrPriv && hasCriticalOrMaliciousDep) {
    chains.push({
      id: "CHAIN-ROOT-RCE",
      severity: "CRITICAL",
      title: "Cadeia Container Escape / RCE como Root (Dependência crítica + Container privilegiado/root)",
      involvedAgents: ["infra", "deps"],
      explanation:
        "Uma vulnerabilidade crítica ou pacote malicioso nas dependências combinada com container rodando como root/privileged amplia o impacto para controle total do ambiente.",
      remediation:
        "Atualize ou remova as dependências críticas e configure USER não-root + privileged: false no container.",
    });
  }

  const hasSecretOrCiSecret = findings.some(
    (f) =>
      (f.agent === "secrets" && f.severity !== "INFO") ||
      (f.agent === "infra" && (f.id === "DOCKER-SECRET-ENV-ARG" || f.id === "COMPOSE-HARDCODED-SECRET"))
  );
  const hasDbOrCiInjection = findings.some(
    (f) =>
      (f.agent === "db" && (f.severity === "CRITICAL" || f.severity === "HIGH")) ||
      (f.agent === "infra" && (f.id === "GHA-SCRIPT-INJECTION" || f.id === "GHA-WRITE-ALL-PERMISSIONS"))
  );

  if (hasSecretOrCiSecret && hasDbOrCiInjection) {
    chains.push({
      id: "CHAIN-SECRET-CI-DB",
      severity: "CRITICAL",
      title: "Cadeia Exposição de Credencial + Falha Estrutural em CI/CD ou Banco de Dados",
      involvedAgents: ["secrets", "infra", "db"],
      explanation:
        "Segredos expostos no repositório/containers combinados com falhas em RLS do banco ou permissões/injection no CI/CD facilitam movimentação lateral.",
      remediation:
        "Rotacione todas as credenciais expostas, habilite RLS nas tabelas SQL e aplique menor privilégio no GitHub Actions.",
    });
  }

  const hasAiRisk = findings.some((f) => f.agent === "ai");
  const hasHighSink = findings.some(
    (f) =>
      (f.agent === "browser" || f.agent === "code") &&
      (f.severity === "CRITICAL" || f.severity === "HIGH")
  );

  if (hasAiRisk && hasHighSink) {
    chains.push({
      id: "CHAIN-LLM-INJECTION-SINK",
      severity: "CRITICAL",
      title: "Cadeia Prompt Injection -> Execução/XSS em Sink de Saída",
      involvedAgents: ["ai", "browser"],
      explanation:
        "Riscos de manipulação de prompt ou saída não validada de IA coexistem com sinks perigosos no código.",
      remediation:
        "Valide toda saída de LLM com Zod, sanitize antes de renderizar e isole entradas com Nonce.",
    });
  }

  return chains;
}

/**
 * Executa a auditoria completa unificada do Esquadrão Multi-Agente ChimeraGuard.
 */
export async function runUnifiedSquadAudit(
  options: SquadAuditOptions = {}
): Promise<UnifiedSquadReport> {
  const start = Date.now();
  const absDir = path.resolve(options.targetDir || ".");
  const activeAgents = new Set<SquadAgentId>(
    options.agents && options.agents.length > 0 ? options.agents : ALL_AGENTS
  );
  const includeTests = options.includeTests ?? false;
  const config = options.config ?? loadObsidianConfig();

  const techStack = detectLocalTechStack(absDir);
  const agentSummaries: SquadAgentSummary[] = [];
  const allFindings: UnifiedSecurityFinding[] = [];

  // 1. Secrets Hunter
  if (activeAgents.has("secrets")) {
    const t0 = Date.now();
    const secretReport = scanDirectoryForSecrets(absDir);
    const dotEnvIgnored = isDotEnvGitIgnored(absDir);
    const findings: UnifiedSecurityFinding[] = [];

    for (const f of secretReport.findings) {
      if (!includeTests && isTestPath(f.filePath)) continue;

      if (f.ruleId === "sensitive-file-exposed" && path.basename(f.filePath).startsWith(".env") && dotEnvIgnored) {
        findings.push({
          id: f.ruleId,
          agent: "secrets",
          category: f.category,
          severity: "INFO",
          title: `Arquivo local '${path.basename(f.filePath)}' presente (protegido no .gitignore)`,
          fileOrTarget: f.filePath,
          lineNumber: f.lineNumber,
          cwe: "CWE-200",
          evidence: "Arquivo .env local listado no .gitignore",
          remediation: "Garanta que o arquivo nunca seja commitado em branches públicos.",
        });
        continue;
      }

      findings.push({
        id: f.ruleId,
        agent: "secrets",
        category: f.category,
        severity: f.severity,
        title: f.description,
        fileOrTarget: f.filePath,
        lineNumber: f.lineNumber,
        cwe: "CWE-798",
        evidence: f.snippet,
        remediation: "Remova o segredo do código-fonte, rotacione a credencial e use variáveis de ambiente.",
      });
    }

    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "secrets",
        "Secrets & Credentials Hunter",
        "INTERNAL",
        secretReport.totalFilesScanned,
        findings,
        Date.now() - t0,
        `${secretReport.totalFilesScanned} arquivos escaneados`
      )
    );
  }

  // 2. Polyglot SAST Code Sentinel
  if (activeAgents.has("code")) {
    const t0 = Date.now();
    const polyReport = runPolyglotAudit(absDir, { excludeTests: !includeTests });
    const findings: UnifiedSecurityFinding[] = polyReport.findings.map((f) => ({
      id: f.ruleId,
      agent: "code",
      category: f.language.toUpperCase(),
      severity: f.severity,
      title: f.ruleName,
      fileOrTarget: f.file.replace(/\\/g, "/"),
      lineNumber: f.line,
      cwe: f.cwe.split(" ")[0],
      evidence: f.snippet,
      remediation: f.remediation,
    }));

    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "code",
        "Polyglot Code Sentinel (SAST)",
        "INTERNAL",
        polyReport.filesScanned,
        findings,
        Date.now() - t0,
        `${polyReport.filesScanned} arquivos de código (${polyReport.techStack.languages.join(", ") || "N/A"})`
      )
    );
  }

  // 3. Dependency & Supply Chain (OSV.dev + npm)
  if (activeAgents.has("deps")) {
    const t0 = Date.now();
    const depsReport = await auditProjectDependencies(absDir, {
      offline: options.offline,
      includeDev: options.includeDev,
      cacheDir: options.cacheDir,
      fetchImpl: options.fetchImpl,
      vexPath: options.vexPath,
    });

    const findings: UnifiedSecurityFinding[] = [
      ...depsReport.vulnerabilities.map((v) => ({
        id: v.id,
        agent: "deps" as const,
        category: v.isMalicious ? "MALICIOUS_PACKAGE" : "DEPENDENCY_CVE",
        severity: v.severity,
        title: `${v.packageName}@${v.installedVersion}: ${v.summary}`,
        fileOrTarget: v.sourceFile,
        cwe: v.cveIds[0] || v.id,
        evidence: `Ecossistema ${v.ecosystem}${v.inCisaKev ? " [CISA KEV]" : ""}${v.isMalicious ? " [MALICIOUS]" : ""}`,
        remediation: v.fixedVersion
          ? `Atualizar '${v.packageName}' para >= ${v.fixedVersion}.`
          : "Avalie mitigação ou substituição do pacote.",
      })),
      ...depsReport.supplyChainFindings.map((s) => ({
        id: s.id,
        agent: "deps" as const,
        category: s.category,
        severity: s.severity,
        title: s.title,
        fileOrTarget: s.filePath,
        cwe: "CWE-829",
        evidence: s.evidence,
        remediation: s.remediation,
      })),
    ];

    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "deps",
        "Supply Chain & Dependencies (SCA)",
        "INTERNAL",
        depsReport.totalPackagesScanned,
        findings,
        Date.now() - t0,
        `${depsReport.totalPackagesScanned} pacotes (${depsReport.ecosystemsDetected.join(", ") || "nenhum"})`
      )
    );
  }

  // 4. Infra & CI/CD (IaC)
  if (activeAgents.has("infra")) {
    const t0 = Date.now();
    const infraReport = auditProjectInfra(absDir);
    const findings: UnifiedSecurityFinding[] = infraReport.findings.map((f) => ({
      id: f.id,
      agent: "infra",
      category: f.category,
      severity: f.severity,
      title: f.title,
      fileOrTarget: f.filePath,
      lineNumber: f.lineNumber,
      cwe: f.cwe,
      evidence: f.evidence,
      remediation: f.remediation,
    }));

    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "infra",
        "Infra, Containers & CI/CD (IaC)",
        "INTERNAL",
        infraReport.filesScanned,
        findings,
        Date.now() - t0,
        `${infraReport.filesScanned} arquivos IaC (${infraReport.categoriesDetected.join(", ") || "nenhum"})`
      )
    );
  }

  // 5. DB & RLS Guardian
  if (activeAgents.has("db")) {
    const t0 = Date.now();
    const dbReport = auditDatabaseSecurity(absDir, { excludeTests: !includeTests });
    const findings: UnifiedSecurityFinding[] = dbReport.findings.map((f) => ({
      id: f.id,
      agent: "db",
      category: "DATABASE_RLS",
      severity: f.severity,
      title: f.title,
      fileOrTarget: f.filePath,
      lineNumber: f.lineNumber,
      cwe: f.cwe,
      evidence: f.evidence,
      remediation: f.remediation,
    }));

    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "db",
        "DB & RLS Guardian",
        "INTERNAL",
        dbReport.sqlFilesScanned + dbReport.ormFilesScanned,
        findings,
        Date.now() - t0,
        `${dbReport.sqlFilesScanned} SQL + ${dbReport.ormFilesScanned} arquivos ORM`
      )
    );
  }

  // 6. Browser Hardening Sentinel
  if (activeAgents.has("browser")) {
    const t0 = Date.now();
    const browserReport = auditBrowserHardening(absDir, { excludeTests: !includeTests });
    const findings: UnifiedSecurityFinding[] = browserReport.findings.map((f) => ({
      id: f.id,
      agent: "browser",
      category: "DOM_SECURITY",
      severity: f.severity,
      title: f.title,
      fileOrTarget: f.filePath,
      lineNumber: f.lineNumber,
      cwe: f.cwe,
      evidence: f.evidence,
      remediation: f.remediation,
    }));

    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "browser",
        "Browser Hardening Sentinel",
        "INTERNAL",
        browserReport.filesScanned,
        findings,
        Date.now() - t0,
        `${browserReport.filesScanned} arquivos frontend`
      )
    );
  }

  // 7. AI Red Teamer
  if (activeAgents.has("ai")) {
    const t0 = Date.now();
    const aiReport = auditAiLlmSecurity(absDir, { excludeTests: !includeTests });
    const findings: UnifiedSecurityFinding[] = aiReport.findings.map((f) => ({
      id: f.id,
      agent: "ai",
      category: "OWASP_LLM",
      severity: f.severity,
      title: f.title,
      fileOrTarget: f.filePath,
      lineNumber: f.lineNumber,
      cwe: f.cwe,
      evidence: f.evidence,
      remediation: f.remediation,
    }));

    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "ai",
        "AI Red Teamer (LLM Guard)",
        "INTERNAL",
        aiReport.filesScanned,
        findings,
        Date.now() - t0,
        `${aiReport.filesScanned} arquivos analisados`
      )
    );
  }

  // 8. Edge & Perimeter Guardian (Opcional via targetUrl, protegido por ScopeGuard)
  if (activeAgents.has("edge")) {
    if (!options.targetUrl) {
      agentSummaries.push({
        id: "edge",
        name: "Edge & Perimeter Guardian",
        scope: "EXTERNAL",
        status: "SKIPPED",
        itemsScanned: 0,
        findingsCount: 0,
        criticalCount: 0,
        highCount: 0,
        durationMs: 0,
        summary: "Nenhuma --url informada (auditoria apenas interna).",
      });
    } else {
      const t0 = Date.now();
      const scope = validateTargetScope(options.targetUrl, config);
      if (!scope.allowed) {
        const blockFinding: UnifiedSecurityFinding = {
          id: "EDGE-SCOPE-BLOCKED",
          agent: "edge",
          category: "SCOPE_GUARD",
          severity: "HIGH",
          title: `Alvo externo bloqueado pelo Scope Guard (${scope.errorCode})`,
          fileOrTarget: options.targetUrl,
          cwe: "CWE-284",
          evidence: scope.reason || "Alvo não autorizado",
          remediation: "Adicione o domínio em scope.allowlist no chimeraguard.config.json se for autorizado.",
        };
        allFindings.push(blockFinding);
        agentSummaries.push({
          id: "edge",
          name: "Edge & Perimeter Guardian",
          scope: "EXTERNAL",
          status: "BLOCKED",
          itemsScanned: 0,
          findingsCount: 1,
          criticalCount: 0,
          highCount: 1,
          durationMs: Date.now() - t0,
          summary: `Bloqueado pelo Scope Guard: ${scope.reason}`,
        });
      } else {
        const edgeFn = options.edgeAuditImpl ?? auditUniversalEndpoint;
        const edgeReport = await edgeFn(options.targetUrl);
        const edgeFindings: UnifiedSecurityFinding[] = [];

        if (!edgeReport.securityHeaders.csp.present) {
          edgeFindings.push({
            id: "EDGE-MISSING-CSP",
            agent: "edge",
            category: "HTTP_HEADERS",
            severity: "HIGH",
            title: "Content-Security-Policy (CSP) ausente na borda HTTP",
            fileOrTarget: options.targetUrl,
            cwe: "CWE-79",
            evidence: "Cabeçalho Content-Security-Policy não enviado",
            remediation: "Configure Content-Security-Policy restritiva no proxy/servidor.",
          });
        }
        if (!edgeReport.securityHeaders.hsts.present) {
          edgeFindings.push({
            id: "EDGE-MISSING-HSTS",
            agent: "edge",
            category: "HTTP_HEADERS",
            severity: "MEDIUM",
            title: "Strict-Transport-Security (HSTS) ausente",
            fileOrTarget: options.targetUrl,
            cwe: "CWE-319",
            evidence: "Cabeçalho Strict-Transport-Security ausente",
            remediation: "Adicione Strict-Transport-Security: max-age=31536000; includeSubDomains.",
          });
        }
        if (!edgeReport.securityHeaders.xFrameOptions.present) {
          edgeFindings.push({
            id: "EDGE-MISSING-XFO",
            agent: "edge",
            category: "HTTP_HEADERS",
            severity: "MEDIUM",
            title: "X-Frame-Options ausente (risco de Clickjacking)",
            fileOrTarget: options.targetUrl,
            cwe: "CWE-1021",
            evidence: "Cabeçalho X-Frame-Options não encontrado",
            remediation: "Configure X-Frame-Options: DENY ou frame-ancestors 'none' na CSP.",
          });
        }
        for (const issue of edgeReport.burpInspection?.cors?.issues || []) {
          edgeFindings.push({
            id: "EDGE-CORS-MISCONFIG",
            agent: "edge",
            category: "CORS",
            severity: edgeReport.burpInspection.cors.severity === "PASSED" ? "INFO" : edgeReport.burpInspection.cors.severity,
            title: issue || "Configuração insegura de CORS detectada",
            fileOrTarget: options.targetUrl,
            cwe: "CWE-942",
            evidence: issue,
            remediation: "Restrinja Access-Control-Allow-Origin às origens confiáveis.",
          });
        }
        for (const cookie of edgeReport.burpInspection?.cookies || []) {
          if (cookie.issues.length === 0) continue;
          edgeFindings.push({
            id: "EDGE-COOKIE-INSECURE",
            agent: "edge",
            category: "COOKIES",
            severity: cookie.severity === "PASSED" ? "LOW" : cookie.severity,
            title: `Cookie inseguro (${cookie.name}): ${cookie.issues.join(", ")}`,
            fileOrTarget: options.targetUrl,
            cwe: "CWE-614",
            evidence: cookie.issues.join("; "),
            remediation: "Adicione flags HttpOnly, Secure e SameSite=Lax/Strict.",
          });
        }

        allFindings.push(...edgeFindings);
        agentSummaries.push(
          buildAgentSummary(
            "edge",
            "Edge & Perimeter Guardian",
            "EXTERNAL",
            1,
            edgeFindings,
            Date.now() - t0,
            `${options.targetUrl} (HTTP ${edgeReport.httpStatus})`
          )
        );
      }
    }
  }

  // 9. Adaptadores Externos Híbridos (Opcional via --with-adapters)
  let externalAdapters: AdapterRunSummary[] | undefined;
  if (options.withAdapters) {
    const adapterReport = await runExternalAdapters({
      targetDir: absDir,
      targetUrl: options.targetUrl,
      tools: options.adapterTools,
      config,
      execImpl: options.execImpl,
    });
    externalAdapters = adapterReport.summaries;
    allFindings.push(...adapterReport.findings);
  }

  // Modo incremental (--changed-only): filtra achados internos pelos arquivos alterados no Git
  let incrementalInfo: UnifiedSquadReport["incremental"];
  if (options.changedOnly) {
    const changedFilesList = options.changedFilesOverride
      ? Array.from(
          new Set(
            options.changedFilesOverride
              .map((f) => normalizeRepoRelPath(f, absDir))
              .filter(Boolean)
          )
        ).sort()
      : getChangedFiles(absDir, { baseRef: options.baseRef }).changedFiles;

    const changedSet = new Set(changedFilesList);
    const beforeCount = allFindings.length;
    const filteredFindings = allFindings.filter((f) => {
      if (f.agent === "edge") return true;
      const normTarget = normalizeRepoRelPath(f.fileOrTarget, absDir);
      return changedSet.has(normTarget);
    });

    allFindings.length = 0;
    allFindings.push(...filteredFindings);

    for (const summary of agentSummaries) {
      if (summary.status === "SKIPPED" || summary.status === "BLOCKED") continue;
      const agentFindings = allFindings.filter((f) => f.agent === summary.id);
      const crit = agentFindings.filter((f) => f.severity === "CRITICAL").length;
      const highCnt = agentFindings.filter((f) => f.severity === "HIGH").length;
      summary.findingsCount = agentFindings.length;
      summary.criticalCount = crit;
      summary.highCount = highCnt;
      summary.status =
        crit > 0 || highCnt > 0
          ? "FAILED"
          : agentFindings.length > 0
            ? "WARNING"
            : "PASSED";
    }

    incrementalInfo = {
      enabled: true,
      ...(options.baseRef ? { baseRef: options.baseRef } : {}),
      changedFilesCount: changedFilesList.length,
      changedFiles: changedFilesList,
      filteredOutCount: beforeCount - allFindings.length,
    };
  }

  // Ordenação por severidade
  allFindings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);

  const correlatedRisks = correlateCrossLayerRisks(allFindings);

  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let info = 0;
  let riskScore = 0;

  for (const f of allFindings) {
    if (f.severity === "CRITICAL") {
      critical++;
      riskScore += 35;
    } else if (f.severity === "HIGH") {
      high++;
      riskScore += 20;
    } else if (f.severity === "MEDIUM") {
      medium++;
      riskScore += 10;
    } else if (f.severity === "LOW") {
      low++;
      riskScore += 3;
    } else {
      info++;
    }
  }

  riskScore += correlatedRisks.length * 25;
  riskScore = Math.min(100, riskScore);

  let securityGrade: UnifiedSquadReport["securityGrade"] = "A+";
  if (riskScore === 0) securityGrade = "A+";
  else if (riskScore <= 10) securityGrade = "A";
  else if (riskScore <= 25) securityGrade = "B";
  else if (riskScore <= 50) securityGrade = "C";
  else if (riskScore <= 75) securityGrade = "D";
  else securityGrade = "F";

  let overallStatus: UnifiedSquadReport["overallStatus"] = "SECURE";
  if (critical > 0 || correlatedRisks.some((c) => c.severity === "CRITICAL")) {
    overallStatus = "CRITICAL";
  } else if (high > 0) {
    overallStatus = "VULNERABLE";
  } else if (medium > 0 || low > 0) {
    overallStatus = "WARNING";
  }

  return {
    directory: absDir,
    targetUrl: options.targetUrl ?? null,
    scannedAt: new Date().toISOString(),
    techStack,
    agents: agentSummaries,
    ...(externalAdapters ? { externalAdapters } : {}),
    findings: allFindings,
    correlatedRisks,
    summary: {
      critical,
      high,
      medium,
      low,
      info,
      totalFindings: allFindings.length,
      correlatedChainsCount: correlatedRisks.length,
    },
    riskScore,
    securityGrade,
    overallStatus,
    ...(incrementalInfo ? { incremental: incrementalInfo } : {}),
    durationMs: Date.now() - start,
  };
}
