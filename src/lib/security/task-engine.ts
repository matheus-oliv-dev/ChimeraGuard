import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { runPolyglotAudit } from "../../agents/polyglot/engine.ts";
import { auditUniversalEndpoint } from "../../scanner/universal-web-scanner.ts";
import { loadObsidianConfig, type ObsidianConfig } from "../config/obsidian-config.ts";
import { auditProjectDependencies } from "./dependency-supply-chain-analyzer.ts";
import { auditDomainDnsSecurity } from "./dns-security-analyzer.ts";
import {
  addExplorationEdge,
  addGraphAnchor,
  computeCoverageMatrix,
  createExplorationGraph,
  listExplorationGraphs,
  loadAssetGraph,
  loadExplorationGraph,
  saveAssetGraph,
  saveExplorationGraph,
  upsertAssetEdge,
  upsertAssetNode,
  upsertExplorationNode,
  type AssetEdgeRelation,
  type AssetGraph,
  type AssetNodeType,
  type CoverageSummary,
  type ExplorationGraph,
} from "./dual-graph-engine.ts";
import { analyzeHttpMethods } from "./http-method-analyzer.ts";
import { auditProjectInfra } from "./infra-iac-analyzer.ts";
import { auditDatabaseSecurity } from "./internal-agents-analyzer.ts";
import { scanDirectoryForSecrets } from "./local-secret-scanner.ts";
import { appendOcsfAuditEvent } from "./ocsf-audit-logger.ts";
import { detectOpenRedirects } from "./open-redirect-analyzer.ts";
import { analyzeOriginLeak } from "./origin-leak-analyzer.ts";
import { analyzePhpAndWebVulnerabilities } from "./php-and-vuln-analyzer.ts";
import { auditRepoTrust } from "./repo-trust-analyzer.ts";
import { generateCycloneDxSbom } from "./sbom-generator.ts";
import { validateTargetScope } from "./scope-guard.ts";
import { runUnifiedSquadAudit } from "./squad-orchestrator.ts";
import { analyzeSslTls } from "./ssl-tls-analyzer.ts";
import { discoverSubdomains } from "./subdomain-recon-analyzer.ts";
import { scanHostCriticalPorts } from "./tcp-port-scanner.ts";
import { fingerprintTechStack } from "./tech-fingerprint-analyzer.ts";
import { detectWaf } from "./waf-detector-analyzer.ts";
import { scrubPiiFromText, type LgpdLegalBasis } from "./lgpd-compliance-guard.ts";
import {
  runApiBoundaryProbe,
  runRateLimitResilienceProbe,
  runWebCanaryProbe,
} from "./red-team-prober.ts";
import {
  buildPurpleTeamScorecard,
  type PurpleTeamScorecard,
} from "./blue-team-rules.ts";

export type TaskEngineId =
  | "audit"
  | "ssl"
  | "tech"
  | "waf"
  | "dns"
  | "subdomains"
  | "origin"
  | "vulns"
  | "php"
  | "methods"
  | "redirects"
  | "ports"
  | "trust"
  | "scan-dir"
  | "code"
  | "deps"
  | "infra"
  | "db"
  | "sbom"
  | "squad"
  | "api-probe"
  | "web-probe"
  | "rate-probe";

export interface EngineCatalogEntry {
  id: TaskEngineId;
  name: string;
  riskLevel: "PASSIVE" | "ACTIVE";
  targetKind: "url" | "domain" | "host" | "directory";
  category: string;
  description: string;
}

export const CHIMERA_ENGINE_CATALOG: Record<TaskEngineId, EngineCatalogEntry> = {
  audit: {
    id: "audit",
    name: "Edge Security Audit",
    riskLevel: "PASSIVE",
    targetKind: "url",
    category: "Web / Edge",
    description: "Audita cabeçalhos HTTP, CSP, HSTS, CORS, Cookies e cadeia MITRE.",
  },
  ssl: {
    id: "ssl",
    name: "SSL/TLS Inspector",
    riskLevel: "PASSIVE",
    targetKind: "url",
    category: "Cryptography",
    description: "Valida certificado TLS, validade, SANs, emissor e protocolos.",
  },
  tech: {
    id: "tech",
    name: "Tech Stack Fingerprinter",
    riskLevel: "PASSIVE",
    targetKind: "url",
    category: "Recon",
    description: "Identifica frameworks, CMS, servidores, CDNs e linguagens.",
  },
  waf: {
    id: "waf",
    name: "WAF Detector",
    riskLevel: "PASSIVE",
    targetKind: "url",
    category: "Edge Defense",
    description: "Detecta presença e fornecedor de Web Application Firewall.",
  },
  dns: {
    id: "dns",
    name: "DNS & Anti-Phishing Audit",
    riskLevel: "PASSIVE",
    targetKind: "domain",
    category: "Recon",
    description: "Inspeciona registros SPF, DMARC, MX e DNSSEC via DoH.",
  },
  subdomains: {
    id: "subdomains",
    name: "Passive Subdomain Recon",
    riskLevel: "PASSIVE",
    targetKind: "domain",
    category: "Recon",
    description: "Enumera subdomínios passivamente via Certificate Transparency.",
  },
  origin: {
    id: "origin",
    name: "Origin IP Leak Finder",
    riskLevel: "PASSIVE",
    targetKind: "domain",
    category: "Perimeter",
    description: "Detecta vazamento de IP real por trás de CDN/WAF via SPF/MX/subdomínios.",
  },
  vulns: {
    id: "vulns",
    name: "Server CVE & Exposure Probe",
    riskLevel: "ACTIVE",
    targetKind: "url",
    category: "Web / Exposure",
    description: "Sonda exposições sensíveis (.git, .env, phpinfo) e CVEs de banner.",
  },
  php: {
    id: "php",
    name: "PHP CVE & EOL Auditor",
    riskLevel: "ACTIVE",
    targetKind: "url",
    category: "Runtime",
    description: "Verifica falhas críticas de PHP-CGI (CVE-2024-4577) e EOL.",
  },
  methods: {
    id: "methods",
    name: "HTTP Methods Probe",
    riskLevel: "ACTIVE",
    targetKind: "url",
    category: "Protocol",
    description: "Testa métodos HTTP arriscados (TRACE/XST, PUT, DELETE).",
  },
  redirects: {
    id: "redirects",
    name: "Open Redirect Fuzzer",
    riskLevel: "ACTIVE",
    targetKind: "url",
    category: "Web / OWASP",
    description: "Testa parâmetros comuns de redirecionamento contra CWE-601.",
  },
  ports: {
    id: "ports",
    name: "Critical TCP Port Scanner",
    riskLevel: "ACTIVE",
    targetKind: "host",
    category: "Network",
    description: "Verifica exposição de 37 portas críticas (DBs, SSH, K8s, SMB).",
  },
  trust: {
    id: "trust",
    name: "Repo Quarantine Audit",
    riskLevel: "PASSIVE",
    targetKind: "directory",
    category: "Code / Quarantine",
    description: "Inspeciona .vscode/tasks, regras de IA, MCPs e Unicode Trojan.",
  },
  "scan-dir": {
    id: "scan-dir",
    name: "Secret Hunter",
    riskLevel: "PASSIVE",
    targetKind: "directory",
    category: "Code / SAST",
    description: "Varre código local em busca de chaves de API e credenciais vazadas.",
  },
  code: {
    id: "code",
    name: "Polyglot SAST",
    riskLevel: "PASSIVE",
    targetKind: "directory",
    category: "Code / SAST",
    description: "Análise estática poliglota (TS/JS, Python, PHP, Java, C#, Go, SQL).",
  },
  deps: {
    id: "deps",
    name: "Supply Chain & OSV Audit",
    riskLevel: "PASSIVE",
    targetKind: "directory",
    category: "Supply Chain",
    description: "Audita lockfiles contra OSV.dev, CISA KEV e pacotes maliciosos.",
  },
  infra: {
    id: "infra",
    name: "IaC & CI/CD Audit",
    riskLevel: "PASSIVE",
    targetKind: "directory",
    category: "Infra",
    description: "Audita Dockerfile, Compose, GitHub Actions, K8s e Terraform.",
  },
  db: {
    id: "db",
    name: "Database & RLS Audit",
    riskLevel: "PASSIVE",
    targetKind: "directory",
    category: "Database",
    description: "Audita migrações SQL, RLS, GRANTs e consultas Prisma inseguras.",
  },
  sbom: {
    id: "sbom",
    name: "CycloneDX SBOM Generator",
    riskLevel: "PASSIVE",
    targetKind: "directory",
    category: "Supply Chain",
    description: "Gera inventário CycloneDX v1.5 com PURLs e hashes SHA-512.",
  },
  squad: {
    id: "squad",
    name: "Unified Multi-Agent Squad",
    riskLevel: "PASSIVE",
    targetKind: "directory",
    category: "Full Audit",
    description: "Executa os 8 agentes internos com correlação cruzada de riscos.",
  },
  "api-probe": {
    id: "api-probe",
    name: "Red Team API Boundary Prober",
    riskLevel: "ACTIVE",
    targetKind: "url",
    category: "Red Team (LGPD Safe)",
    description: "Sondagem não-destrutiva OWASP API (CORS, JWT alg:none, BOLA, OpenAPI/GraphQL).",
  },
  "web-probe": {
    id: "web-probe",
    name: "Red Team Web Canary Prober",
    riskLevel: "ACTIVE",
    targetKind: "url",
    category: "Red Team (LGPD Safe)",
    description: "Canários inofensivos de reflexão XSS, SSTI aritmética, CRLF e Host Header.",
  },
  "rate-probe": {
    id: "rate-probe",
    name: "Red Team Rate-Limit Prober",
    riskLevel: "ACTIVE",
    targetKind: "url",
    category: "Red Team (LGPD Safe)",
    description: "Rajada controlada (<= 12 reqs) para validar bloqueio HTTP 429 do Blue Team.",
  },
};

export type TaskCategory =
  | "recon"
  | "web-edge"
  | "api-hardening"
  | "code-sast"
  | "supply-chain"
  | "full-squad"
  | "red-team"
  | "purple-exercise"
  | "custom";

export const TASK_PLAYBOOKS: Record<Exclude<TaskCategory, "custom">, TaskEngineId[]> = {
  recon: ["dns", "subdomains", "origin", "tech", "waf"],
  "web-edge": ["audit", "ssl", "tech", "waf", "vulns", "methods", "redirects"],
  "api-hardening": ["audit", "ssl", "methods", "redirects", "vulns"],
  "code-sast": ["trust", "scan-dir", "code", "db"],
  "supply-chain": ["deps", "sbom", "infra"],
  "full-squad": ["trust", "squad", "sbom"],
  "red-team": ["api-probe", "web-probe", "rate-probe"],
  "purple-exercise": ["audit", "waf", "ssl", "api-probe", "web-probe", "rate-probe"],
};

export type TaskStatus =
  | "queued"
  | "running"
  | "paused"
  | "waiting_approval"
  | "completed"
  | "failed"
  | "archived";

export type TaskStepStatus =
  | "pending"
  | "approved"
  | "waiting_approval"
  | "running"
  | "completed"
  | "failed"
  | "blocked"
  | "skipped";

export interface TaskStep {
  id: string;
  engineId: TaskEngineId;
  target: string;
  riskLevel: "PASSIVE" | "ACTIVE";
  status: TaskStepStatus;
  reason: string;
  spawnedByStepId?: string;
  startedAt?: string;
  completedAt?: string;
  durationMs?: number;
  summary?: string;
  findingsCount: number;
  error?: string;
}

export interface TaskFindingReceipt {
  commandEquivalent: string;
  recordedAt: string;
  evidenceSha256: string;
  ocsfEntryHash?: string;
  trafficIds?: string[];
}

export interface TaskRetestHistoryEntry {
  retestedAt: string;
  previousStatus: "OPEN" | "FIXED" | "STILL_OPEN" | "REGRESSED";
  newStatus: "OPEN" | "FIXED" | "STILL_OPEN" | "REGRESSED";
  stepId?: string;
  summary: string;
}

export interface TaskFinding {
  id: string;
  stepId: string;
  engineId: TaskEngineId;
  target: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  category: string;
  title: string;
  evidence: string;
  remediation: string;
  cwe?: string;
  receipt: TaskFindingReceipt;
  verificationStatus: "OPEN" | "FIXED" | "STILL_OPEN" | "REGRESSED";
  retestHistory: TaskRetestHistoryEntry[];
}

export interface CommandTranscriptEntry {
  stepId: string;
  engineId: TaskEngineId;
  commandEquivalent: string;
  target: string;
  startedAt: string;
  durationMs: number;
  status: TaskStepStatus;
  summary: string;
  findingsCount: number;
}

export interface SecurityTask {
  id: string;
  name: string;
  category: TaskCategory;
  target: string;
  secondaryUrl?: string;
  goal: string;
  status: TaskStatus;
  autoExpand: boolean;
  expandSubdomains: boolean;
  requireApprovalForActive: boolean;
  maxExpandedSteps: number;
  expandedStepsCount: number;
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
  progress: {
    completed: number;
    total: number;
    percent: number;
  };
  steps: TaskStep[];
  findings: TaskFinding[];
  commandTranscript: CommandTranscriptEntry[];
  facts: Record<string, string | boolean | number | string[]>;
  riskScore: number;
  securityGrade: "A+" | "A" | "B" | "C" | "D" | "F";
  lgpdLegalBasis?: LgpdLegalBasis;
  purpleScorecard?: PurpleTeamScorecard;
}

export interface NormalizedEngineOutcome {
  summary: string;
  findings: Array<{
    severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
    category: string;
    title: string;
    evidence: string;
    remediation: string;
    cwe?: string;
  }>;
  discoveredAssets?: Array<{
    type: AssetNodeType;
    value: string;
    label?: string;
    relation?: AssetEdgeRelation;
    attributes?: Record<string, string | number | boolean | string[]>;
  }>;
  facts?: Array<{ key: string; value: string | boolean | number | string[] }>;
}

export type TaskEngineExecutor = (
  target: string,
  ctx: { task: SecurityTask; step: TaskStep; config: ObsidianConfig; offline?: boolean }
) => Promise<NormalizedEngineOutcome>;

export type TaskEngineExecutorMap = Partial<Record<TaskEngineId, TaskEngineExecutor>>;

export interface CreateTaskInput {
  category: TaskCategory;
  target: string;
  name?: string;
  goal?: string;
  engines?: TaskEngineId[];
  secondaryUrl?: string;
  autoExpand?: boolean;
  expandSubdomains?: boolean;
  requireApprovalForActive?: boolean;
  maxExpandedSteps?: number;
  lgpdLegalBasis?: LgpdLegalBasis;
}

export interface TaskStoreOptions {
  baseDir?: string;
  config?: ObsidianConfig;
}

export interface TaskProgressEvent {
  type:
    | "task_started"
    | "step_started"
    | "step_completed"
    | "step_spawned"
    | "approval_required"
    | "task_completed"
    | "task_paused"
    | "task_retested";
  taskId: string;
  status: TaskStatus;
  stepId?: string;
  engineId?: TaskEngineId;
  message: string;
  progress: SecurityTask["progress"];
  timestamp: string;
}

export interface RunTaskOptions extends TaskStoreOptions {
  offline?: boolean;
  autoApproveActive?: boolean;
  enableAuditLog?: boolean;
  engineExecutors?: TaskEngineExecutorMap;
  onEvent?: (event: TaskProgressEvent) => void;
}

export interface RetestTaskOptions extends TaskStoreOptions {
  findingIds?: string[];
  offline?: boolean;
  enableAuditLog?: boolean;
  engineExecutors?: TaskEngineExecutorMap;
  onEvent?: (event: TaskProgressEvent) => void;
}

export interface RetestReport {
  taskId: string;
  retestedAt: string;
  enginesReRun: Array<{ engineId: TaskEngineId; target: string }>;
  fixedCount: number;
  stillOpenCount: number;
  regressedCount: number;
  details: Array<{
    findingId: string;
    title: string;
    previousStatus: string;
    newStatus: "FIXED" | "STILL_OPEN" | "REGRESSED";
  }>;
}

export interface WorkspaceOverview {
  tasks: SecurityTask[];
  stats: {
    totalTasks: number;
    activeTasks: number;
    waitingApprovalTasks: number;
    completedTasks: number;
    totalAssets: number;
    overallCoveragePercent: number;
    openFindings: number;
    fixedFindings: number;
  };
  assetGraph: AssetGraph;
  coverage: CoverageSummary;
  engineCatalog: EngineCatalogEntry[];
  playbooks: typeof TASK_PLAYBOOKS;
}

function resolveTasksDir(baseDir = process.cwd()): string {
  return path.resolve(baseDir, ".chimeraguard", "tasks");
}

function resolveTaskPath(taskId: string, baseDir = process.cwd()): string {
  const safeId = taskId.replace(/[^a-zA-Z0-9_-]/g, "_");
  return path.join(resolveTasksDir(baseDir), `${safeId}.json`);
}

function saveTask(task: SecurityTask, baseDir = process.cwd()): string {
  const filePath = resolveTaskPath(task.id, baseDir);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  task.updatedAt = new Date().toISOString();
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, JSON.stringify(task, null, 2), "utf8");
  fs.renameSync(tmpPath, filePath);
  return filePath;
}

function normalizeUrlTarget(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) return trimmed;
  return `https://${trimmed}`;
}

function extractDomainOrHost(raw: string): string {
  return raw
    .trim()
    .replace(/^https?:\/\//i, "")
    .split("/")[0]
    .split("?")[0]
    .split(":")[0]
    .toLowerCase();
}

function inferRootAssetType(target: string, category: TaskCategory): AssetNodeType {
  if (category === "code-sast" || category === "supply-chain" || category === "full-squad") {
    return "repository";
  }
  const trimmed = target.trim();
  if (trimmed.startsWith("http://") || trimmed.startsWith("https://")) return "url";
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(trimmed)) return "ip";
  if (trimmed.includes("/") || trimmed.includes("\\") || trimmed === "." || trimmed === "./") {
    return "repository";
  }
  return category === "recon" ? "domain" : "url";
}

function resolveStepTarget(
  engineId: TaskEngineId,
  primaryTarget: string,
  secondaryUrl?: string
): string {
  const entry = CHIMERA_ENGINE_CATALOG[engineId];
  if (entry.targetKind === "directory") {
    return primaryTarget;
  }
  if (entry.targetKind === "url") {
    const base =
      secondaryUrl && (primaryTarget === "." || !primaryTarget.includes("."))
        ? secondaryUrl
        : primaryTarget;
    return normalizeUrlTarget(base);
  }
  return extractDomainOrHost(
    secondaryUrl && (primaryTarget === "." || !primaryTarget.includes("."))
      ? secondaryUrl
      : primaryTarget
  );
}

function buildCommandEquivalent(engineId: TaskEngineId, target: string): string {
  return `npx chimeraguard ${engineId} ${target}`;
}

function computeFindingId(
  engineId: TaskEngineId,
  target: string,
  category: string,
  title: string
): string {
  const key = `${engineId}|${target.trim().toLowerCase()}|${category.toUpperCase()}|${title.trim().toLowerCase()}`;
  return `fnd-${createHash("sha256").update(key, "utf8").digest("hex").slice(0, 12)}`;
}

function computeEvidenceSha256(payload: unknown): string {
  return createHash("sha256").update(JSON.stringify(payload), "utf8").digest("hex");
}

function recomputeTaskMetrics(task: SecurityTask): void {
  const total = task.steps.length;
  const completed = task.steps.filter(
    (s) =>
      s.status === "completed" ||
      s.status === "skipped" ||
      s.status === "blocked" ||
      s.status === "failed"
  ).length;
  task.progress = {
    completed,
    total,
    percent: total === 0 ? 100 : Math.round((completed / total) * 100),
  };

  const openFindings = task.findings.filter((f) => f.verificationStatus !== "FIXED");
  let score = 0;
  for (const f of openFindings) {
    if (f.severity === "CRITICAL") score += 30;
    else if (f.severity === "HIGH") score += 18;
    else if (f.severity === "MEDIUM") score += 8;
    else if (f.severity === "LOW") score += 3;
  }
  task.riskScore = Math.min(100, score);

  if (task.riskScore === 0) task.securityGrade = "A+";
  else if (task.riskScore <= 15) task.securityGrade = "A";
  else if (task.riskScore <= 35) task.securityGrade = "B";
  else if (task.riskScore <= 55) task.securityGrade = "C";
  else if (task.riskScore <= 75) task.securityGrade = "D";
  else task.securityGrade = "F";
}

function buildStep(
  engineId: TaskEngineId,
  target: string,
  reason: string,
  index: number,
  spawnedByStepId?: string
): TaskStep {
  const catalog = CHIMERA_ENGINE_CATALOG[engineId];
  return {
    id: `step-${index}-${engineId}-${randomBytes(2).toString("hex")}`,
    engineId,
    target,
    riskLevel: catalog.riskLevel,
    status: "pending",
    reason,
    ...(spawnedByStepId ? { spawnedByStepId } : {}),
    findingsCount: 0,
  };
}

function ensureRootAssetAndGraph(
  task: SecurityTask,
  baseDir: string
): { assetGraph: AssetGraph; rootAssetId: string; expGraph: ExplorationGraph } {
  const assetGraph = loadAssetGraph(baseDir);
  const rootType = inferRootAssetType(task.target, task.category);
  const rootValue =
    rootType === "url"
      ? normalizeUrlTarget(task.target)
      : rootType === "domain"
        ? extractDomainOrHost(task.target)
        : task.target;

  const rootAsset = upsertAssetNode(assetGraph, {
    type: rootType,
    value: rootValue,
    label: rootValue,
    taskId: task.id,
    tags: [task.category],
  });

  if (task.secondaryUrl) {
    const secUrl = normalizeUrlTarget(task.secondaryUrl);
    const secNode = upsertAssetNode(assetGraph, {
      type: "url",
      value: secUrl,
      label: secUrl,
      parentId: rootAsset.id,
      taskId: task.id,
    });
    upsertAssetEdge(assetGraph, rootAsset.id, secNode.id, "exposes");
  }

  saveAssetGraph(assetGraph, baseDir);

  let expGraph = loadExplorationGraph(task.id, baseDir);
  if (!expGraph) {
    expGraph = createExplorationGraph(task.id, task.goal);
  }
  const goalNodeId = `goal-${task.id}`;
  for (const step of task.steps) {
    const checkId = `chk-${step.id}`;
    upsertExplorationNode(expGraph, {
      id: checkId,
      type: "check",
      label: `${CHIMERA_ENGINE_CATALOG[step.engineId].name} (${step.target})`,
      status:
        step.status === "completed"
          ? step.findingsCount > 0
            ? "warning"
            : "passed"
          : step.status === "failed" || step.status === "blocked"
            ? "failed"
            : step.status === "waiting_approval"
              ? "waiting_approval"
              : "pending",
      engineId: step.engineId,
      metadata: { target: step.target, riskLevel: step.riskLevel },
    });
    addExplorationEdge(expGraph, {
      fromId: step.spawnedByStepId ? `chk-${step.spawnedByStepId}` : goalNodeId,
      toId: checkId,
      relation: step.spawnedByStepId ? "spawns" : "executes",
    });
    addGraphAnchor(expGraph, {
      explorationNodeId: checkId,
      assetNodeId: rootAsset.id,
      relation: "targets",
    });
  }

  saveExplorationGraph(expGraph, baseDir);
  return { assetGraph, rootAssetId: rootAsset.id, expGraph };
}

/**
 * Creates and persists a new stateful security task, validating scope immediately for external targets.
 */
export function createTask(input: CreateTaskInput, options?: TaskStoreOptions): SecurityTask {
  const baseDir = options?.baseDir ?? process.cwd();
  const config = options?.config ?? loadObsidianConfig();
  const rawTarget = (input.target || "").trim();

  if (!rawTarget) {
    throw new Error("Target obrigatório para criar tarefa.");
  }

  const rootType = inferRootAssetType(rawTarget, input.category);
  if (rootType === "url" || rootType === "domain" || rootType === "ip") {
    const scope = validateTargetScope(rawTarget, config);
    if (!scope.allowed) {
      throw new Error(scope.reason ?? `Alvo '${rawTarget}' bloqueado pelo Scope Guard.`);
    }
  }

  if (input.secondaryUrl) {
    const secScope = validateTargetScope(input.secondaryUrl, config);
    if (!secScope.allowed) {
      throw new Error(
        secScope.reason ?? `URL secundária '${input.secondaryUrl}' bloqueada pelo Scope Guard.`
      );
    }
  }

  const engineList: TaskEngineId[] =
    input.engines && input.engines.length > 0
      ? input.engines
      : input.category === "custom"
        ? ["audit"]
        : [...TASK_PLAYBOOKS[input.category]];

  if (input.category === "full-squad" && input.secondaryUrl) {
    for (const extra of ["audit", "ssl"] as TaskEngineId[]) {
      if (!engineList.includes(extra)) engineList.push(extra);
    }
  }

  const id = `t-${input.category}-${Date.now().toString(36)}-${randomBytes(2).toString("hex")}`;
  const now = new Date().toISOString();

  const steps: TaskStep[] = engineList.map((engineId, idx) =>
    buildStep(
      engineId,
      resolveStepTarget(engineId, rawTarget, input.secondaryUrl),
      `Playbook '${input.category}' step ${idx + 1}`,
      idx + 1
    )
  );

  const task: SecurityTask = {
    id,
    name: input.name?.trim() || `${input.category.toUpperCase()} // ${rawTarget}`,
    category: input.category,
    target: rawTarget,
    ...(input.secondaryUrl ? { secondaryUrl: input.secondaryUrl.trim() } : {}),
    goal:
      input.goal?.trim() ||
      `Executar avaliação determinística '${input.category}' em ${rawTarget} com evidências verificáveis.`,
    status: "queued",
    autoExpand: input.autoExpand ?? true,
    expandSubdomains: input.expandSubdomains ?? false,
    requireApprovalForActive: input.requireApprovalForActive ?? true,
    maxExpandedSteps: input.maxExpandedSteps ?? 8,
    expandedStepsCount: 0,
    createdAt: now,
    updatedAt: now,
    progress: { completed: 0, total: steps.length, percent: 0 },
    steps,
    findings: [],
    commandTranscript: [],
    facts: {},
    riskScore: 0,
    securityGrade: "A+",
    ...(input.lgpdLegalBasis ? { lgpdLegalBasis: input.lgpdLegalBasis } : {}),
  };

  recomputeTaskMetrics(task);
  saveTask(task, baseDir);
  ensureRootAssetAndGraph(task, baseDir);
  return task;
}

export function listTasks(options?: {
  baseDir?: string;
  status?: TaskStatus;
  includeArchived?: boolean;
}): SecurityTask[] {
  const dir = resolveTasksDir(options?.baseDir);
  if (!fs.existsSync(dir)) return [];

  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".json"));
  const tasks: SecurityTask[] = [];

  for (const file of files) {
    try {
      const raw = fs.readFileSync(path.join(dir, file), "utf8");
      const parsed = JSON.parse(raw) as SecurityTask;
      if (!parsed || typeof parsed.id !== "string") continue;
      if (!options?.includeArchived && parsed.status === "archived" && options?.status !== "archived") {
        continue;
      }
      if (options?.status && parsed.status !== options.status) continue;
      tasks.push(parsed);
    } catch {
      // Ignore malformed task file
    }
  }

  return tasks.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export function getTask(taskId: string, options?: TaskStoreOptions): SecurityTask | null {
  const filePath = resolveTaskPath(taskId, options?.baseDir);
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8")) as SecurityTask;
  } catch {
    return null;
  }
}

export function addTaskStep(
  taskId: string,
  stepInput: { engineId: TaskEngineId; target?: string; reason?: string },
  options?: TaskStoreOptions
): SecurityTask {
  const baseDir = options?.baseDir ?? process.cwd();
  const task = getTask(taskId, { baseDir });
  if (!task) throw new Error(`Tarefa não encontrada: ${taskId}`);

  const resolvedTarget =
    stepInput.target?.trim() ||
    resolveStepTarget(stepInput.engineId, task.target, task.secondaryUrl);
  const step = buildStep(
    stepInput.engineId,
    resolvedTarget,
    stepInput.reason?.trim() || "Etapa adicionada manualmente pelo operador.",
    task.steps.length + 1
  );
  task.steps.push(step);
  if (task.status === "completed") task.status = "queued";
  recomputeTaskMetrics(task);
  saveTask(task, baseDir);
  ensureRootAssetAndGraph(task, baseDir);
  return task;
}

export function approveTaskSteps(
  taskId: string,
  stepIds: string[] | "all" = "all",
  options?: TaskStoreOptions
): SecurityTask {
  const baseDir = options?.baseDir ?? process.cwd();
  const task = getTask(taskId, { baseDir });
  if (!task) throw new Error(`Tarefa não encontrada: ${taskId}`);

  const approveAll = stepIds === "all";
  const targetSet = Array.isArray(stepIds) ? new Set(stepIds) : null;

  for (const step of task.steps) {
    if (
      (step.status === "waiting_approval" || (step.riskLevel === "ACTIVE" && step.status === "pending")) &&
      (approveAll || targetSet?.has(step.id))
    ) {
      step.status = "approved";
    }
  }

  if (task.status === "waiting_approval") {
    const stillWaiting = task.steps.some((s) => s.status === "waiting_approval");
    if (!stillWaiting) task.status = "queued";
  }

  saveTask(task, baseDir);
  return task;
}

export function pauseTask(taskId: string, options?: TaskStoreOptions): SecurityTask {
  const baseDir = options?.baseDir ?? process.cwd();
  const task = getTask(taskId, { baseDir });
  if (!task) throw new Error(`Tarefa não encontrada: ${taskId}`);
  task.status = "paused";
  saveTask(task, baseDir);
  return task;
}

export function archiveTask(taskId: string, options?: TaskStoreOptions): SecurityTask {
  const baseDir = options?.baseDir ?? process.cwd();
  const task = getTask(taskId, { baseDir });
  if (!task) throw new Error(`Tarefa não encontrada: ${taskId}`);
  task.status = "archived";
  saveTask(task, baseDir);
  return task;
}

/**
 * Deterministic Rule-Based Planner: expands follow-up checks from discovered facts and assets.
 */
export function evaluatePlannerRules(
  task: SecurityTask,
  completedStep: TaskStep,
  outcome: NormalizedEngineOutcome,
  config: ObsidianConfig
): TaskStep[] {
  if (!task.autoExpand) return [];
  if (task.expandedStepsCount >= task.maxExpandedSteps) return [];

  const spawned: TaskStep[] = [];
  const hasQueued = (engineId: TaskEngineId, target: string) =>
    task.steps.some(
      (s) => s.engineId === engineId && s.target.toLowerCase() === target.toLowerCase()
    );

  const trySpawn = (engineId: TaskEngineId, target: string, reason: string) => {
    if (task.expandedStepsCount >= task.maxExpandedSteps) return;
    if (hasQueued(engineId, target)) return;

    const entry = CHIMERA_ENGINE_CATALOG[engineId];
    if (entry.targetKind !== "directory") {
      const scope = validateTargetScope(target, config);
      if (!scope.allowed) return;
    }

    const newStep = buildStep(engineId, target, reason, task.steps.length + 1, completedStep.id);
    task.steps.push(newStep);
    task.expandedStepsCount++;
    spawned.push(newStep);
  };

  const factsMap = new Map((outcome.facts ?? []).map((f) => [f.key, f.value]));
  const discoveredAssets = outcome.discoveredAssets ?? [];

  // Rule 1: PHP detected -> enqueue php CVE/EOL check
  const phpDetected =
    factsMap.get("phpDetected") === true ||
    discoveredAssets.some(
      (a) => a.type === "technology" && /php|wordpress|laravel|symfony/i.test(a.value)
    );
  if (phpDetected && CHIMERA_ENGINE_CATALOG[completedStep.engineId].targetKind === "url") {
    trySpawn(
      "php",
      completedStep.target,
      "[Planner Rule] PHP detectado na stack -> verificar CVE-2024-4577 e EOL."
    );
  }

  // Rule 2: Origin IP exposed -> enqueue critical ports check on first IP
  const exposedIps = discoveredAssets.filter((a) => a.type === "ip");
  if (completedStep.engineId === "origin" && exposedIps.length > 0) {
    trySpawn(
      "ports",
      exposedIps[0].value,
      `[Planner Rule] IP de origem candidato (${exposedIps[0].value}) -> verificar portas críticas.`
    );
  }

  // Rule 3: Edge weakness (missing CSP or weak CORS/cookies) -> enqueue methods & redirects
  if (
    completedStep.engineId === "audit" &&
    (factsMap.get("missingCsp") === true || factsMap.get("weakCors") === true)
  ) {
    trySpawn(
      "methods",
      completedStep.target,
      "[Planner Rule] Fragilidade de borda detectada -> testar métodos HTTP perigosos."
    );
    trySpawn(
      "redirects",
      completedStep.target,
      "[Planner Rule] Fragilidade de borda detectada -> testar Open Redirect (CWE-601)."
    );
  }

  // Rule 4: Subdomains discovered (opt-in) -> enqueue ssl + audit on up to 2 in-scope subdomains
  if (completedStep.engineId === "subdomains" && task.expandSubdomains) {
    const subs = discoveredAssets.filter((a) => a.type === "subdomain").slice(0, 2);
    for (const sub of subs) {
      const subUrl = normalizeUrlTarget(sub.value);
      trySpawn("ssl", subUrl, `[Planner Rule] Subdomínio descoberto (${sub.value}) -> checar TLS.`);
      trySpawn("audit", subUrl, `[Planner Rule] Subdomínio descoberto (${sub.value}) -> auditar borda.`);
    }
  }

  // Rule 5: High/Critical findings in repo trust/secrets -> ensure code & infra checks
  if (
    (completedStep.engineId === "trust" || completedStep.engineId === "scan-dir") &&
    outcome.findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
  ) {
    trySpawn(
      "code",
      completedStep.target,
      "[Planner Rule] Achado crítico em repositório -> expandir para SAST poliglota."
    );
    trySpawn(
      "infra",
      completedStep.target,
      "[Planner Rule] Achado crítico em repositório -> expandir para auditoria IaC."
    );
  }

  return spawned;
}

/**
 * Built-in deterministic adapters mapping each TaskEngineId to ChimeraGuard's existing analyzers.
 */
export function getDefaultEngineExecutors(): TaskEngineExecutorMap {
  return {
    audit: async (target) => {
      const report = await auditUniversalEndpoint(target);
      const findings: NormalizedEngineOutcome["findings"] = [];
      const h = report.securityHeaders;
      if (!h.csp.present) {
        findings.push({
          severity: "HIGH",
          category: "EDGE_HEADER",
          title: "Content-Security-Policy (CSP) ausente",
          evidence: `HTTP ${report.httpStatus} sem cabeçalho Content-Security-Policy.`,
          remediation: "Configurar CSP restritivo bloqueando scripts inline e origens não confiáveis.",
          cwe: "CWE-693",
        });
      }
      if (!h.hsts.present) {
        findings.push({
          severity: "MEDIUM",
          category: "EDGE_HEADER",
          title: "Strict-Transport-Security (HSTS) ausente",
          evidence: "Cabeçalho Strict-Transport-Security não retornado.",
          remediation: "Adicionar Strict-Transport-Security: max-age=31536000; includeSubDomains.",
          cwe: "CWE-319",
        });
      }
      if (!h.xFrameOptions.present) {
        findings.push({
          severity: "MEDIUM",
          category: "EDGE_HEADER",
          title: "X-Frame-Options ausente (Risco de Clickjacking)",
          evidence: "Cabeçalho X-Frame-Options não encontrado.",
          remediation: "Configurar X-Frame-Options: DENY ou CSP frame-ancestors 'none'.",
          cwe: "CWE-1021",
        });
      }
      const corsVulnerable =
        Boolean(report.burpInspection?.cors) &&
        report.burpInspection.cors.severity !== "PASSED" &&
        (report.burpInspection.cors.hasWildcardWithCredentials ||
          report.burpInspection.cors.hasInsecureOriginReflection);
      if (corsVulnerable) {
        findings.push({
          severity: "HIGH",
          category: "CORS",
          title: "Configuração CORS permissiva detectada",
          evidence: JSON.stringify(report.burpInspection.cors),
          remediation: "Restringir Access-Control-Allow-Origin para origens confiáveis explícitas.",
          cwe: "CWE-942",
        });
      }

      const discoveredAssets: NormalizedEngineOutcome["discoveredAssets"] = [];
      if (report.frameworkDetected && report.frameworkDetected !== "Unknown") {
        discoveredAssets.push({
          type: "technology",
          value: report.frameworkDetected,
          label: report.frameworkDetected,
          relation: "runs",
        });
      }
      if (report.serverDetected && report.serverDetected !== "Unknown") {
        discoveredAssets.push({
          type: "technology",
          value: report.serverDetected,
          label: report.serverDetected,
          relation: "runs",
        });
      }

      return {
        summary: `Edge audit HTTP ${report.httpStatus}: ${findings.length} achado(s), status ${report.overallStatus}.`,
        findings,
        discoveredAssets,
        facts: [
          { key: "missingCsp", value: !h.csp.present },
          { key: "weakCors", value: corsVulnerable },
          {
            key: "phpDetected",
            value: /php/i.test(`${report.serverDetected} ${report.frameworkDetected ?? ""}`),
          },
        ],
      };
    },

    ssl: async (target) => {
      const report = await analyzeSslTls(target);
      const findings = report.issues.map((issue) => ({
        severity: issue.severity,
        category: "TLS",
        title: issue.message,
        evidence: `Grade ${report.grade} | Protocol: ${report.protocol} | Expira em ${report.daysUntilExpiry} dias`,
        remediation: "Atualizar certificado TLS e desabilitar protocolos/cifras legados.",
        cwe: "CWE-295",
      }));
      return {
        summary: `SSL/TLS Grade ${report.grade} (${report.protocol}), ${findings.length} alerta(s).`,
        findings,
      };
    },

    tech: async (target) => {
      const report = await fingerprintTechStack(target);
      const discoveredAssets = report.detections.map((d) => ({
        type: "technology" as const,
        value: d.version ? `${d.name} ${d.version}` : d.name,
        label: d.version ? `${d.name} ${d.version}` : d.name,
        relation: "runs" as const,
        attributes: { category: d.category, confidence: d.confidence },
      }));
      const phpDetected = report.detections.some((d) => /php|wordpress|laravel|symfony/i.test(d.name));
      return {
        summary: `${report.totalDetected} tecnologia(s) identificada(s).`,
        findings: [],
        discoveredAssets,
        facts: [{ key: "phpDetected", value: phpDetected }],
      };
    },

    waf: async (target) => {
      const report = await detectWaf(target);
      return {
        summary: report.detected
          ? `WAF detectado: ${report.wafName} (${report.confidence}).`
          : "Nenhum WAF explícito detectado.",
        findings: report.detected
          ? []
          : [
              {
                severity: "LOW",
                category: "WAF",
                title: "Nenhum WAF detectado na borda",
                evidence: report.recommendation,
                remediation: "Considerar uso de WAF (Cloudflare, AWS WAF, ModSecurity) na borda.",
              },
            ],
      };
    },

    dns: async (target) => {
      const report = await auditDomainDnsSecurity(target);
      const findings: NormalizedEngineOutcome["findings"] = [];
      if (!report.spf.isCompliant) {
        findings.push({
          severity: "MEDIUM",
          category: "DNS_SPF",
          title: "Política SPF ausente ou permissiva",
          evidence: report.spf.verdict,
          remediation: "Configurar registro TXT SPF com '-all' (hardfail).",
        });
      }
      if (!report.dmarc.isEnforcing) {
        findings.push({
          severity: "HIGH",
          category: "DNS_DMARC",
          title: "DMARC não está em modo de bloqueio/quarentena",
          evidence: report.dmarc.verdict,
          remediation: "Configurar registro DMARC com p=reject ou p=quarantine.",
        });
      }
      return {
        summary: `DNS Score ${report.emailSecurityScore}/100 (${report.overallStatus}).`,
        findings,
      };
    },

    subdomains: async (target) => {
      const report = await discoverSubdomains(target);
      return {
        summary: `${report.totalFound} subdomínio(s) descoberto(s) via ${report.source}.`,
        findings: [],
        discoveredAssets: report.subdomains.slice(0, 25).map((sub) => ({
          type: "subdomain" as const,
          value: sub,
          label: sub,
          relation: "owns" as const,
        })),
      };
    },

    origin: async (target) => {
      const report = await analyzeOriginLeak(target);
      const findings: NormalizedEngineOutcome["findings"] = report.confirmedBypassIps.map((ip) => ({
        severity: "CRITICAL",
        category: "ORIGIN_LEAK",
        title: `IP real de origem exposto (${ip})`,
        evidence: report.summary,
        remediation: "Restringir firewall (UFW/Security Group) para aceitar HTTP/S apenas dos IPs da CDN/WAF.",
        cwe: "CWE-200",
      }));
      const discoveredAssets = report.candidateOriginIps.slice(0, 10).map((c) => ({
        type: "ip" as const,
        value: c.ip,
        label: `${c.ip} (${c.sourceVector})`,
        relation: "resolves_to" as const,
        attributes: { isCloudflare: c.isCloudflare, sourceVector: c.sourceVector },
      }));
      return {
        summary: `${report.overallStatus}: ${report.candidateOriginIps.length} IP(s) candidato(s).`,
        findings,
        discoveredAssets,
      };
    },

    vulns: async (target) => {
      const report = await analyzePhpAndWebVulnerabilities(target);
      const findings: NormalizedEngineOutcome["findings"] = [
        ...report.cveFindings.map((c) => ({
          severity: c.severity,
          category: "CVE",
          title: `${c.cveId}: ${c.title}`,
          evidence: `${c.component} ${c.detectedVersion} (patched: ${c.patchedVersion})`,
          remediation: c.remediation,
        })),
        ...report.exposureFindings.map((e) => ({
          severity: e.severity,
          category: e.category,
          title: e.title,
          evidence: `${e.pathOrHeader}: ${e.evidence}`,
          remediation: e.remediation,
        })),
      ];
      return {
        summary: `Exposições/CVEs: Grade ${report.securityGrade}, ${findings.length} achado(s).`,
        findings,
      };
    },

    php: async (target) => {
      const report = await analyzePhpAndWebVulnerabilities(target);
      const findings: NormalizedEngineOutcome["findings"] = report.cveFindings.map((c) => ({
        severity: c.severity,
        category: "PHP_CVE",
        title: `${c.cveId}: ${c.title}`,
        evidence: `${c.component} ${c.detectedVersion}`,
        remediation: c.remediation,
      }));
      return {
        summary: report.phpDetected
          ? `PHP ${report.phpVersion ?? "detectado"} (EOL: ${report.phpIsEol}): ${findings.length} CVE(s).`
          : "Runtime PHP não detectado.",
        findings,
      };
    },

    methods: async (target) => {
      const report = await analyzeHttpMethods(target);
      const findings = report.results
        .filter((r) => r.allowed && r.risky)
        .map((r) => ({
          severity: r.riskLevel,
          category: "HTTP_METHOD",
          title: `Método HTTP arriscado habilitado: ${r.method}`,
          evidence: `${r.method} retornou HTTP ${r.statusCode}: ${r.description}`,
          remediation: `Desabilitar o método ${r.method} no servidor web/proxy.`,
          cwe: "CWE-749",
        }));
      return {
        summary: `Métodos permitidos: ${report.allowedMethods.join(", ") || "nenhum"} (${findings.length} arriscado(s)).`,
        findings,
      };
    },

    redirects: async (target) => {
      const report = await detectOpenRedirects(target);
      const findings = report.results
        .filter((r) => r.isOpenRedirect)
        .map((r) => ({
          severity: r.riskLevel,
          category: "OPEN_REDIRECT",
          title: `Open Redirect via parâmetro '${r.parameter}'`,
          evidence: `Payload ${r.payload} redirecionou (HTTP ${r.statusCode}) para ${r.redirectedTo}`,
          remediation: "Validar URLs de redirecionamento contra allowlist estrita de domínios.",
          cwe: "CWE-601",
        }));
      return {
        summary: `${report.totalTested} parâmetro(s) testado(s), ${report.vulnerableCount} vulnerável(is).`,
        findings,
      };
    },

    ports: async (target) => {
      const report = await scanHostCriticalPorts(target);
      const findings = report.results
        .filter((r) => r.status === "OPEN")
        .map((r) => ({
          severity: r.riskLevel,
          category: "OPEN_PORT",
          title: `Porta crítica aberta: ${r.port}/${r.service}`,
          evidence: `${r.exposureRisk} (${r.responseTimeMs}ms)`,
          remediation: r.mitigation,
          cwe: "CWE-284",
        }));
      const discoveredAssets = report.results
        .filter((r) => r.status === "OPEN")
        .map((r) => ({
          type: "port" as const,
          value: `${target}:${r.port}`,
          label: `${r.port}/${r.service}`,
          relation: "exposes" as const,
        }));
      return {
        summary: `${report.openCount} porta(s) aberta(s) de ${report.totalScanned} verificadas.`,
        findings,
        discoveredAssets,
      };
    },

    trust: async (target) => {
      const report = auditRepoTrust(target);
      return {
        summary: `Repo Trust Verdict: ${report.verdict} (${report.findings.length} achado(s)).`,
        findings: report.findings.map((f) => ({
          severity: f.severity,
          category: f.category,
          title: f.title,
          evidence: `${f.filePath}: ${f.evidence}`,
          remediation: f.remediation,
        })),
      };
    },

    "scan-dir": async (target) => {
      const report = scanDirectoryForSecrets(target);
      return {
        summary: `${report.totalFilesScanned} arquivo(s) varrido(s), ${report.findings.length} segredo(s)/padrão(ões).`,
        findings: report.findings.map((f) => ({
          severity: f.severity,
          category: f.category,
          title: f.description,
          evidence: `${f.filePath}:${f.lineNumber} -> ${f.snippet}`,
          remediation: "Remover credencial do código-fonte e rotacionar a chave.",
          cwe: "CWE-798",
        })),
      };
    },

    code: async (target) => {
      const report = runPolyglotAudit(target);
      return {
        summary: `Polyglot SAST: ${report.filesScanned} arquivo(s), ${report.findings.length} achado(s).`,
        findings: report.findings.map((f) => ({
          severity: f.severity,
          category: f.ruleName || f.language.toUpperCase(),
          title: f.description,
          evidence: `${f.file}:${f.line} -> ${f.snippet}`,
          remediation: f.remediation,
          cwe: f.cwe,
        })),
      };
    },

    deps: async (target, ctx) => {
      const report = await auditProjectDependencies(target, { offline: ctx.offline });
      const vulnFindings = report.vulnerabilities.map((v) => ({
        severity: v.severity,
        category: "DEPENDENCY_CVE",
        title: `${v.id}: ${v.packageName}@${v.installedVersion}`,
        evidence: v.summary,
        remediation: v.fixedVersion
          ? `Atualizar ${v.packageName} para >= ${v.fixedVersion}`
          : "Avaliar atualização ou mitigação da dependência.",
      }));
      const supplyFindings = report.supplyChainFindings.map((f) => ({
        severity: f.severity,
        category: f.category,
        title: f.title,
        evidence: `${f.packageName ?? f.filePath}: ${f.evidence}`,
        remediation: f.remediation,
      }));
      const allFindings = [...vulnFindings, ...supplyFindings];
      return {
        summary: `Supply Chain: ${report.totalPackagesScanned} pacote(s), ${allFindings.length} achado(s).`,
        findings: allFindings,
      };
    },

    infra: async (target) => {
      const report = auditProjectInfra(target);
      return {
        summary: `IaC Audit: ${report.filesScanned} arquivo(s), ${report.findings.length} achado(s).`,
        findings: report.findings.map((f) => ({
          severity: f.severity,
          category: f.category,
          title: f.title,
          evidence: `${f.filePath}${f.lineNumber ? `:${f.lineNumber}` : ""} -> ${f.evidence}`,
          remediation: f.remediation,
        })),
      };
    },

    db: async (target) => {
      const report = auditDatabaseSecurity(target);
      return {
        summary: `DB & RLS Audit: ${report.sqlFilesScanned + report.ormFilesScanned} arquivo(s), ${report.findings.length} achado(s).`,
        findings: report.findings.map((f) => ({
          severity: f.severity,
          category: "DB_RLS",
          title: f.title,
          evidence: `${f.filePath}${f.lineNumber ? `:${f.lineNumber}` : ""} -> ${f.evidence}`,
          remediation: f.remediation,
          cwe: f.cwe,
        })),
      };
    },

    sbom: async (target) => {
      const bom = generateCycloneDxSbom(target);
      return {
        summary: `SBOM CycloneDX v1.5 gerado com ${bom.components.length} componente(s).`,
        findings: [],
        discoveredAssets: bom.components.slice(0, 20).map((c) => ({
          type: "package" as const,
          value: c.purl || `${c.name}@${c.version}`,
          label: `${c.name}@${c.version}`,
          relation: "depends_on" as const,
        })),
      };
    },

    squad: async (target, ctx) => {
      const report = await runUnifiedSquadAudit({
        targetDir: target,
        targetUrl: ctx.task.secondaryUrl,
        offline: ctx.offline,
        config: ctx.config,
      });
      return {
        summary: `Squad Grade ${report.securityGrade} (${report.overallStatus}): ${report.findings.length} achado(s), ${report.correlatedRisks.length} cadeia(s).`,
        findings: report.findings.map((f) => ({
          severity: f.severity,
          category: f.category,
          title: `[${f.agent}] ${f.title}`,
          evidence: `${f.fileOrTarget}${f.lineNumber ? `:${f.lineNumber}` : ""} -> ${f.evidence}`,
          remediation: f.remediation,
          cwe: f.cwe,
        })),
      };
    },

    "api-probe": async (target, ctx) => {
      const report = await runApiBoundaryProbe(target, {
        config: ctx.config,
        legalBasis: ctx.task.lgpdLegalBasis,
        authorizedConfirmed: true,
        enableAuditLog: false,
      });
      return {
        summary: `Red API Probe: ${report.exposedCount} exposto(s), ${report.blockedCount} bloqueado(s) (Defesa ${report.blueDefenseRatePercent}%).`,
        findings: report.findings
          .filter((f) => f.purpleVerdict === "EXPOSED")
          .map((f) => ({
            severity: f.severity,
            category: f.vector,
            title: f.title,
            evidence: f.evidence,
            remediation: f.remediation,
            cwe: f.cwe,
          })),
      };
    },

    "web-probe": async (target, ctx) => {
      const report = await runWebCanaryProbe(target, {
        config: ctx.config,
        legalBasis: ctx.task.lgpdLegalBasis,
        authorizedConfirmed: true,
        enableAuditLog: false,
      });
      return {
        summary: `Red Web Canary: ${report.exposedCount} exposto(s), ${report.blockedCount} bloqueado(s) (Defesa ${report.blueDefenseRatePercent}%).`,
        findings: report.findings
          .filter((f) => f.purpleVerdict === "EXPOSED")
          .map((f) => ({
            severity: f.severity,
            category: f.vector,
            title: f.title,
            evidence: f.evidence,
            remediation: f.remediation,
            cwe: f.cwe,
          })),
      };
    },

    "rate-probe": async (target, ctx) => {
      const report = await runRateLimitResilienceProbe(target, {
        config: ctx.config,
        legalBasis: ctx.task.lgpdLegalBasis,
        authorizedConfirmed: true,
        enableAuditLog: false,
      });
      return {
        summary: `Red Rate-Limit Probe: ${report.exposedCount} exposto(s), ${report.blockedCount} bloqueado(s).`,
        findings: report.findings
          .filter((f) => f.purpleVerdict === "EXPOSED")
          .map((f) => ({
            severity: f.severity,
            category: f.vector,
            title: f.title,
            evidence: f.evidence,
            remediation: f.remediation,
            cwe: f.cwe,
          })),
      };
    },
  };
}

function recordOcsfStepEvent(
  task: SecurityTask,
  step: TaskStep,
  statusId: 1 | 2,
  severityId: 1 | 2 | 3 | 4 | 5,
  message: string,
  baseDir: string
): string | undefined {
  try {
    const ev = appendOcsfAuditEvent(
      {
        activity_id: 1,
        activity_name: `Task Step: ${step.engineId}`,
        class_uid: 2004,
        class_name: "Detection Finding",
        severity_id: severityId,
        status_id: statusId,
        message,
        actor: { app_name: "chimeraguard-task-engine" },
        resources: [{ name: step.target, type: CHIMERA_ENGINE_CATALOG[step.engineId].targetKind, uid: task.id }],
        metadata: { taskId: task.id, stepId: step.id, engineId: step.engineId },
      },
      { baseDir }
    );
    return ev.entry_hash;
  } catch {
    return undefined;
  }
}

/**
 * Executes a task deterministically through its planned and rule-expanded steps.
 * Pauses in `waiting_approval` before any `ACTIVE` step unless approved or `autoApproveActive: true`.
 */
export async function runTask(taskId: string, options?: RunTaskOptions): Promise<SecurityTask> {
  const baseDir = options?.baseDir ?? process.cwd();
  const config = options?.config ?? loadObsidianConfig();
  const task = getTask(taskId, { baseDir });
  if (!task) throw new Error(`Tarefa não encontrada: ${taskId}`);

  const executors: TaskEngineExecutorMap = {
    ...getDefaultEngineExecutors(),
    ...(options?.engineExecutors ?? {}),
  };

  const emit = (
    type: TaskProgressEvent["type"],
    message: string,
    step?: TaskStep
  ) => {
    options?.onEvent?.({
      type,
      taskId: task.id,
      status: task.status,
      ...(step ? { stepId: step.id, engineId: step.engineId } : {}),
      message,
      progress: task.progress,
      timestamp: new Date().toISOString(),
    });
  };

  task.status = "running";
  saveTask(task, baseDir);
  emit("task_started", `Iniciando tarefa '${task.name}' (${task.steps.length} etapas).`);

  const { assetGraph, rootAssetId, expGraph } = ensureRootAssetAndGraph(task, baseDir);
  const goalNodeId = `goal-${task.id}`;
  upsertExplorationNode(expGraph, {
    id: goalNodeId,
    type: "goal",
    label: task.goal,
    status: "running",
  });

  for (let i = 0; i < task.steps.length; i++) {
    const step = task.steps[i];
    if (step.status !== "pending" && step.status !== "approved" && step.status !== "waiting_approval") {
      continue;
    }

    // Human-in-the-loop gate for ACTIVE steps
    if (
      step.riskLevel === "ACTIVE" &&
      task.requireApprovalForActive &&
      step.status !== "approved" &&
      options?.autoApproveActive !== true
    ) {
      step.status = "waiting_approval";
      task.status = "waiting_approval";
      upsertExplorationNode(expGraph, {
        id: `chk-${step.id}`,
        type: "check",
        label: `${CHIMERA_ENGINE_CATALOG[step.engineId].name} (${step.target})`,
        status: "waiting_approval",
        engineId: step.engineId,
      });
      recomputeTaskMetrics(task);
      saveTask(task, baseDir);
      saveExplorationGraph(expGraph, baseDir);
      emit(
        "approval_required",
        `Aprovação humana necessária para etapa ATIVA '${step.engineId}' em ${step.target}.`,
        step
      );
      return task;
    }

    // ScopeGuard check before running external engines
    const entry = CHIMERA_ENGINE_CATALOG[step.engineId];
    if (entry.targetKind !== "directory") {
      const scope = validateTargetScope(step.target, config);
      if (!scope.allowed) {
        step.status = "blocked";
        step.error = scope.reason ?? "Bloqueado pelo ScopeGuard.";
        step.summary = `Bloqueado pelo ScopeGuard: ${step.error}`;
        upsertExplorationNode(expGraph, {
          id: `chk-${step.id}`,
          type: "check",
          label: `${entry.name} (${step.target})`,
          status: "failed",
          engineId: step.engineId,
        });
        recomputeTaskMetrics(task);
        saveTask(task, baseDir);
        saveExplorationGraph(expGraph, baseDir);
        continue;
      }
    }

    const executor = executors[step.engineId];
    if (!executor) {
      step.status = "skipped";
      step.summary = `Executor indisponível para '${step.engineId}'.`;
      recomputeTaskMetrics(task);
      saveTask(task, baseDir);
      continue;
    }

    const startedAt = new Date().toISOString();
    const startMs = Date.now();
    step.status = "running";
    step.startedAt = startedAt;
    saveTask(task, baseDir);
    emit("step_started", `Executando ${entry.name} em ${step.target}...`, step);

    try {
      const outcome = await executor(step.target, {
        task,
        step,
        config,
        offline: options?.offline,
      });
      const durationMs = Math.max(0, Date.now() - startMs);
      step.status = "completed";
      step.completedAt = new Date().toISOString();
      step.durationMs = durationMs;
      step.summary = outcome.summary;
      step.findingsCount = outcome.findings.length;

      const commandEquivalent = buildCommandEquivalent(step.engineId, step.target);
      task.commandTranscript.push({
        stepId: step.id,
        engineId: step.engineId,
        commandEquivalent,
        target: step.target,
        startedAt,
        durationMs,
        status: step.status,
        summary: outcome.summary,
        findingsCount: outcome.findings.length,
      });

      const hasCriticalOrHigh = outcome.findings.some(
        (f) => f.severity === "CRITICAL" || f.severity === "HIGH"
      );
      const ocsfHash =
        options?.enableAuditLog === false
          ? undefined
          : recordOcsfStepEvent(
              task,
              step,
              1,
              hasCriticalOrHigh ? 4 : outcome.findings.length > 0 ? 3 : 1,
              `${entry.name} em ${step.target}: ${outcome.summary}`,
              baseDir
            );

      const checkNodeId = `chk-${step.id}`;
      upsertExplorationNode(expGraph, {
        id: checkNodeId,
        type: "check",
        label: `${entry.name} (${step.target})`,
        status: hasCriticalOrHigh ? "failed" : outcome.findings.length > 0 ? "warning" : "passed",
        engineId: step.engineId,
      });

      // Record findings with SHA-256 receipts (LGPD PII scrubbed)
      for (const f of outcome.findings) {
        const cleanEvidence = scrubPiiFromText(f.evidence).sanitizedText;
        const findingId = computeFindingId(step.engineId, step.target, f.category, f.title);
        const existingIdx = task.findings.findIndex((x) => x.id === findingId);
        const receipt: TaskFindingReceipt = {
          commandEquivalent,
          recordedAt: step.completedAt,
          evidenceSha256: computeEvidenceSha256({
            findingId,
            engineId: step.engineId,
            target: step.target,
            evidence: cleanEvidence,
          }),
          ...(ocsfHash ? { ocsfEntryHash: ocsfHash } : {}),
        };

        if (existingIdx >= 0) {
          task.findings[existingIdx] = {
            ...task.findings[existingIdx],
            stepId: step.id,
            severity: f.severity,
            evidence: cleanEvidence,
            remediation: f.remediation,
            receipt,
          };
        } else {
          task.findings.push({
            id: findingId,
            stepId: step.id,
            engineId: step.engineId,
            target: step.target,
            severity: f.severity,
            category: f.category,
            title: f.title,
            evidence: cleanEvidence,
            remediation: f.remediation,
            ...(f.cwe ? { cwe: f.cwe } : {}),
            receipt,
            verificationStatus: "OPEN",
            retestHistory: [],
          });
        }

        const findingNodeId = `fnd-${findingId}`;
        upsertExplorationNode(expGraph, {
          id: findingNodeId,
          type: "finding",
          label: `[${f.severity}] ${f.title}`,
          status: f.severity === "CRITICAL" || f.severity === "HIGH" ? "failed" : "warning",
          engineId: step.engineId,
          metadata: { findingId, evidenceSha256: receipt.evidenceSha256 },
        });
        addExplorationEdge(expGraph, {
          fromId: checkNodeId,
          toId: findingNodeId,
          relation: "proves",
        });
        addGraphAnchor(expGraph, {
          explorationNodeId: findingNodeId,
          assetNodeId: rootAssetId,
          relation: "impacts",
        });
      }

      // Record discovered assets in Shared Asset Graph & anchor them
      for (const da of outcome.discoveredAssets ?? []) {
        const assetNode = upsertAssetNode(assetGraph, {
          type: da.type,
          value: da.value,
          label: da.label,
          parentId: rootAssetId,
          attributes: da.attributes,
          taskId: task.id,
        });
        upsertAssetEdge(assetGraph, rootAssetId, assetNode.id, da.relation ?? "exposes");
        addGraphAnchor(expGraph, {
          explorationNodeId: checkNodeId,
          assetNodeId: assetNode.id,
          relation: "discovers",
        });
      }

      // Record facts
      for (const fact of outcome.facts ?? []) {
        task.facts[fact.key] = fact.value;
      }

      // Deterministic Rule-Based Planner expansion
      const spawned = evaluatePlannerRules(task, step, outcome, config);
      for (const sp of spawned) {
        const spCheckId = `chk-${sp.id}`;
        upsertExplorationNode(expGraph, {
          id: spCheckId,
          type: "check",
          label: `${CHIMERA_ENGINE_CATALOG[sp.engineId].name} (${sp.target})`,
          status: "pending",
          engineId: sp.engineId,
        });
        addExplorationEdge(expGraph, {
          fromId: checkNodeId,
          toId: spCheckId,
          relation: "spawns",
        });
        addGraphAnchor(expGraph, {
          explorationNodeId: spCheckId,
          assetNodeId: rootAssetId,
          relation: "targets",
        });
        emit("step_spawned", `Planner determinístico adicionou '${sp.engineId}' em ${sp.target}.`, sp);
      }

      recomputeTaskMetrics(task);
      saveAssetGraph(assetGraph, baseDir);
      saveExplorationGraph(expGraph, baseDir);
      saveTask(task, baseDir);
      emit("step_completed", `${entry.name}: ${outcome.summary}`, step);
    } catch (err) {
      step.status = "failed";
      step.completedAt = new Date().toISOString();
      step.durationMs = Math.max(0, Date.now() - startMs);
      step.error = err instanceof Error ? err.message : String(err);
      step.summary = `Falha na execução: ${step.error}`;
      upsertExplorationNode(expGraph, {
        id: `chk-${step.id}`,
        type: "check",
        label: `${entry.name} (${step.target})`,
        status: "failed",
        engineId: step.engineId,
      });
      recomputeTaskMetrics(task);
      saveExplorationGraph(expGraph, baseDir);
      saveTask(task, baseDir);
    }
  }

  task.status = "completed";
  task.completedAt = new Date().toISOString();
  upsertExplorationNode(expGraph, {
    id: goalNodeId,
    type: "goal",
    label: task.goal,
    status: task.findings.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
      ? "warning"
      : "passed",
  });
  recomputeTaskMetrics(task);
  if (
    task.category === "red-team" ||
    task.category === "purple-exercise" ||
    task.findings.length > 0
  ) {
    task.purpleScorecard = buildPurpleTeamScorecard({
      target: task.target,
      taskFindings: task.findings,
    });
  }
  saveExplorationGraph(expGraph, baseDir);
  saveTask(task, baseDir);
  emit("task_completed", `Tarefa '${task.name}' concluída (Grade ${task.securityGrade}).`);

  return task;
}

/**
 * Retests open (or specified) findings in a task to verify remediation (`FIXED`, `STILL_OPEN`, `REGRESSED`).
 */
export async function retestTask(
  taskId: string,
  options?: RetestTaskOptions
): Promise<{ task: SecurityTask; report: RetestReport }> {
  const baseDir = options?.baseDir ?? process.cwd();
  const config = options?.config ?? loadObsidianConfig();
  const task = getTask(taskId, { baseDir });
  if (!task) throw new Error(`Tarefa não encontrada: ${taskId}`);

  const executors: TaskEngineExecutorMap = {
    ...getDefaultEngineExecutors(),
    ...(options?.engineExecutors ?? {}),
  };

  const targetFilter = options?.findingIds?.length ? new Set(options.findingIds) : null;
  const candidateFindings = task.findings.filter((f) =>
    targetFilter ? targetFilter.has(f.id) : f.verificationStatus !== "FIXED"
  );

  const uniqueRuns = new Map<string, { engineId: TaskEngineId; target: string }>();
  for (const f of candidateFindings) {
    uniqueRuns.set(`${f.engineId}|${f.target}`, { engineId: f.engineId, target: f.target });
  }

  const retestedAt = new Date().toISOString();
  const newlyFoundIds = new Set<string>();
  const enginesReRun: Array<{ engineId: TaskEngineId; target: string }> = [];

  for (const run of uniqueRuns.values()) {
    const entry = CHIMERA_ENGINE_CATALOG[run.engineId];
    if (entry.targetKind !== "directory") {
      const scope = validateTargetScope(run.target, config);
      if (!scope.allowed) continue;
    }
    const exec = executors[run.engineId];
    if (!exec) continue;

    enginesReRun.push(run);
    const dummyStep: TaskStep = buildStep(run.engineId, run.target, "Retest", 0);
    const outcome = await exec(run.target, {
      task,
      step: dummyStep,
      config,
      offline: options?.offline,
    });

    for (const f of outcome.findings) {
      newlyFoundIds.add(computeFindingId(run.engineId, run.target, f.category, f.title));
    }
  }

  const expGraph = loadExplorationGraph(task.id, baseDir) ?? createExplorationGraph(task.id, task.goal);
  const retestNodeId = `retest-${Date.now().toString(36)}`;
  upsertExplorationNode(expGraph, {
    id: retestNodeId,
    type: "retest",
    label: `Retest (${enginesReRun.length} engine(s))`,
    status: "passed",
  });

  let fixedCount = 0;
  let stillOpenCount = 0;
  let regressedCount = 0;
  const details: RetestReport["details"] = [];

  for (const f of candidateFindings) {
    const wasExecuted = enginesReRun.some(
      (r) => r.engineId === f.engineId && r.target === f.target
    );
    if (!wasExecuted) continue;

    const stillPresent = newlyFoundIds.has(f.id);
    const prev = f.verificationStatus;
    let next: "FIXED" | "STILL_OPEN" | "REGRESSED";

    if (!stillPresent) {
      next = "FIXED";
      fixedCount++;
    } else if (prev === "FIXED") {
      next = "REGRESSED";
      regressedCount++;
    } else {
      next = "STILL_OPEN";
      stillOpenCount++;
    }

    f.verificationStatus = next;
    f.retestHistory.push({
      retestedAt,
      previousStatus: prev,
      newStatus: next,
      summary:
        next === "FIXED"
          ? "Achado não reproduzido no reteste (corrigido)."
          : "Achado continua presente após reteste.",
    });

    addExplorationEdge(expGraph, {
      fromId: retestNodeId,
      toId: `fnd-${f.id}`,
      relation: "verifies",
    });

    details.push({
      findingId: f.id,
      title: f.title,
      previousStatus: prev,
      newStatus: next,
    });
  }

  if (options?.enableAuditLog !== false) {
    try {
      appendOcsfAuditEvent(
        {
          activity_id: 2,
          activity_name: "Task Retest",
          class_uid: 2004,
          class_name: "Detection Finding",
          severity_id: stillOpenCount > 0 || regressedCount > 0 ? 3 : 1,
          status_id: 1,
          message: `Retest da tarefa '${task.id}': ${fixedCount} corrigido(s), ${stillOpenCount} aberto(s).`,
          actor: { app_name: "chimeraguard-task-engine" },
          resources: [{ name: task.target, type: "Task", uid: task.id }],
        },
        { baseDir }
      );
    } catch {
      // Non-fatal
    }
  }

  recomputeTaskMetrics(task);
  if (
    task.category === "red-team" ||
    task.category === "purple-exercise" ||
    task.findings.length > 0
  ) {
    task.purpleScorecard = buildPurpleTeamScorecard({
      target: task.target,
      taskFindings: task.findings,
    });
  }
  saveExplorationGraph(expGraph, baseDir);
  saveTask(task, baseDir);

  const report: RetestReport = {
    taskId: task.id,
    retestedAt,
    enginesReRun,
    fixedCount,
    stillOpenCount,
    regressedCount,
    details,
  };

  options?.onEvent?.({
    type: "task_retested",
    taskId: task.id,
    status: task.status,
    message: `Retest concluído: ${fixedCount} FIXED, ${stillOpenCount} STILL_OPEN.`,
    progress: task.progress,
    timestamp: retestedAt,
  });

  return { task, report };
}

export function getTaskPurpleScorecard(
  taskId: string,
  options?: TaskStoreOptions
): PurpleTeamScorecard {
  const task = getTask(taskId, options);
  if (!task) throw new Error(`Tarefa não encontrada: ${taskId}`);
  return (
    task.purpleScorecard ??
    buildPurpleTeamScorecard({
      target: task.target,
      taskFindings: task.findings,
    })
  );
}

export function getWorkspaceOverview(options?: TaskStoreOptions): WorkspaceOverview {
  const baseDir = options?.baseDir ?? process.cwd();
  const tasks = listTasks({ baseDir, includeArchived: true });
  const assetGraph = loadAssetGraph(baseDir);
  const expGraphs = listExplorationGraphs(baseDir);
  const coverage = computeCoverageMatrix(assetGraph, expGraphs);

  let openFindings = 0;
  let fixedFindings = 0;
  for (const t of tasks) {
    for (const f of t.findings) {
      if (f.verificationStatus === "FIXED") fixedFindings++;
      else openFindings++;
    }
  }

  return {
    tasks,
    stats: {
      totalTasks: tasks.length,
      activeTasks: tasks.filter((t) => t.status === "running" || t.status === "queued").length,
      waitingApprovalTasks: tasks.filter((t) => t.status === "waiting_approval").length,
      completedTasks: tasks.filter((t) => t.status === "completed").length,
      totalAssets: assetGraph.nodes.length,
      overallCoveragePercent: coverage.overallCoveragePercent,
      openFindings,
      fixedFindings,
    },
    assetGraph,
    coverage,
    engineCatalog: Object.values(CHIMERA_ENGINE_CATALOG),
    playbooks: TASK_PLAYBOOKS,
  };
}
