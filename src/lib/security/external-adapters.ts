/**
 * Hybrid External Security Tool Adapters (`semgrep`, `trivy`, `gitleaks`, `nuclei`)
 * Executa binários de segurança opcionais via execFile (sem shell), normaliza achados
 * no formato unificado do ChimeraGuard e aplica Scope Guard em alvos externos.
 */

import { execFile } from "node:child_process";
import path from "node:path";
import { loadObsidianConfig, type ObsidianConfig } from "../config/obsidian-config.ts";
import { getOsInstallHint, resolveExecutable } from "./platform-runtime.ts";
import { validateTargetScope } from "./scope-guard.ts";
import type { UnifiedSecurityFinding } from "./squad-orchestrator.ts";

export type ExternalToolName = "semgrep" | "trivy" | "gitleaks" | "nuclei";

export interface ExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  notFound?: boolean;
}

export type ExternalExecFn = (
  cmd: string,
  args: string[],
  options: { cwd: string; timeoutMs: number }
) => Promise<ExecResult>;

export interface ExternalToolStatus {
  tool: ExternalToolName;
  available: boolean;
  version: string | null;
  description: string;
  installHint: string;
}

export interface AdapterRunSummary {
  tool: ExternalToolName;
  status:
    | "PASSED"
    | "WARNING"
    | "FAILED"
    | "NOT_INSTALLED"
    | "SKIPPED"
    | "BLOCKED"
    | "ERROR";
  version: string | null;
  findingsCount: number;
  durationMs: number;
  summary: string;
}

export interface ExternalAdaptersReport {
  directory: string;
  targetUrl: string | null;
  toolsChecked: ExternalToolStatus[];
  summaries: AdapterRunSummary[];
  findings: UnifiedSecurityFinding[];
  durationMs: number;
}

const TOOL_METADATA: Record<
  ExternalToolName,
  { versionArgs: string[]; description: string; installHint: string }
> = {
  semgrep: {
    versionArgs: ["--version"],
    description: "SAST baseado em AST para dezenas de linguagens",
    installHint: "pip install semgrep (ou brew install semgrep)",
  },
  trivy: {
    versionArgs: ["--version"],
    description: "Scanner de vulnerabilidades, IaC e containers (Aqua Security)",
    installHint: "winget install AquaSecurity.Trivy (ou brew install trivy)",
  },
  gitleaks: {
    versionArgs: ["version"],
    description: "Detector de segredos e histórico Git",
    installHint: "winget install Gitleaks.Gitleaks (ou brew install gitleaks)",
  },
  nuclei: {
    versionArgs: ["-version"],
    description: "Scanner DAST baseado em templates YAML (ProjectDiscovery)",
    installHint: "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
  },
};

function defaultExecFile(
  cmd: string,
  args: string[],
  options: { cwd: string; timeoutMs: number }
): Promise<ExecResult> {
  return new Promise((resolve) => {
    const resolved = resolveExecutable(cmd);
    let execBin = resolved.found && resolved.resolvedPath ? resolved.resolvedPath : cmd;
    let execArgs = args;

    if (process.platform === "win32" && resolved.found && resolved.isWindowsBatchShim && resolved.resolvedPath) {
      const unsafeArg = args.some((a) => /[&|<>^%\r\n]/.test(a));
      if (unsafeArg) {
        resolve({
          stdout: "",
          stderr: "Argumento contém metacaractere não permitido para batch shim no Windows.",
          exitCode: 1,
        });
        return;
      }
      execBin = process.env.ComSpec || "cmd.exe";
      execArgs = ["/d", "/s", "/c", resolved.resolvedPath, ...args];
    }

    execFile(
      execBin,
      execArgs,
      {
        cwd: options.cwd,
        timeout: options.timeoutMs,
        maxBuffer: 10 * 1024 * 1024,
        windowsHide: true,
        shell: false,
      },
      (error, stdout, stderr) => {
        if (error) {
          const errCode = (error as NodeJS.ErrnoException).code;
          if (errCode === "ENOENT") {
            resolve({
              stdout: "",
              stderr: stderr || "",
              exitCode: 127,
              notFound: true,
            });
            return;
          }
          const numericExit =
            typeof (error as { code?: unknown }).code === "number"
              ? ((error as { code: number }).code)
              : 1;
          resolve({
            stdout: stdout || "",
            stderr: stderr || error.message,
            exitCode: numericExit,
          });
          return;
        }
        resolve({
          stdout: stdout || "",
          stderr: stderr || "",
          exitCode: 0,
        });
      }
    );
  });
}

function redactSecretValue(secret?: string): string {
  if (!secret || secret.length <= 8) return "********";
  return `${secret.slice(0, 4)}...${secret.slice(-4)}`;
}

function normalizeSeverity(
  raw: unknown
): UnifiedSecurityFinding["severity"] {
  const s = typeof raw === "string" ? raw.toUpperCase() : "";
  if (s === "CRITICAL") return "CRITICAL";
  if (s === "HIGH" || s === "ERROR") return "HIGH";
  if (s === "MEDIUM" || s === "WARNING" || s === "MODERATE") return "MEDIUM";
  if (s === "LOW") return "LOW";
  return "INFO";
}

// ============================================================================
// PARSERS PUROS NORMALIZADOS
// ============================================================================

/**
 * Converte saída JSON do Semgrep em UnifiedSecurityFinding[].
 */
export function parseSemgrepJson(
  stdout: string,
  targetDir: string = process.cwd()
): UnifiedSecurityFinding[] {
  if (!stdout.trim()) return [];
  let parsed: { results?: Array<Record<string, unknown>> };
  try {
    parsed = JSON.parse(stdout) as { results?: Array<Record<string, unknown>> };
  } catch {
    return [];
  }

  const absDir = path.resolve(targetDir);
  const findings: UnifiedSecurityFinding[] = [];

  for (const item of parsed.results || []) {
    const checkId = typeof item.check_id === "string" ? item.check_id : "SEMGREP-RULE";
    const rawPath = typeof item.path === "string" ? item.path : ".";
    const relPath = path.isAbsolute(rawPath)
      ? path.relative(absDir, rawPath).replace(/\\/g, "/")
      : rawPath.replace(/\\/g, "/");
    const start = (item.start as { line?: number } | undefined)?.line;
    const extra = (item.extra as Record<string, unknown> | undefined) || {};
    const metadata = (extra.metadata as Record<string, unknown> | undefined) || {};
    const rawSev =
      metadata.impact === "HIGH" && extra.severity === "ERROR"
        ? "CRITICAL"
        : extra.severity;

    const cweList = Array.isArray(metadata.cwe)
      ? metadata.cwe
      : typeof metadata.cwe === "string"
        ? [metadata.cwe]
        : [];
    const cwe = typeof cweList[0] === "string" ? cweList[0].split(":")[0] : undefined;

    findings.push({
      id: checkId,
      agent: "code",
      category: "SEMGREP_SAST",
      severity: normalizeSeverity(rawSev),
      title: typeof extra.message === "string" ? extra.message.slice(0, 140) : checkId,
      fileOrTarget: relPath,
      lineNumber: typeof start === "number" ? start : 1,
      cwe,
      evidence:
        typeof extra.lines === "string"
          ? extra.lines.trim().slice(0, 120)
          : checkId,
      remediation:
        typeof metadata.fix === "string"
          ? metadata.fix
          : "Revise o padrão apontado pelo Semgrep e aplique sanitização/validação.",
    });
  }

  return findings;
}

/**
 * Converte saída JSON do Trivy (fs) em UnifiedSecurityFinding[].
 */
export function parseTrivyJson(stdout: string): UnifiedSecurityFinding[] {
  if (!stdout.trim()) return [];
  let parsed: { Results?: Array<Record<string, unknown>> };
  try {
    parsed = JSON.parse(stdout) as { Results?: Array<Record<string, unknown>> };
  } catch {
    return [];
  }

  const findings: UnifiedSecurityFinding[] = [];

  for (const res of parsed.Results || []) {
    const target = typeof res.Target === "string" ? res.Target.replace(/\\/g, "/") : ".";

    const vulns = Array.isArray(res.Vulnerabilities) ? res.Vulnerabilities : [];
    for (const v of vulns) {
      if (!v || typeof v !== "object") continue;
      const row = v as Record<string, unknown>;
      const id = typeof row.VulnerabilityID === "string" ? row.VulnerabilityID : "TRIVY-CVE";
      const pkgName = typeof row.PkgName === "string" ? row.PkgName : "package";
      const installed = typeof row.InstalledVersion === "string" ? row.InstalledVersion : "";
      const fixed = typeof row.FixedVersion === "string" ? row.FixedVersion : "";

      findings.push({
        id,
        agent: "deps",
        category: "TRIVY_CVE",
        severity: normalizeSeverity(row.Severity),
        title: `${pkgName}@${installed}: ${typeof row.Title === "string" ? row.Title : id}`,
        fileOrTarget: target,
        cwe: id,
        evidence: `Trivy detectou ${id} em ${pkgName}@${installed}`,
        remediation: fixed
          ? `Atualizar '${pkgName}' para >= ${fixed}.`
          : "Avalie mitigação ou substituição do pacote.",
      });
    }

    const misconfigs = Array.isArray(res.Misconfigurations) ? res.Misconfigurations : [];
    for (const m of misconfigs) {
      if (!m || typeof m !== "object") continue;
      const row = m as Record<string, unknown>;
      const cause = (row.CauseMetadata as { StartLine?: number } | undefined) || {};
      findings.push({
        id: typeof row.ID === "string" ? row.ID : "TRIVY-MISCONFIG",
        agent: "infra",
        category: "TRIVY_MISCONFIG",
        severity: normalizeSeverity(row.Severity),
        title: typeof row.Title === "string" ? row.Title : "Misconfiguração IaC",
        fileOrTarget: target,
        lineNumber: typeof cause.StartLine === "number" ? cause.StartLine : 1,
        evidence: typeof row.Message === "string" ? row.Message.slice(0, 120) : target,
        remediation:
          typeof row.Resolution === "string"
            ? row.Resolution
            : "Corrija a configuração IaC conforme recomendação do Trivy.",
      });
    }

    const secrets = Array.isArray(res.Secrets) ? res.Secrets : [];
    for (const s of secrets) {
      if (!s || typeof s !== "object") continue;
      const row = s as Record<string, unknown>;
      findings.push({
        id: typeof row.RuleID === "string" ? row.RuleID : "TRIVY-SECRET",
        agent: "secrets",
        category: "TRIVY_SECRET",
        severity: normalizeSeverity(row.Severity || "CRITICAL"),
        title: typeof row.Title === "string" ? row.Title : "Segredo detectado pelo Trivy",
        fileOrTarget: target,
        lineNumber: typeof row.StartLine === "number" ? row.StartLine : 1,
        cwe: "CWE-798",
        evidence: `Secret redacted: ${redactSecretValue(typeof row.Match === "string" ? row.Match : undefined)}`,
        remediation: "Remova a credencial do arquivo e rotacione o segredo imediatamente.",
      });
    }
  }

  return findings;
}

/**
 * Converte saída JSON do Gitleaks em UnifiedSecurityFinding[] com redação obrigatória de segredos.
 */
export function parseGitleaksJson(stdout: string): UnifiedSecurityFinding[] {
  if (!stdout.trim()) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }

  if (!Array.isArray(parsed)) return [];
  const findings: UnifiedSecurityFinding[] = [];

  for (const item of parsed) {
    if (!item || typeof item !== "object") continue;
    const row = item as Record<string, unknown>;
    const ruleId = typeof row.RuleID === "string" ? row.RuleID : "GITLEAKS-SECRET";
    const desc = typeof row.Description === "string" ? row.Description : ruleId;
    const file = typeof row.File === "string" ? row.File.replace(/\\/g, "/") : ".";
    const line = typeof row.StartLine === "number" ? row.StartLine : 1;
    const rawSecret =
      typeof row.Secret === "string"
        ? row.Secret
        : typeof row.Match === "string"
          ? row.Match
          : "";

    findings.push({
      id: ruleId,
      agent: "secrets",
      category: "GITLEAKS",
      severity: "CRITICAL",
      title: desc,
      fileOrTarget: file,
      lineNumber: line,
      cwe: "CWE-798",
      evidence: `Redacted match: ${redactSecretValue(rawSecret)}`,
      remediation: "Remova o segredo do repositório/histórico Git e rotacione a credencial.",
    });
  }

  return findings;
}

/**
 * Converte saída JSONL do Nuclei em UnifiedSecurityFinding[].
 */
export function parseNucleiJsonl(stdout: string): UnifiedSecurityFinding[] {
  if (!stdout.trim()) return [];
  const findings: UnifiedSecurityFinding[] = [];

  for (const rawLine of stdout.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    let row: Record<string, unknown>;
    try {
      row = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      continue;
    }

    const templateId =
      typeof row["template-id"] === "string" ? row["template-id"] : "NUCLEI-TEMPLATE";
    const info = (row.info as Record<string, unknown> | undefined) || {};
    const classification =
      (info.classification as Record<string, unknown> | undefined) || {};
    const cveRaw = classification["cve-id"];
    const cve = Array.isArray(cveRaw)
      ? String(cveRaw[0] || "")
      : typeof cveRaw === "string"
        ? cveRaw
        : undefined;

    findings.push({
      id: templateId,
      agent: "edge",
      category: "NUCLEI_DAST",
      severity: normalizeSeverity(info.severity),
      title: typeof info.name === "string" ? info.name : templateId,
      fileOrTarget:
        typeof row["matched-at"] === "string"
          ? row["matched-at"]
          : typeof row.host === "string"
            ? row.host
            : "target",
      cwe: cve || undefined,
      evidence:
        typeof row["matcher-name"] === "string"
          ? `Matcher: ${row["matcher-name"]}`
          : templateId,
      remediation:
        typeof info.remediation === "string"
          ? info.remediation
          : "Aplique o patch ou hardening recomendado pelo template Nuclei.",
    });
  }

  return findings;
}

// ============================================================================
// DETECÇÃO E ORQUESTRAÇÃO HÍBRIDA
// ============================================================================

/**
 * Detecta quais ferramentas externas estão disponíveis no PATH do sistema.
 */
export async function detectInstalledExternalTools(options?: {
  execImpl?: ExternalExecFn;
  cwd?: string;
}): Promise<ExternalToolStatus[]> {
  const execFn = options?.execImpl ?? defaultExecFile;
  const cwd = path.resolve(options?.cwd || ".");
  const tools: ExternalToolName[] = ["semgrep", "trivy", "gitleaks", "nuclei"];

  return Promise.all(
    tools.map(async (tool) => {
      const meta = TOOL_METADATA[tool];
      const installHint = getOsInstallHint(tool);
      const res = await execFn(tool, meta.versionArgs, { cwd, timeoutMs: 3000 });
      if (res.notFound) {
        return {
          tool,
          available: false,
          version: null,
          description: meta.description,
          installHint,
        };
      }
      const combined = `${res.stdout} ${res.stderr}`.trim();
      const verMatch = combined.match(/\bv?(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)/);
      return {
        tool,
        available: res.exitCode === 0 || Boolean(verMatch),
        version: verMatch ? verMatch[1] : combined.split(/\r?\n/)[0]?.slice(0, 40) || null,
        description: meta.description,
        installHint,
      };
    })
  );
}

/**
 * Executa os adaptadores híbridos disponíveis e normaliza todos os achados.
 */
export async function runExternalAdapters(options: {
  targetDir?: string;
  targetUrl?: string;
  tools?: ExternalToolName[];
  timeoutMs?: number;
  config?: ObsidianConfig;
  execImpl?: ExternalExecFn;
} = {}): Promise<ExternalAdaptersReport> {
  const start = Date.now();
  const absDir = path.resolve(options.targetDir || ".");
  const execFn = options.execImpl ?? defaultExecFile;
  const timeoutMs = options.timeoutMs ?? 60_000;
  const config = options.config ?? loadObsidianConfig();
  const requestedTools = new Set<ExternalToolName>(
    options.tools && options.tools.length > 0
      ? options.tools
      : ["semgrep", "trivy", "gitleaks", "nuclei"]
  );

  const toolsChecked = await detectInstalledExternalTools({ execImpl: execFn, cwd: absDir });
  const summaries: AdapterRunSummary[] = [];
  const findings: UnifiedSecurityFinding[] = [];

  for (const status of toolsChecked) {
    if (!requestedTools.has(status.tool)) continue;

    const t0 = Date.now();
    if (!status.available) {
      summaries.push({
        tool: status.tool,
        status: "NOT_INSTALLED",
        version: null,
        findingsCount: 0,
        durationMs: Date.now() - t0,
        summary: `Não instalado. Instale via: ${status.installHint}`,
      });
      continue;
    }

    if (status.tool === "nuclei") {
      if (!options.targetUrl) {
        summaries.push({
          tool: "nuclei",
          status: "SKIPPED",
          version: status.version,
          findingsCount: 0,
          durationMs: Date.now() - t0,
          summary: "Nenhuma --url informada para varredura DAST com Nuclei.",
        });
        continue;
      }

      const scope = validateTargetScope(options.targetUrl, config);
      if (!scope.allowed) {
        summaries.push({
          tool: "nuclei",
          status: "BLOCKED",
          version: status.version,
          findingsCount: 0,
          durationMs: Date.now() - t0,
          summary: `Bloqueado pelo Scope Guard: ${scope.reason}`,
        });
        continue;
      }
    }

    let args: string[] = [];
    if (status.tool === "semgrep") {
      args = ["scan", "--config", "auto", "--json", "--quiet", absDir];
    } else if (status.tool === "trivy") {
      args = ["fs", "--format", "json", "--quiet", absDir];
    } else if (status.tool === "gitleaks") {
      args = [
        "detect",
        "--source",
        absDir,
        "--no-git",
        "--report-format",
        "json",
        "--report-path",
        "-",
      ];
    } else if (status.tool === "nuclei" && options.targetUrl) {
      args = [
        "-u",
        options.targetUrl,
        "-jsonl",
        "-silent",
        "-severity",
        "medium,high,critical",
      ];
    }

    const res = await execFn(status.tool, args, { cwd: absDir, timeoutMs });
    let toolFindings: UnifiedSecurityFinding[] = [];

    if (status.tool === "semgrep") {
      toolFindings = parseSemgrepJson(res.stdout, absDir);
    } else if (status.tool === "trivy") {
      toolFindings = parseTrivyJson(res.stdout);
    } else if (status.tool === "gitleaks") {
      toolFindings = parseGitleaksJson(res.stdout);
    } else if (status.tool === "nuclei") {
      toolFindings = parseNucleiJsonl(res.stdout);
    }

    const hasCritOrHigh = toolFindings.some(
      (f) => f.severity === "CRITICAL" || f.severity === "HIGH"
    );
    const runStatus: AdapterRunSummary["status"] =
      toolFindings.length === 0
        ? res.exitCode > 1 && !res.stdout.trim()
          ? "ERROR"
          : "PASSED"
        : hasCritOrHigh
          ? "FAILED"
          : "WARNING";

    findings.push(...toolFindings);
    summaries.push({
      tool: status.tool,
      status: runStatus,
      version: status.version,
      findingsCount: toolFindings.length,
      durationMs: Date.now() - t0,
      summary:
        runStatus === "ERROR"
          ? `Falha na execução (${res.stderr.slice(0, 100)})`
          : `${toolFindings.length} achado(s) normalizado(s)`,
    });
  }

  return {
    directory: absDir,
    targetUrl: options.targetUrl ?? null,
    toolsChecked,
    summaries,
    findings,
    durationMs: Date.now() - start,
  };
}
