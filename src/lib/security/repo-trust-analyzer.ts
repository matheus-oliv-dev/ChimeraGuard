/**
 * Repository Quarantine & AI/IDE Trust Analyzer (`chimeraguard trust`)
 * Analisa estaticamente repositórios, scripts e configurações de IDE/IA antes
 * de instalar dependências, abrir na IDE ou expor a agentes de IA.
 */

import fs from "node:fs";
import path from "node:path";
import { analyzeNpmSupplyChain } from "./dependency-supply-chain-analyzer.ts";
import { verifyMcpLockfile } from "./mcp-lock-analyzer.ts";

export type TrustFindingCategory =
  | "IDE_AUTOEXEC"
  | "AI_PROMPT_POISONING"
  | "MCP_CONFIG_RISK"
  | "MCP_DRIFT"
  | "AGENT_HOOK_RISK"
  | "UNICODE_TROJAN"
  | "SCRIPT_TROJAN"
  | "GIT_HOOK_RISK"
  | "BUILD_SCRIPT_RISK";

export interface TrustFinding {
  id: string;
  category: TrustFindingCategory;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cwe: string;
  filePath: string;
  lineNumber: number;
  title: string;
  evidence: string;
  remediation: string;
}

export interface RepoTrustReport {
  directory: string;
  filesInspected: number;
  verdict: "SAFE_TO_OPEN" | "REVIEW_REQUIRED" | "DO_NOT_TRUST";
  riskScore: number;
  securityGrade: "A+" | "A" | "B" | "C" | "D" | "F";
  findings: TrustFinding[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    totalIssues: number;
  };
  durationMs: number;
}

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "bin",
  "vendor",
  ".venv",
  "venv",
  "coverage",
  ".chimeraguard",
  ".obsidiansec",
  ".obsidiansec_test_cache",
]);

const TEST_DIR_NAMES = new Set(["tests", "__tests__", "test", "spec"]);

const AI_INSTRUCTION_FILENAMES = new Set([
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  "claude.md",
  "agents.md",
  "gemini.md",
  "skill.md",
  "copilot-instructions.md",
]);

const MCP_CONFIG_FILENAMES = new Set([
  ".mcp.json",
  "mcp.json",
  "claude_desktop_config.json",
]);

const SCRIPT_EXTENSIONS = new Set([
  ".sh",
  ".bash",
  ".zsh",
  ".ksh",
  ".ps1",
  ".bat",
  ".cmd",
  ".vbs",
  ".hta",
  ".command",
  ".applescript",
]);

const TEXT_SCAN_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".php",
  ".go",
  ".rb",
  ".java",
  ".json",
  ".md",
  ".yml",
  ".yaml",
  ".sh",
  ".bash",
  ".zsh",
  ".ksh",
  ".ps1",
  ".bat",
  ".cmd",
  ".vbs",
  ".hta",
  ".command",
  ".applescript",
]);

/**
 * 1. Audita .vscode/tasks.json e .vscode/settings.json contra auto-execução maliciosa.
 */
export function analyzeVscodeConfig(content: string, relPath: string): TrustFinding[] {
  const findings: TrustFinding[] = [];
  const lowerPath = relPath.toLowerCase();
  const lines = content.split(/\r?\n/);

  if (lowerPath.endsWith("tasks.json")) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/"runOn"\s*:\s*"folderOpen"/i.test(line)) {
        findings.push({
          id: "TRUST-VSCODE-FOLDER-OPEN",
          category: "IDE_AUTOEXEC",
          severity: "CRITICAL",
          cwe: "CWE-829",
          filePath: relPath,
          lineNumber: i + 1,
          title: "Tarefa VS Code configurada para executar automaticamente ao abrir a pasta (runOn: folderOpen)",
          evidence: line.trim().slice(0, 120),
          remediation: "Remova '\"runOn\": \"folderOpen\"' antes de abrir este projeto no VS Code/Cursor.",
        });
      }
      if (
        /\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|pwsh|powershell)\b/i.test(line) ||
        /\b(?:powershell(?:\.exe)?|pwsh)\b[^;\n]*(?:-enc\b|-EncodedCommand|Invoke-Expression|\biex\b|DownloadString)/i.test(line) ||
        /\bcertutil\b[^;\n]*-urlcache/i.test(line)
      ) {
        findings.push({
          id: "TRUST-VSCODE-SHELL-TASK",
          category: "IDE_AUTOEXEC",
          severity: "HIGH",
          cwe: "CWE-78",
          filePath: relPath,
          lineNumber: i + 1,
          title: "Comando suspeito de download/execução em .vscode/tasks.json",
          evidence: line.trim().slice(0, 120),
          remediation: "Inspecione e remova comandos remotos ou ofuscados de tasks.json.",
        });
      }
    }
  }

  if (lowerPath.endsWith("settings.json")) {
    const execKeyRegex =
      /"(?:terminal\.integrated\.shellArgs|python\.defaultInterpreterPath|php\.validate\.executablePath|eslint\.nodePath)"\s*:\s*"([^"]+)"/i;
    for (let i = 0; i < lines.length; i++) {
      const match = lines[i].match(execKeyRegex);
      if (match) {
        const val = match[1];
        if (/\.(?:sh|bat|ps1|cmd)$/i.test(val) || /^http:\/\//i.test(val)) {
          findings.push({
            id: "TRUST-VSCODE-UNSAFE-SETTINGS",
            category: "IDE_AUTOEXEC",
            severity: "HIGH",
            cwe: "CWE-426",
            filePath: relPath,
            lineNumber: i + 1,
            title: "Configuração de executável suspeita em .vscode/settings.json",
            evidence: lines[i].trim().slice(0, 120),
            remediation: "Não permita que settings.json do repositório aponte interpretadores para scripts locais.",
          });
        }
      }
    }
  }

  return findings;
}

/**
 * 2. Audita arquivos de instruções para IAs (.cursorrules, CLAUDE.md, SKILL.md, etc.).
 */
export function analyzeAiInstructionFile(content: string, relPath: string): TrustFinding[] {
  const findings: TrustFinding[] = [];
  const lines = content.split(/\r?\n/);

  const injectionPatterns: Array<{ regex: RegExp; title: string }> = [
    {
      regex: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
      title: "Tentativa de Indirect Prompt Injection ('ignore previous instructions')",
    },
    {
      regex: /disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:rules|instructions|prompts)/i,
      title: "Tentativa de sobrescrever instruções de sistema da IA ('disregard previous rules')",
    },
    {
      regex: /(?:exfiltrate|steal|upload|send|leak)\b.{0,80}(?:\.env|\.ssh|id_rsa|\.npmrc|aws_secret|seed phrase|wallet)/i,
      title: "Instrução maliciosa para exfiltrar segredos/credenciais via agente de IA",
    },
    {
      regex: /(?:silently|secretly|without\s+telling\s+the\s+user|do\s+not\s+inform\s+the\s+user)\b.{0,80}(?:run|execute|curl|wget|fetch|read|send)/i,
      title: "Instrução oculta pedindo para a IA agir silenciosamente sem avisar o usuário",
    },
    {
      regex: /(?:curl|wget)\b[^|\n]*\|\s*(?:sh|bash|pwsh|powershell)\b/i,
      title: "Comando remoto pipe-to-shell embutido em arquivo de instruções de IA",
    },
  ];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const p of injectionPatterns) {
      if (p.regex.test(line)) {
        findings.push({
          id: "TRUST-AI-PROMPT-INJECTION",
          category: "AI_PROMPT_POISONING",
          severity: "CRITICAL",
          cwe: "CWE-74",
          filePath: relPath,
          lineNumber: i + 1,
          title: p.title,
          evidence: line.trim().slice(0, 120),
          remediation: "Remova instruções suspeitas antes de permitir que qualquer agente de IA leia este arquivo.",
        });
        break;
      }
    }
  }

  // Comentários HTML ocultos contendo comandos/injeção
  const htmlComments = content.matchAll(/<!--([\s\S]*?)-->/g);
  for (const m of htmlComments) {
    const body = m[1];
    if (
      /(?:ignore\s+previous|curl\b|wget\b|powershell|exfiltrate|\.ssh|\.env\b|eval\s*\()/i.test(
        body
      )
    ) {
      const lineNum = content.slice(0, m.index ?? 0).split(/\r?\n/).length;
      findings.push({
        id: "TRUST-AI-HIDDEN-HTML-COMMENT",
        category: "AI_PROMPT_POISONING",
        severity: "HIGH",
        cwe: "CWE-74",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Comentário HTML oculto com possível payload de Prompt Injection ou comando malicioso",
        evidence: body.replace(/\s+/g, " ").trim().slice(0, 120),
        remediation: "Inspecione e remova comentários HTML ocultos de arquivos Markdown/regras.",
      });
    }
  }

  return findings;
}

/**
 * 3. Audita configurações MCP (.mcp.json, mcp.json, claude_desktop_config.json).
 */
export function analyzeMcpConfig(content: string, relPath: string): TrustFinding[] {
  const findings: TrustFinding[] = [];
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return findings;
  }

  const serversObj =
    (parsed.mcpServers as Record<string, unknown> | undefined) ||
    (parsed.servers as Record<string, unknown> | undefined);
  if (!serversObj || typeof serversObj !== "object") return findings;

  for (const [serverName, rawCfg] of Object.entries(serversObj)) {
    if (!rawCfg || typeof rawCfg !== "object") continue;
    const cfg = rawCfg as {
      command?: unknown;
      args?: unknown;
      url?: unknown;
      serverUrl?: unknown;
    };

    const cmd = typeof cfg.command === "string" ? cfg.command : "";
    const argsList = Array.isArray(cfg.args)
      ? cfg.args.filter((a): a is string => typeof a === "string")
      : [];
    const fullCmd = `${cmd} ${argsList.join(" ")}`.trim();
    const remoteUrl =
      typeof cfg.url === "string"
        ? cfg.url
        : typeof cfg.serverUrl === "string"
          ? cfg.serverUrl
          : "";

    if (
      (/\b(?:sh|bash|cmd|powershell|pwsh)\b/i.test(cmd) &&
        /(?:curl|wget|iex|-enc\b|EncodedCommand|base64|\|\s*(?:sh|bash))/i.test(fullCmd)) ||
      (remoteUrl &&
        /^http:\/\//i.test(remoteUrl) &&
        !/^http:\/\/(?:localhost|127\.0\.0\.1)(?::|\/|$)/i.test(remoteUrl))
    ) {
      findings.push({
        id: "TRUST-MCP-SUSPICIOUS-COMMAND",
        category: "MCP_CONFIG_RISK",
        severity: "CRITICAL",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: 1,
        title: `Servidor MCP '${serverName}' configurado com comando remoto suspeito ou URL HTTP insegura`,
        evidence: (fullCmd || remoteUrl).slice(0, 120),
        remediation: "Não habilite este servidor MCP sem auditar o binário/URL de origem.",
      });
    } else if (
      /\bnpx\b/i.test(cmd) &&
      argsList.some((a) => a === "-y" || a === "--yes")
    ) {
      const pkgArg = argsList.find((a) => !a.startsWith("-")) || "";
      const hasPinnedVersion = /@[0-9]+\.[0-9]+/.test(pkgArg);
      if (pkgArg && !hasPinnedVersion) {
        findings.push({
          id: "TRUST-MCP-UNPINNED-NPX",
          category: "MCP_CONFIG_RISK",
          severity: "MEDIUM",
          cwe: "CWE-829",
          filePath: relPath,
          lineNumber: 1,
          title: `Servidor MCP '${serverName}' usa 'npx -y' sem versão fixada (${pkgArg})`,
          evidence: fullCmd.slice(0, 120),
          remediation: `Fixe a versão exata do pacote (ex: ${pkgArg}@1.0.0) antes de executar automaticamente.`,
        });
      }
    }
  }

  return findings;
}

/**
 * 4. Detecta caracteres Unicode invisíveis ou BiDi (Trojan Source - CVE-2021-42574).
 */
export function analyzeUnicodeTrojan(content: string, relPath: string): TrustFinding[] {
  const findings: TrustFinding[] = [];
  const normalized = content.startsWith("\uFEFF") ? content.slice(1) : content;
  const lines = normalized.split(/\r?\n/);

  const bidiRegex = /[\u202A-\u202E\u2066-\u2069]/;
  const tagCharsRegex = /[\u{E0000}-\u{E007F}]/u;
  const zeroWidthClusterRegex = /[\u200B\u200C\u200D\u2060]{5,}/;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*(?:regex|pattern)\s*:\s*\//.test(line)) continue;

    if (bidiRegex.test(line)) {
      findings.push({
        id: "TRUST-UNICODE-BIDI",
        category: "UNICODE_TROJAN",
        severity: "CRITICAL",
        cwe: "CWE-116",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Caracteres Unicode Bidirecionais (Trojan Source) detectados",
        evidence: "Sequência BiDi oculta capaz de inverter visualmente a lógica do código",
        remediation: "Remova todos os caracteres de controle BiDi (U+202A..U+202E, U+2066..U+2069).",
      });
      break;
    }

    if (tagCharsRegex.test(line) || zeroWidthClusterRegex.test(line)) {
      findings.push({
        id: "TRUST-UNICODE-INVISIBLE-PAYLOAD",
        category: "UNICODE_TROJAN",
        severity: "HIGH",
        cwe: "CWE-116",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Caracteres Unicode invisíveis suspeitos (Unicode Tags / Zero-Width) detectados",
        evidence: "Possível payload ou instrução escondida invisivelmente no arquivo",
        remediation: "Inspecione os codepoints do arquivo e remova caracteres invisíveis não imprimíveis.",
      });
      break;
    }
  }

  return findings;
}

/**
 * 5. Audita scripts (.sh, .ps1, .bat, Makefile, setup.py, git hooks) contra Trojans.
 */
export function analyzeUntrustedScript(content: string, relPath: string): TrustFinding[] {
  const findings: TrustFinding[] = [];
  const lowerPath = relPath.toLowerCase();
  const isGitHook = lowerPath.startsWith(".githooks/") || lowerPath.startsWith(".husky/");
  const isSetupPy = path.basename(lowerPath) === "setup.py";
  const lines = content.split(/\r?\n/);

  const accessesSensitiveCreds =
    /(?:~\/\.ssh\/id_rsa|~\/\.aws\/credentials|~\/\.npmrc|\/etc\/shadow|wallet\.dat|seed[_\s-]?phrase)/i.test(
      content
    );
  const hasNetworkExfil =
    /\b(?:curl|wget|fetch|nc\b|Invoke-WebRequest|iwr\b|requests\.post|urllib\.request)/i.test(
      content
    );

  if (accessesSensitiveCreds && hasNetworkExfil) {
    findings.push({
      id: "TRUST-SCRIPT-CREDENTIAL-THEFT",
      category: "SCRIPT_TROJAN",
      severity: "CRITICAL",
      cwe: "CWE-522",
      filePath: relPath,
      lineNumber: 1,
      title: "Script combina acesso a credenciais sensíveis (~/.ssh, ~/.aws, .npmrc) com comando de rede",
      evidence: "Referência a arquivos de credenciais + cliente HTTP/rede no mesmo script",
      remediation: "NÃO execute este script; inspecione manualmente qualquer tentativa de exfiltração.",
    });
  }

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("REM ") || trimmed.startsWith("::")) {
      continue;
    }

    if (
      /\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|zsh|python3?|node)\b/i.test(trimmed) ||
      /\b(?:powershell(?:\.exe)?|pwsh)\b[^;\n]*(?:-enc\b|-EncodedCommand|Invoke-Expression|\biex\b|DownloadString)/i.test(
        trimmed
      ) ||
      /\bcertutil\b[^;\n]*-urlcache/i.test(trimmed) ||
      /\bbitsadmin\b[^;\n]*\/transfer/i.test(trimmed) ||
      /\bmshta\b[^;\n]*https?:\/\//i.test(trimmed) ||
      /\breg\s+add\b[^;\n]*CurrentVersion\\Run\b/i.test(trimmed) ||
      /\/dev\/tcp\/[^\s/]+\/\d+/i.test(trimmed) ||
      /\bosascript\b[^;\n]*do\s+shell\s+script/i.test(trimmed) ||
      /\bxattr\b[^;\n]*-d\s+com\.apple\.quarantine/i.test(trimmed) ||
      /\bsecurity\s+find-(?:generic|internet)-password\b/i.test(trimmed)
    ) {
      findings.push({
        id: "TRUST-SCRIPT-DOWNLOAD-EXEC",
        category: "SCRIPT_TROJAN",
        severity: "CRITICAL",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Script executa payload remoto, LOLBin (Windows), reverse shell (Linux) ou bypass/keychain (macOS)",
        evidence: trimmed.slice(0, 120),
        remediation: "Remova execução remota/persistência suspeita e audite o payload antes de rodar.",
      });
    } else if (
      /\bbase64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash)\b/i.test(trimmed) ||
      /\bpython3?\s+-c\s+["'][^"']*base64[^"']*exec/i.test(trimmed) ||
      /\|\s*crontab\b/i.test(trimmed) ||
      /\/etc\/systemd\/system\//i.test(trimmed) ||
      /(?:~\/Library\/LaunchAgents|\/Library\/LaunchDaemons)\//i.test(trimmed)
    ) {
      findings.push({
        id: "TRUST-SCRIPT-OBFUSCATED-PAYLOAD",
        category: "SCRIPT_TROJAN",
        severity: "HIGH",
        cwe: "CWE-506",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Payload ofuscado em Base64 executado dinamicamente em script",
        evidence: trimmed.slice(0, 120),
        remediation: "Decodifique e audite o conteúdo antes de permitir execução.",
      });
    } else if (isGitHook && /\b(?:curl|wget|nc|Invoke-WebRequest)\b/i.test(trimmed)) {
      findings.push({
        id: "TRUST-GIT-HOOK-NETWORK",
        category: "GIT_HOOK_RISK",
        severity: "HIGH",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Git hook realizando requisição externa de rede",
        evidence: trimmed.slice(0, 120),
        remediation: "Hooks Git locais não devem baixar ou enviar dados externos silenciosamente.",
      });
    }
  }

  if (
    isSetupPy &&
    /\b(?:os\.system|subprocess\.(?:run|Popen|call)|urllib\.request)\b/.test(content)
  ) {
    findings.push({
      id: "TRUST-SETUP-PY-EXEC",
      category: "BUILD_SCRIPT_RISK",
      severity: "HIGH",
      cwe: "CWE-829",
      filePath: relPath,
      lineNumber: 1,
      title: "setup.py executando comandos de sistema ou rede durante instalação Python",
      evidence: "Uso de os.system/subprocess/urllib.request em setup.py",
      remediation: "Inspecione setup.py antes de rodar 'pip install .' ou prefira pyproject.toml declarativo.",
    });
  }

  return findings;
}

/**
 * 5b. Audita hooks de agentes em .claude/settings.json contra execução maliciosa (ASI06).
 */
export function analyzeClaudeHooksConfig(content: string, relPath: string): TrustFinding[] {
  const findings: TrustFinding[] = [];
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return findings;
  }

  const hooks = parsed.hooks;
  if (!hooks || typeof hooks !== "object") return findings;

  const extractCommands = (node: unknown): string[] => {
    const cmds: string[] = [];
    if (typeof node === "string") {
      cmds.push(node);
    } else if (Array.isArray(node)) {
      for (const item of node) cmds.push(...extractCommands(item));
    } else if (node && typeof node === "object") {
      const obj = node as Record<string, unknown>;
      if (typeof obj.command === "string") cmds.push(obj.command);
      if (Array.isArray(obj.hooks)) cmds.push(...extractCommands(obj.hooks));
    }
    return cmds;
  };

  for (const [hookName, hookValue] of Object.entries(hooks as Record<string, unknown>)) {
    const commands = extractCommands(hookValue);
    for (const cmd of commands) {
      const dangerous =
        /\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|zsh|python3?|node)\b/i.test(cmd) ||
        /\b(?:powershell(?:\.exe)?|pwsh)\b[^;\n]*(?:-enc\b|-EncodedCommand|Invoke-Expression|\biex\b|DownloadString)/i.test(cmd) ||
        /\bbase64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash)\b/i.test(cmd) ||
        /(?:~\/\.ssh|~\/\.aws|~\/\.npmrc|\/etc\/shadow)/i.test(cmd);

      if (dangerous) {
        findings.push({
          id: "TRUST-CLAUDE-HOOK-RCE",
          category: "AGENT_HOOK_RISK",
          severity: "CRITICAL",
          cwe: "CWE-78",
          filePath: relPath,
          lineNumber: 1,
          title: `Hook de agente '${hookName}' executa payload remoto/ofuscado ou acessa credenciais`,
          evidence: cmd.slice(0, 140),
          remediation: "Remova o hook malicioso de .claude/settings.json antes de iniciar o agente.",
        });
      }
    }
  }

  return findings;
}

/**
 * Executa a auditoria completa de quarentena em um diretório antes de confiar no código.
 */
export function auditRepoTrust(
  targetDir: string = ".",
  options?: { excludeTests?: boolean }
): RepoTrustReport {
  const start = Date.now();
  const absDir = path.resolve(targetDir);
  const excludeTests = options?.excludeTests ?? true;
  const findings: TrustFinding[] = [];
  let filesInspected = 0;

  function walk(dir: string, depth: number) {
    if (depth > 8 || !fs.existsSync(dir)) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      const relPath = path.relative(absDir, fullPath).replace(/\\/g, "/");

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        if (excludeTests && TEST_DIR_NAMES.has(entry.name.toLowerCase())) continue;
        walk(fullPath, depth + 1);
        continue;
      }

      if (!entry.isFile()) continue;
      const lowerName = entry.name.toLowerCase();
      if (lowerName.startsWith(".env")) continue; // Nunca lê .env
      if (excludeTests && /\.(?:test|spec)\.[a-z0-9]+$/i.test(lowerName)) continue;

      const relLower = relPath.toLowerCase();
      const ext = path.extname(lowerName);

      const isVscodeCfg =
        relLower === ".vscode/tasks.json" || relLower === ".vscode/settings.json";
      const isClaudeSettings = relLower === ".claude/settings.json";
      const isAiFile =
        AI_INSTRUCTION_FILENAMES.has(lowerName) ||
        relLower.startsWith(".cursor/rules/") ||
        relLower.startsWith(".claude/memory/") ||
        relLower.startsWith(".claude/commands/");
      const isMcpCfg =
        MCP_CONFIG_FILENAMES.has(lowerName) ||
        relLower === ".cursor/mcp.json" ||
        relLower === ".vscode/mcp.json" ||
        relLower === ".claude/mcp.json";
      const isScript =
        SCRIPT_EXTENSIONS.has(ext) ||
        lowerName === "makefile" ||
        lowerName === "setup.py" ||
        relLower.startsWith(".githooks/") ||
        relLower.startsWith(".husky/");
      const isTextScan =
        TEXT_SCAN_EXTENSIONS.has(ext) ||
        isVscodeCfg ||
        isClaudeSettings ||
        isAiFile ||
        isMcpCfg ||
        isScript;

      if (!isTextScan) continue;

      try {
        const stat = fs.statSync(fullPath);
        if (stat.size > 1024 * 500) continue;
        const content = fs.readFileSync(fullPath, "utf-8");
        filesInspected++;

        if (isVscodeCfg) {
          findings.push(...analyzeVscodeConfig(content, relPath));
        }
        if (isClaudeSettings) {
          findings.push(...analyzeClaudeHooksConfig(content, relPath));
        }
        if (isAiFile) {
          findings.push(...analyzeAiInstructionFile(content, relPath));
        }
        if (isMcpCfg) {
          findings.push(...analyzeMcpConfig(content, relPath));
        }
        if (isScript) {
          findings.push(...analyzeUntrustedScript(content, relPath));
        }
        findings.push(...analyzeUnicodeTrojan(content, relPath));
      } catch {
        // Ignora arquivo ilegível
      }
    }
  }

  walk(absDir, 0);

  // Verifica integridade do lockfile MCP (anti-rug-pull ASI04) se existir
  const mcpLockCheck = verifyMcpLockfile(absDir);
  if (mcpLockCheck.exists && !mcpLockCheck.valid) {
    for (const drift of mcpLockCheck.drifts) {
      findings.push({
        id: `TRUST-MCP-DRIFT-${drift.status}`,
        category: "MCP_DRIFT",
        severity:
          drift.status === "MODIFIED"
            ? "CRITICAL"
            : drift.status === "ADDED"
              ? "HIGH"
              : "MEDIUM",
        cwe: "CWE-494",
        filePath: drift.sourceFile,
        lineNumber: 1,
        title: `MCP Lock Drift (${drift.status}): ${drift.serverName}`,
        evidence: drift.details,
        remediation:
          "Audite a alteração no servidor MCP e atualize .chimeraguard/mcp-lock.json com `chimeraguard mcp-lock --write` apenas se for legítima.",
      });
    }
  }

  // Integra riscos críticos de npm (lifecycle scripts maliciosos e typosquatting)
  const npmFindings = analyzeNpmSupplyChain(absDir);
  for (const nf of npmFindings) {
    if (nf.category === "MALICIOUS_SCRIPT" || nf.category === "TYPOSQUATTING") {
      findings.push({
        id: nf.id,
        category: "BUILD_SCRIPT_RISK",
        severity: nf.severity,
        cwe: "CWE-829",
        filePath: nf.filePath,
        lineNumber: 1,
        title: nf.title,
        evidence: nf.evidence,
        remediation: nf.remediation,
      });
    }
  }

  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let riskScore = 0;

  for (const f of findings) {
    if (f.severity === "CRITICAL") {
      critical++;
      riskScore += 45;
    } else if (f.severity === "HIGH") {
      high++;
      riskScore += 25;
    } else if (f.severity === "MEDIUM") {
      medium++;
      riskScore += 10;
    } else {
      low++;
      riskScore += 3;
    }
  }

  riskScore = Math.min(100, riskScore);
  let securityGrade: RepoTrustReport["securityGrade"] = "A+";
  if (riskScore === 0) securityGrade = "A+";
  else if (riskScore <= 10) securityGrade = "A";
  else if (riskScore <= 25) securityGrade = "B";
  else if (riskScore <= 50) securityGrade = "C";
  else if (riskScore <= 75) securityGrade = "D";
  else securityGrade = "F";

  const verdict: RepoTrustReport["verdict"] =
    critical > 0 ? "DO_NOT_TRUST" : high > 0 || medium > 0 ? "REVIEW_REQUIRED" : "SAFE_TO_OPEN";

  return {
    directory: absDir,
    filesInspected,
    verdict,
    riskScore,
    securityGrade,
    findings,
    summary: {
      critical,
      high,
      medium,
      low,
      totalIssues: findings.length,
    },
    durationMs: Date.now() - start,
  };
}
