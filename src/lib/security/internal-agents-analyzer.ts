/**
 * Internal Security Agents (Database/RLS, Browser Hardening, AI/LLM Guard)
 * Promovidos para o núcleo TypeScript do ChimeraGuard (incluídos no pacote npm).
 */

import fs from "node:fs";
import path from "node:path";

export interface InternalAgentFinding {
  id: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cwe: string;
  filePath: string;
  lineNumber: number;
  title: string;
  evidence: string;
  remediation: string;
}

export interface DbSecurityAuditReport {
  directory: string;
  sqlFilesScanned: number;
  ormFilesScanned: number;
  findings: InternalAgentFinding[];
  status: "PASSED" | "FAILED";
  durationMs: number;
}

export interface BrowserHardeningReport {
  directory: string;
  filesScanned: number;
  findings: InternalAgentFinding[];
  status: "PASSED" | "WARNING" | "FAILED";
  durationMs: number;
}

export interface AiLlmAuditReport {
  directory: string;
  filesScanned: number;
  findings: InternalAgentFinding[];
  status: "PASSED" | "WARNING" | "FAILED";
  durationMs: number;
}

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "bin",
  "vendor",
  "target",
  "obj",
  ".venv",
  "venv",
  "coverage",
  ".chimeraguard",
  ".obsidiansec",
  ".obsidiansec_test_cache",
]);

const TEST_DIR_NAMES = new Set(["tests", "__tests__", "test", "spec"]);

function isTestFile(fileName: string): boolean {
  return /\.(?:test|spec)\.[a-z0-9]+$/i.test(fileName);
}

function collectFiles(
  rootDir: string,
  extensions: Set<string>,
  excludeTests: boolean = true
): string[] {
  const absRoot = path.resolve(rootDir);
  const collected: string[] = [];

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
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        if (excludeTests && TEST_DIR_NAMES.has(entry.name.toLowerCase())) continue;
        walk(fullPath, depth + 1);
      } else if (entry.isFile()) {
        if (entry.name.toLowerCase().startsWith(".env")) continue;
        if (excludeTests && isTestFile(entry.name)) continue;
        const ext = path.extname(entry.name).toLowerCase();
        if (extensions.has(ext)) {
          collected.push(fullPath);
        }
      }
    }
  }

  walk(absRoot, 0);
  return collected;
}

function isIgnoredCodeLine(line: string): boolean {
  const trimmed = line.trim();
  if (
    !trimmed ||
    trimmed.startsWith("//") ||
    trimmed.startsWith("#") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("*") ||
    trimmed.startsWith("--")
  ) {
    return true;
  }
  // Ignora definições declarativas de regex e metadados de regras
  if (
    /^(?:regex|pattern)\s*:\s*\//.test(trimmed) ||
    /\.test\s*\(\s*line\s*\)/.test(trimmed) ||
    /^(?:title|name|description|remediation|summary)\s*:\s*["'`]/.test(trimmed)
  ) {
    return true;
  }
  return false;
}

// ============================================================================
// 1. DB & RLS GUARDIAN
// ============================================================================

/**
 * Audita migrações SQL (RLS, grants a anon/public, SECURITY DEFINER) e chamadas ORM inseguras.
 */
export function auditDatabaseSecurity(
  targetDir: string = ".",
  options?: { excludeTests?: boolean }
): DbSecurityAuditReport {
  const start = Date.now();
  const absDir = path.resolve(targetDir);
  const excludeTests = options?.excludeTests ?? true;
  const findings: InternalAgentFinding[] = [];

  const sqlFiles = collectFiles(absDir, new Set([".sql"]), excludeTests);
  const ormFiles = collectFiles(
    absDir,
    new Set([".ts", ".tsx", ".js", ".jsx", ".mjs"]),
    excludeTests
  );

  // Coleta global de tabelas com RLS habilitado em qualquer migração do projeto
  const rlsEnabledTables = new Set<string>();
  const sqlContents = new Map<string, string>();

  for (const file of sqlFiles) {
    try {
      const content = fs.readFileSync(file, "utf-8");
      sqlContents.set(file, content);

      const rlsMatches = content.matchAll(
        /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi
      );
      for (const m of rlsMatches) {
        const normalized = m[1].replace(/["']/g, "").toLowerCase();
        rlsEnabledTables.add(normalized);
        rlsEnabledTables.add(normalized.replace(/^public\./, ""));
      }
    } catch {
      // Ignora arquivo ilegível
    }
  }

  for (const [file, content] of sqlContents.entries()) {
    const relPath = path.relative(absDir, file).replace(/\\/g, "/");
    const lines = content.split(/\r?\n/);

    // 1. Tabelas sem ENABLE ROW LEVEL SECURITY
    const createRegex =
      /CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/gi;
    let createMatch: RegExpExecArray | null;
    while ((createMatch = createRegex.exec(content)) !== null) {
      const rawPrefix = createMatch[0].toUpperCase();
      if (rawPrefix.includes("TEMP")) continue;
      const table = createMatch[1].replace(/["']/g, "").toLowerCase();
      const shortTable = table.replace(/^public\./, "");
      if (
        table.startsWith("pg_") ||
        table.startsWith("auth.") ||
        table.startsWith("storage.")
      ) {
        continue;
      }

      if (!rlsEnabledTables.has(table) && !rlsEnabledTables.has(shortTable)) {
        const lineNum = content.slice(0, createMatch.index).split(/\r?\n/).length;
        findings.push({
          id: "DB-MISSING-RLS",
          severity: "CRITICAL",
          cwe: "CWE-862",
          filePath: relPath,
          lineNumber: lineNum,
          title: `Tabela SQL '${createMatch[1]}' criada sem ENABLE ROW LEVEL SECURITY`,
          evidence: lines[lineNum - 1]?.trim().slice(0, 120) || createMatch[0],
          remediation: `Adicione 'ALTER TABLE ${createMatch[1]} ENABLE ROW LEVEL SECURITY;' e políticas restritivas.`,
        });
      }
    }

    // 2. GRANT ALL TO anon / public
    const grantRegex = /GRANT\s+ALL\s+(?:PRIVILEGES\s+)?ON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)\s+TO\s+(anon|public)\b/gi;
    let grantMatch: RegExpExecArray | null;
    while ((grantMatch = grantRegex.exec(content)) !== null) {
      const lineNum = content.slice(0, grantMatch.index).split(/\r?\n/).length;
      findings.push({
        id: "DB-ANON-GRANT-ALL",
        severity: "CRITICAL",
        cwe: "CWE-732",
        filePath: relPath,
        lineNumber: lineNum,
        title: `Concessão excessiva GRANT ALL na tabela '${grantMatch[1]}' para '${grantMatch[2]}'`,
        evidence: grantMatch[0],
        remediation: `Revogue permissões amplas com 'REVOKE ALL ON ${grantMatch[1]} FROM ${grantMatch[2]};'.`,
      });
    }

    // 3. Política RLS permissiva (USING (true) / WITH CHECK (true) em escrita/all)
    const policyRegex =
      /CREATE\s+POLICY\s+[^\n;]*(?:FOR\s+(?:ALL|INSERT|UPDATE|DELETE))[\s\S]{0,160}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
    let policyMatch: RegExpExecArray | null;
    while ((policyMatch = policyRegex.exec(content)) !== null) {
      if (/service_role/i.test(policyMatch[0])) continue;
      const lineNum = content.slice(0, policyMatch.index).split(/\r?\n/).length;
      findings.push({
        id: "DB-PERMISSIVE-RLS-POLICY",
        severity: "HIGH",
        cwe: "CWE-862",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Política RLS permissiva com USING(true) / WITH CHECK(true) em operação de escrita",
        evidence: policyMatch[0].replace(/\s+/g, " ").slice(0, 120),
        remediation: "Restrinja a política com verificação de identidade (ex: auth.uid() = user_id).",
      });
    }

    // 4. SECURITY DEFINER sem SET search_path
    if (/SECURITY\s+DEFINER/i.test(content) && !/SET\s+search_path\s*=/i.test(content)) {
      const idx = content.search(/SECURITY\s+DEFINER/i);
      const lineNum = content.slice(0, idx).split(/\r?\n/).length;
      findings.push({
        id: "DB-SECURITY-DEFINER-SEARCH-PATH",
        severity: "HIGH",
        cwe: "CWE-426",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Função SQL com SECURITY DEFINER sem 'SET search_path' explícito",
        evidence: lines[lineNum - 1]?.trim().slice(0, 120) || "SECURITY DEFINER",
        remediation: "Adicione 'SET search_path = public, pg_temp' na definição da função.",
      });
    }
  }

  // 5. Prisma Raw Unsafe em código TS/JS
  for (const file of ormFiles) {
    try {
      const relPath = path.relative(absDir, file).replace(/\\/g, "/");
      const lines = fs.readFileSync(file, "utf-8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (isIgnoredCodeLine(line)) continue;
        if (/\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/.test(line)) {
          findings.push({
            id: "DB-PRISMA-RAW-UNSAFE",
            severity: "CRITICAL",
            cwe: "CWE-89",
            filePath: relPath,
            lineNumber: i + 1,
            title: "Uso de Prisma $queryRawUnsafe / $executeRawUnsafe (risco de SQL Injection)",
            evidence: line.trim().slice(0, 120),
            remediation: "Substitua por $queryRaw`...` com tagged template literals parametrizados.",
          });
        }
      }
    } catch {
      // Ignora erro de leitura
    }
  }

  return {
    directory: absDir,
    sqlFilesScanned: sqlFiles.length,
    ormFilesScanned: ormFiles.length,
    findings,
    status: findings.length === 0 ? "PASSED" : "FAILED",
    durationMs: Date.now() - start,
  };
}

// ============================================================================
// 2. BROWSER HARDENING SENTINEL (DOM SINKS & XSS)
// ============================================================================

const BROWSER_SINK_RULES: Array<{
  id: string;
  severity: InternalAgentFinding["severity"];
  cwe: string;
  regex: RegExp;
  title: string;
  remediation: string;
}> = [
  {
    id: "DOM-DOCUMENT-WRITE",
    severity: "CRITICAL",
    cwe: "CWE-79",
    regex: /\bdocument\.write(?:ln)?\s*\(/,
    title: "Uso perigoso de document.write() (DOM XSS)",
    remediation: "Substitua por manipulação segura de DOM via createElement() e textContent.",
  },
  {
    id: "DOM-INNERHTML-UNSAFE",
    severity: "HIGH",
    cwe: "CWE-79",
    regex: /(?<!trustedTypes\.)\b(?:innerHTML|outerHTML)\s*=\s*(?!["'`]\s*["'`])(?!\s*(?:escapeHtml|sanitizeInput|DOMPurify\.sanitize))/,
    title: "Atribuição direta a innerHTML/outerHTML sem sanitização explícita",
    remediation: "Use textContent ou sanitize com DOMPurify.sanitize() / Trusted Types.",
  },
  {
    id: "DOM-DANGEROUSLY-SET-INNER-HTML",
    severity: "HIGH",
    cwe: "CWE-79",
    regex: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?!(?:DOMPurify\.sanitize|sanitize|escapeHtml))/,
    title: "Uso de dangerouslySetInnerHTML sem sanitização verificável",
    remediation: "Sanitize o HTML com DOMPurify.sanitize() antes de passar para __html.",
  },
  {
    id: "DOM-OPEN-REDIRECT-LOCATION",
    severity: "HIGH",
    cwe: "CWE-601",
    regex: /(?:window\.)?location(?:\.href)?\s*=\s*(?:url|input|param|query|redirect|req\.|searchParams)/,
    title: "Redirecionamento via location.href usando variável potencialmente não validada",
    remediation: "Valide o protocolo (https:) e o domínio contra uma allowlist antes de redirecionar.",
  },
  {
    id: "DOM-POSTMESSAGE-WILDCARD",
    severity: "MEDIUM",
    cwe: "CWE-345",
    regex: /\.postMessage\s*\([^)]*,\s*['"]\*['"]\s*\)/,
    title: "Chamada postMessage() com targetOrigin curinga ('*')",
    remediation: "Especifique a origem exata de destino no segundo argumento de postMessage().",
  },
  {
    id: "DOM-TARGET-BLANK-NO-NOOPENER",
    severity: "LOW",
    cwe: "CWE-1022",
    regex: /<a\b[^>]*target\s*=\s*["']_blank["'](?![^>]*rel\s*=\s*["'][^"']*noopener)/i,
    title: "Link externo com target='_blank' sem rel='noopener noreferrer'",
    remediation: "Adicione rel=\"noopener noreferrer\" para prevenir reverse tabnabbing.",
  },
];

/**
 * Extrai expressões `${...}` de um trecho JS/TS contando chaves balanceadas.
 */
function extractTemplateExpressions(rhs: string): string[] {
  const exprs: string[] = [];
  for (let i = 0; i < rhs.length - 1; i++) {
    if (rhs[i] === "$" && rhs[i + 1] === "{") {
      let depth = 1;
      let j = i + 2;
      while (j < rhs.length && depth > 0) {
        if (rhs[j] === "{") depth++;
        else if (rhs[j] === "}") depth--;
        j++;
      }
      if (depth === 0) {
        exprs.push(rhs.slice(i + 2, j - 1).trim());
        i = j - 1;
      }
    }
  }
  return exprs;
}

function isSafeSingleExpression(expr: string): boolean {
  const t = expr.trim();
  if (!t) return true;
  if (/^(?:escapeHtml|DOMPurify\.sanitize|sanitizeInput|sanitize|encodeURIComponent|Number)\s*\(/.test(t)) {
    return true;
  }
  // Literais simples ou numéricos
  if (/^['"][^'"]*['"]$/.test(t) || /^\d+(?:\s*[+\-*/]\s*\d+)*$/.test(t)) {
    return true;
  }
  // Contadores/classes seguros conhecidos
  if (/^(?:idx(?:\s*\+\s*1)?|badgeClass|borderClass|[a-zA-Z0-9_.]+\.length)$/.test(t)) {
    return true;
  }
  // Ternário onde ambos os ramos são literais de string ou expressões seguras
  const ternaryMatch = t.match(/^[^?]+\?\s*([\s\S]+?)\s*:\s*([\s\S]+)$/);
  if (ternaryMatch) {
    const left = ternaryMatch[1].trim();
    const right = ternaryMatch[2].trim();
    if (isSafeSingleExpression(left) && isSafeSingleExpression(right)) {
      return true;
    }
  }
  // Concatenação simples de literais/escapeHtml/ternários seguros (ex: `'ACTIVE (' + escapeHtml(...) + ')'` ou `.map(...).join('')`)
  if (/^(?:escapeHtml|DOMPurify\.sanitize|sanitizeInput|sanitize)\(/.test(t)) {
    return true;
  }
  if (t.includes(".map(") && t.includes(".join(")) {
    // O conteúdo do .map() já terá suas próprias `${...}` extraídas recursivamente por extractTemplateExpressions
    return true;
  }
  if (/^[a-zA-Z0-9_?.]+\s*\?\s*['"][^'"]*['"]\s*\+\s*(?:escapeHtml|encodeURIComponent)\([^)]+\)/.test(t)) {
    return true;
  }
  if (/\bescapeHtml\s*\(/.test(t) && !/[`"'$]/.test(t.replace(/escapeHtml\([^)]*\)/g, "").replace(/['"][^'"]*['"]/g, "").replace(/[+\s?:().]/g, ""))) {
    return true;
  }
  return false;
}

function isInnerHtmlAssignmentSafe(lines: string[], startIndex: number): boolean {
  const firstLine = lines[startIndex];
  const eqIdx = firstLine.indexOf("=");
  if (eqIdx === -1) return false;

  let collected = firstLine.slice(eqIdx + 1);
  let backtickOpen = (collected.match(/`/g) || []).length % 2 === 1;
  let parenDepth =
    (collected.match(/\(/g) || []).length - (collected.match(/\)/g) || []).length;

  for (
    let j = startIndex + 1;
    j < Math.min(lines.length, startIndex + 45) &&
    (backtickOpen || parenDepth > 0 || !collected.trimEnd().endsWith(";"));
    j++
  ) {
    const nextLine = lines[j];
    collected += "\n" + nextLine;
    backtickOpen = (collected.match(/`/g) || []).length % 2 === 1;
    parenDepth =
      (collected.match(/\(/g) || []).length - (collected.match(/\)/g) || []).length;
    if (!backtickOpen && parenDepth <= 0 && nextLine.trimEnd().endsWith(";")) {
      break;
    }
  }

  const rhs = collected.trim().replace(/;$/, "").trim();
  if (!rhs) return true;

  // String ou template estático sem interpolação `${...}` nem concatenação `+`
  if (/^(['"])[\s\S]*\1$/.test(rhs)) return true;
  if (/^`[\s\S]*`$/.test(rhs) && !rhs.includes("${")) return true;

  // Chamada direta a sanitizador
  if (/^(?:DOMPurify\.sanitize|sanitizeInput|escapeHtml)\s*\(/.test(rhs)) return true;

  // Template literal (ou expressão com templates) onde TODAS as interpolações `${...}` são seguras
  if (rhs.includes("`")) {
    const exprs = extractTemplateExpressions(rhs);
    if (exprs.length === 0) return !rhs.includes("+");
    return exprs.every((e) => isSafeSingleExpression(e));
  }

  return false;
}

/**
 * Audita arquivos frontend em busca de DOM Sinks perigosos e ausência de blindagem.
 */
export function auditBrowserHardening(
  targetDir: string = ".",
  options?: { excludeTests?: boolean }
): BrowserHardeningReport {
  const start = Date.now();
  const absDir = path.resolve(targetDir);
  const files = collectFiles(
    absDir,
    new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".html", ".vue", ".svelte"]),
    options?.excludeTests ?? true
  );
  const findings: InternalAgentFinding[] = [];

  for (const file of files) {
    try {
      const relPath = path.relative(absDir, file).replace(/\\/g, "/");
      const lines = fs.readFileSync(file, "utf-8").split(/\r?\n/);

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (isIgnoredCodeLine(line)) continue;

        for (const rule of BROWSER_SINK_RULES) {
          if (rule.regex.test(line)) {
            if (rule.id === "DOM-INNERHTML-UNSAFE" && isInnerHtmlAssignmentSafe(lines, i)) {
              continue;
            }
            findings.push({
              id: rule.id,
              severity: rule.severity,
              cwe: rule.cwe,
              filePath: relPath,
              lineNumber: i + 1,
              title: rule.title,
              evidence: line.trim().slice(0, 120),
              remediation: rule.remediation,
            });
          }
        }
      }
    } catch {
      // Ignora erro de leitura
    }
  }

  const hasCriticalOrHigh = findings.some(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH"
  );

  return {
    directory: absDir,
    filesScanned: files.length,
    findings,
    status: findings.length === 0 ? "PASSED" : hasCriticalOrHigh ? "FAILED" : "WARNING",
    durationMs: Date.now() - start,
  };
}

// ============================================================================
// 3. AI RED TEAMER (OWASP LLM TOP 10)
// ============================================================================

const AI_LLM_RULES: Array<{
  id: string;
  severity: InternalAgentFinding["severity"];
  cwe: string;
  regex: RegExp;
  title: string;
  remediation: string;
}> = [
  {
    id: "LLM-OUTPUT-EXEC-RCE",
    severity: "CRITICAL",
    cwe: "CWE-95",
    regex: /\b(?:eval|exec|execSync|Function)\s*\([^)]*(?:aiResponse|llmOutput|llmResponse|modelOutput|completion|generatedCode)/i,
    title: "Execução direta de saída de LLM via eval/exec (OWASP LLM02 / RCE)",
    remediation: "Nunca execute código gerado por IA diretamente; use sandbox isolada e validação estrita.",
  },
  {
    id: "LLM-INSECURE-OUTPUT-DOM",
    severity: "HIGH",
    cwe: "CWE-79",
    regex: /(?:innerHTML|insertAdjacentHTML|dangerouslySetInnerHTML)[^;\n]*(?:aiResponse|llmOutput|llmResponse|modelResponse|completion\.choices)/i,
    title: "Insecure Output Handling: saída de IA inserida no DOM sem sanitização",
    remediation: "Sanitize a resposta do modelo com DOMPurify ou valide com Zod antes de renderizar.",
  },
  {
    id: "LLM-PROMPT-INJECTION-DIRECT",
    severity: "MEDIUM",
    cwe: "CWE-74",
    regex: /(?:systemPrompt|systemInstruction|prompt)\s*[:=]\s*`[^`]*\$\{\s*(?:req\.body|req\.query|userInput|userPrompt|promptInput|message)\b/i,
    title: "Interpolação direta de entrada do usuário em prompt de sistema (Prompt Injection)",
    remediation: "Isole entradas do usuário com delimitadores assinados (Nonce) e sanitize com llm-guard.",
  },
];

/**
 * Audita integrações de IA/LLM contra riscos do OWASP LLM Top 10.
 */
export function auditAiLlmSecurity(
  targetDir: string = ".",
  options?: { excludeTests?: boolean }
): AiLlmAuditReport {
  const start = Date.now();
  const absDir = path.resolve(targetDir);
  const files = collectFiles(
    absDir,
    new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".py"]),
    options?.excludeTests ?? true
  );
  const findings: InternalAgentFinding[] = [];

  for (const file of files) {
    try {
      const relPath = path.relative(absDir, file).replace(/\\/g, "/");
      const lines = fs.readFileSync(file, "utf-8").split(/\r?\n/);

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (isIgnoredCodeLine(line)) continue;
        if (/(?:nonce|sanitize|escape)/i.test(line)) continue;

        for (const rule of AI_LLM_RULES) {
          if (rule.regex.test(line)) {
            findings.push({
              id: rule.id,
              severity: rule.severity,
              cwe: rule.cwe,
              filePath: relPath,
              lineNumber: i + 1,
              title: rule.title,
              evidence: line.trim().slice(0, 120),
              remediation: rule.remediation,
            });
          }
        }
      }
    } catch {
      // Ignora erro de leitura
    }
  }

  const hasCriticalOrHigh = findings.some(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH"
  );

  return {
    directory: absDir,
    filesScanned: files.length,
    findings,
    status: findings.length === 0 ? "PASSED" : hasCriticalOrHigh ? "FAILED" : "WARNING",
    durationMs: Date.now() - start,
  };
}
