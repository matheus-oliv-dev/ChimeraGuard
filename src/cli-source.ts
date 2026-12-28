#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { auditUniversalEndpoint } from "./scanner/universal-web-scanner.ts";
import { startDashboardServer } from "./server/web-server.ts";
import {
  auditDomainDnsSecurity,
  scanDirectoryForSecrets,
  auditJwtToken,
  discoverSubdomains,
  calculatePasswordEntropy,
  detectWaf,
  scanHostCriticalPorts,
  validateTargetScope,
  loadObsidianConfig,
  generateDefaultConfigFile,
  analyzeSslTls,
  fingerprintTechStack,
  analyzeHttpMethods,
  detectOpenRedirects,
  convertSecretReportToSarif,
  generateHtmlSecurityReport,
  checkCachedUpdateSync,
  triggerBackgroundUpdateCheck,
  analyzeOriginLeak,
  analyzePhpAndWebVulnerabilities,
  syncThreatIntelDb,
  auditProjectDependencies,
  convertDependencyReportToSarif,
  auditProjectInfra,
  auditDatabaseSecurity,
  runUnifiedSquadAudit,
  convertInfraReportToSarif,
  convertSquadReportToSarif,
  generateCycloneDxSbom,
  detectInstalledExternalTools,
  runExternalAdapters,
  convertAdaptersReportToSarif,
  auditRepoTrust,
  convertRepoTrustReportToSarif,
  startMcpStdioServer,
  loadThreatFeed,
  syncThreatFeed,
  filterThreatFeed,
  appendOcsfAuditEvent,
  readOcsfAuditEvents,
  verifyAuditLogChain,
  resolveAuditLogPath,
  generateMcpLockfile,
  verifyMcpLockfile,
  detectPlatformInfo,
  getMcpClientConfigPaths,
  resolveExecutable,
  createTask,
  listTasks,
  getTask,
  runTask,
  approveTaskSteps,
  pauseTask,
  archiveTask,
  retestTask,
  loadAssetGraph,
  listExplorationGraphs,
  computeCoverageMatrix,
  queryAssetContext,
  TASK_PLAYBOOKS,
  runApiBoundaryProbe,
  runWebCanaryProbe,
  runRateLimitResilienceProbe,
  generateBlueCountermeasureForFinding,
  buildPurpleTeamScorecard,
  exportSigmaBundleYaml,
  getTaskPurpleScorecard,
  generateControlledLabConfig,
  createControlledLabServer,
  type DependencyAuditReport,
  type SquadAgentId,
  type ExternalToolName,
  type FeedSourceId,
  type SourceTrustTier,
  type TaskCategory,
  type TaskEngineId,
  type TaskStatus,
  type LgpdLegalBasis,
  type RedProbeReport,
} from "./lib/security/index.ts";
import { runPolyglotAudit } from "./agents/polyglot/engine.ts";

function isRunningInSea(): boolean {
  try {
    const proc = process as unknown as {
      getBuiltinModule?: (id: string) => { isSea?: () => boolean };
    };
    return proc.getBuiltinModule?.("node:sea")?.isSea?.() === true;
  } catch {
    return false;
  }
}

const CLI_VERSION = "2.0.0";
const args = process.argv.slice(2);
const command = args[0] || (isRunningInSea() ? "dashboard" : "help");

const USE_COLOR = detectPlatformInfo().supportsColor;

const ANSI = USE_COLOR
  ? {
      reset: "\x1b[0m",
      bold: "\x1b[1m",
      green: "\x1b[32m",
      yellow: "\x1b[33m",
      red: "\x1b[31m",
      cyan: "\x1b[36m",
      gray: "\x1b[90m",
      magenta: "\x1b[35m",
    }
  : {
      reset: "",
      bold: "",
      green: "",
      yellow: "",
      red: "",
      cyan: "",
      gray: "",
      magenta: "",
    };

function printBanner() {
  const isLegacyInvoked = (process.argv[1] || "").toLowerCase().includes("obsidiansec");
  if (isLegacyInvoked && !args.includes("--json") && !args.includes("--sarif") && !args.some((a) => a.startsWith("--format="))) {
    console.log(`${ANSI.yellow}⚡ NOTICE: ObsidianSec has officially evolved into ChimeraGuard!${ANSI.reset}`);
    console.log(`${ANSI.yellow}   Both commands work, but 'npx chimeraguard' is now the official CLI.${ANSI.reset}\n`);
  }

  console.log(`
${ANSI.bold}${ANSI.cyan}╔══════════════════════════════════════════════════════════════════════╗
║    🛡️  CHIMERAGUARD CLI // DEVSECOPS & DEFENSE ARSENAL 2026           ║
║    (Formerly ObsidianSec · Multi-Vector Security Guardian)           ║
╚══════════════════════════════════════════════════════════════════════╝${ANSI.reset}
`);

  if (!args.includes("--json") && !args.includes("--sarif") && !args.some((a) => a.startsWith("--format="))) {
    const cachedUpdate = checkCachedUpdateSync(CLI_VERSION);
    if (cachedUpdate) console.log(cachedUpdate);
    triggerBackgroundUpdateCheck(CLI_VERSION);
  }
}

async function runAudit() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}❌ Erro: URL alvo não especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec audit <url> [--min-grade=A] [--json]${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  const config = loadObsidianConfig();

  // Validação de Perímetro e Escopo Autorizado
  const scope = validateTargetScope(targetUrl, config);
  if (!scope.allowed) {
    if (isJson) {
      console.log(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }, null, 2));
    } else {
      printBanner();
      console.error(`${ANSI.red}🚫 [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
      console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}`);
      console.log(`Para autorizar este alvo, adicione-o ao 'scope.allowlist' em ${ANSI.bold}obsidiansec.config.json${ANSI.reset}.\n`);
    }
    process.exit(1);
  }

  const minGradeArg = args.find((a) => a.startsWith("--min-grade="));
  const minGrade = minGradeArg ? minGradeArg.split("=")[1].toUpperCase() : "B";

  if (!isJson) printBanner();
  if (!isJson) console.log(`🔍 [1/2] Disparando sondagem tática de borda em ${ANSI.bold}${targetUrl}${ANSI.reset}...`);

  try {
    const report = await auditUniversalEndpoint(targetUrl);
    
    // Cálculo de Score
    let score = 0;
    const h = report.securityHeaders;
    if (h.csp.present) score += h.csp.isReportOnly ? 15 : 30;
    if (h.xFrameOptions.present) score += 20;
    if (h.hsts.present) score += 20;
    if (h.xContentTypeOptions.present) score += 15;
    if (h.permissionsPolicy.present) score += 15;
    score = Math.min(100, score);

    let grade = "F";
    if (score >= 85) grade = "A+";
    else if (score >= 70) grade = "A";
    else if (score >= 50) grade = "B";
    else if (score >= 30) grade = "C";

    const isHtml = args.includes("--html") || args.includes("--report=html") || args.some((a) => a.startsWith("--html="));
    const htmlArg = args.find((a) => a.startsWith("--html="));
    const htmlPath = htmlArg ? htmlArg.split("=")[1] : "obsidiansec-report.html";

    if (isHtml) {
      const htmlContent = generateHtmlSecurityReport(report, score, grade);
      fs.writeFileSync(path.resolve(process.cwd(), htmlPath), htmlContent, "utf-8");
      console.log(`\n${ANSI.green}📄 Relatório Executivo HTML gerado com sucesso em:${ANSI.reset} ${htmlPath}`);
    }

    if (isJson) {
      console.log(JSON.stringify({ ...report, score, grade }, null, 2));
      process.exit(0);
    }

    const gradeColor = (grade === "A+" || grade === "A") ? ANSI.green : grade === "B" ? ANSI.yellow : ANSI.red;

    console.log(`\n======================================================================`);
    console.log(`📊 RESULTADO DA AUDITORIA DE SEGURANÇA`);
    console.log(`======================================================================`);
    console.log(`• Alvo Auditado:           ${report.targetUrl}`);
    console.log(`• Servidor / Borda:        ${report.serverDetected}`);
    console.log(`• Score de Blindagem:      ${score} / 100`);
    console.log(`• Nota Final:              ${gradeColor}${ANSI.bold}GRADE ${grade}${ANSI.reset}`);
    console.log(`• Status:                  ${report.overallStatus === "SECURE" ? ANSI.green + "SEGURO" : ANSI.yellow + "AÇÃO REQUERIDA"}${ANSI.reset}`);
    console.log(`• Cadeia de Ataque:        ${report.attackChain.riskSummary}`);
    console.log(`======================================================================\n`);

    console.log(`🛡️  CONTROLES DE BORDA:`);
    console.log(`  [${h.csp.present ? ANSI.green + "✓" : ANSI.red + "✗"}${ANSI.reset}] Content-Security-Policy (CSP)`);
    console.log(`  [${h.xFrameOptions.present ? ANSI.green + "✓" : ANSI.red + "✗"}${ANSI.reset}] X-Frame-Options (Anti-Clickjacking)`);
    console.log(`  [${h.hsts.present ? ANSI.green + "✓" : ANSI.red + "✗"}${ANSI.reset}] Strict-Transport-Security (HSTS)`);
    console.log(`  [${h.xContentTypeOptions.present ? ANSI.green + "✓" : ANSI.red + "✗"}${ANSI.reset}] X-Content-Type-Options (nosniff)`);
    console.log(`  [${h.permissionsPolicy.present ? ANSI.green + "✓" : ANSI.red + "✗"}${ANSI.reset}] Permissions-Policy`);
    console.log(`\n======================================================================\n`);

    // Quality Gate Check para CI/CD
    const gradeRanks = { "A+": 5, "A": 4, "B": 3, "C": 2, "F": 1, "ERR": 0 };
    const currentRank = gradeRanks[grade] || 0;
    const requiredRank = gradeRanks[minGrade] || 3;

    if (currentRank < requiredRank) {
      console.error(`${ANSI.red}❌ [CI/CD Quality Gate]: Reprovado! A nota ${grade} é inferior à nota mínima exigida (${minGrade}).${ANSI.reset}\n`);
      process.exit(1);
    }

    console.log(`${ANSI.green}✅ [CI/CD Quality Gate]: Aprovado com sucesso! O deploy atende aos requisitos de segurança.${ANSI.reset}\n`);
    process.exit(0);
  } catch (err) {
    console.error(`\n${ANSI.red}❌ Falha na auditoria:${ANSI.reset} ${err.message}\n`);
    process.exit(1);
  }
}

async function runDns() {
  const domain = args[1];
  if (!domain) {
    console.error(`${ANSI.red}❌ Erro: Domínio não especificado.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec dns <dominio>${ANSI.reset}`);
    process.exit(1);
  }

  const config = loadObsidianConfig();
  const scope = validateTargetScope(domain, config);
  if (!scope.allowed) {
    printBanner();
    console.error(`${ANSI.red}🚫 [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
    console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}\n`);
    process.exit(1);
  }

  printBanner();
  console.log(`🔍 Consultando registros DNS e Anti-Phishing para ${ANSI.bold}${domain}${ANSI.reset}...\n`);

  try {
    const report = await auditDomainDnsSecurity(domain);
    console.log(`• Domínio:             ${report.domain}`);
    console.log(`• Score de Email:      ${report.emailSecurityScore} / 100`);
    console.log(`• Status:              ${report.overallStatus === "SECURE" ? ANSI.green + "SEGURO" : ANSI.yellow + "ALERTA"}${ANSI.reset}`);
    console.log(`• SPF:                 ${report.spf.present ? ANSI.green + "ATIVO (" + report.spf.qualifier + ")" : ANSI.red + "AUSENTE"}${ANSI.reset}`);
    console.log(`• DMARC:               ${report.dmarc.present ? ANSI.green + "ATIVO (p=" + report.dmarc.policy + ")" : ANSI.red + "AUSENTE"}${ANSI.reset}`);
    console.log(`• DNSSEC:              ${report.dnssecActive ? ANSI.green + "ATIVO" : ANSI.gray + "INATIVO"}${ANSI.reset}`);
    console.log(`\n======================================================================\n`);
  } catch (err) {
    console.error(`\n${ANSI.red}❌ Falha na auditoria DNS:${ANSI.reset} ${err.message}\n`);
  }
}

async function runScanDir() {
  const dirInput = args.find((a) => !a.startsWith("-") && a !== "scan-dir" && a !== "scan" && a !== "sast") || process.cwd();
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=")[1] : null;

  if (!isJson && !isSarif) printBanner();
  if (!isJson && !isSarif) console.log(`🔍 Varrendo arquivos e caçando segredos em ${ANSI.bold}${dirInput}${ANSI.reset}...\n`);

  const report = scanDirectoryForSecrets(dirInput);

  // Exportação SARIF v2.1.0 para GitHub Code Scanning / SonarQube
  if (isSarif) {
    const sarifDoc = convertSecretReportToSarif(report);
    const serialized = JSON.stringify(sarifDoc, null, 2);

    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório SARIF v2.1.0 gerado com sucesso em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(report.isClean ? 0 : 1);
  }

  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(report.isClean ? 0 : 1);
  }

  if (outputPath) {
    fs.writeFileSync(path.resolve(process.cwd(), outputPath), JSON.stringify(report, null, 2), "utf-8");
    console.log(`${ANSI.green}📁 Cópia do relatório salva em:${ANSI.reset} ${outputPath}\n`);
  }

  console.log(`======================================================================`);
  console.log(`📊 RELATÓRIO DO CAÇADOR DE SEGREDOS & SAST LOCAL`);
  console.log(`======================================================================`);
  console.log(`• Arquivos Analisados:     ${report.totalFilesScanned}`);
  console.log(`• Duração:                 ${report.scanDurationMs}ms`);
  console.log(`• Vulnerabilidades:        ${report.isClean ? ANSI.green + "0 (LIMPO)" : ANSI.red + report.findings.length + " ENCONTRADAS"}${ANSI.reset}`);
  console.log(`• Críticas:                ${report.criticalCount > 0 ? ANSI.red + report.criticalCount : ANSI.green + "0"}${ANSI.reset}`);
  console.log(`• Altas:                   ${report.highCount > 0 ? ANSI.yellow + report.highCount : ANSI.green + "0"}${ANSI.reset}`);
  console.log(`======================================================================\n`);

  if (report.findings.length > 0) {
    console.log(`⚠️  VULNERABILIDADES DETECTADAS:`);
    report.findings.forEach((f, idx) => {
      const color = f.severity === "CRITICAL" ? ANSI.red : ANSI.yellow;
      console.log(`\n  [#${idx + 1}] ${color}${ANSI.bold}[${f.severity}] ${f.description}${ANSI.reset}`);
      console.log(`      📁 Arquivo: ${ANSI.cyan}${f.filePath}:${f.lineNumber}${ANSI.reset}`);
      console.log(`      🔍 Trecho:  ${ANSI.gray}${f.snippet}${ANSI.reset}`);
    });
    console.log(`\n${ANSI.red}❌ [SAST Gate]: Foram encontrados segredos sensíveis no código. Remova-os antes de publicar!${ANSI.reset}\n`);
    process.exit(1);
  } else {
    console.log(`${ANSI.green}✅ [SAST Gate]: Nenhum segredo ou credencial vazada detectada no código!${ANSI.reset}\n`);
    process.exit(0);
  }
}

async function runJwt() {
  const token = args[1];
  if (!token) {
    console.error(`${ANSI.red}❌ Erro: Token JWT não especificado.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec jwt <token>${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  const report = auditJwtToken(token);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.status === "CRITICAL" ? 1 : 0);
  }

  printBanner();
  console.log(`🎟️ AUDITORIA DE SEGURANÇA DE TOKEN JWT\n`);

  if (!report.isValidStructure) {
    console.error(`${ANSI.red}❌ Formato inválido de JWT.${ANSI.reset}`);
    report.issues.forEach((i) => console.log(`  - ${i.message}`));
    process.exit(1);
  }

  const statusColor = report.status === "SECURE" ? ANSI.green : report.status === "WARNING" ? ANSI.yellow : ANSI.red;

  console.log(`• Algoritmo:           ${ANSI.bold}${report.algorithm}${ANSI.reset}`);
  console.log(`• Score de Segurança:  ${report.securityScore} / 100`);
  console.log(`• Status:              ${statusColor}${ANSI.bold}${report.status}${ANSI.reset}`);
  console.log(`• Assinatura Presente: ${report.signaturePresent ? ANSI.green + "SIM" : ANSI.red + "NÃO (alg: none)"}${ANSI.reset}`);
  console.log(`• Expiração:           ${report.hasExpiration ? (report.isExpired ? ANSI.red + "EXPIRADO" : ANSI.green + "VÁLIDO") : ANSI.yellow + "SEM EXPIRAÇÃO"}${ANSI.reset}`);

  console.log(`\n📜 HEADER DECODIFICADO:`);
  console.log(JSON.stringify(report.header, null, 2));

  console.log(`\n📦 PAYLOAD (CLAIMS):`);
  console.log(JSON.stringify(report.payload, null, 2));

  if (report.issues.length > 0) {
    console.log(`\n⚠️  RISCOS DETECTADOS:`);
    report.issues.forEach((iss) => {
      const color = iss.severity === "CRITICAL" ? ANSI.red : iss.severity === "HIGH" ? ANSI.yellow : ANSI.gray;
      console.log(`  ${color}[${iss.severity}] ${iss.message}${ANSI.reset}`);
    });
  }

  console.log(`\n======================================================================\n`);
  process.exit(report.status === "CRITICAL" ? 1 : 0);
}

async function runSubdomains() {
  const domain = args[1];
  if (!domain) {
    console.error(`${ANSI.red}❌ Erro: Domínio não especificado.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec subdomains <dominio>${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`🌐 Buscando subdomínios via Certificate Transparency Logs para ${ANSI.bold}${domain}${ANSI.reset}...\n`);

  const report = await discoverSubdomains(domain);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(0);
  }

  console.log(`======================================================================`);
  console.log(`📊 SUPERFÍCIE DE ATAQUE PASSIVA (SUBDOMÍNIOS)`);
  console.log(`======================================================================`);
  console.log(`• Domínio Alvo:        ${report.domain}`);
  console.log(`• Total Descoberto:    ${ANSI.bold}${report.totalFound} subdomínios únicos${ANSI.reset}`);
  console.log(`• Fonte:               ${report.source}`);
  console.log(`• Duração:             ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  if (report.subdomains.length > 0) {
    report.subdomains.forEach((s) => console.log(`  ${ANSI.cyan}•${ANSI.reset} ${s}`));
  } else {
    console.log(`  Nenhum subdomínio adicional encontrado nos registros públicos.`);
  }

  console.log(`\n======================================================================\n`);
}

async function runEntropy() {
  const password = args[1];
  if (!password) {
    console.error(`${ANSI.red}❌ Erro: Senha não especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec entropy <senha>${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  const entropy = calculatePasswordEntropy(password);

  if (isJson) {
    console.log(JSON.stringify(entropy, null, 2));
    process.exit(0);
  }

  printBanner();
  console.log(`🔑 CALCULADORA DE ENTROPIA SHANNON & HASHCAT\n`);

  const strengthColor = entropy.strengthCategory === "VERY_STRONG" || entropy.strengthCategory === "STRONG" ? ANSI.green : entropy.strengthCategory === "FAIR" ? ANSI.yellow : ANSI.red;

  console.log(`• Tamanho da Senha:    ${entropy.length} caracteres`);
  console.log(`• Bits de Entropia:    ${ANSI.bold}${entropy.entropyBits} bits${ANSI.reset}`);
  console.log(`• Charset Estimado:    ${entropy.charsetSize} símbolos`);
  console.log(`• Nível de Força:      ${strengthColor}${ANSI.bold}${entropy.strengthCategory}${ANSI.reset}`);
  console.log(`• Tempo Estimado GPU:  ${ANSI.bold}${entropy.estimatedCrackTimeGpuCluster}${ANSI.reset} (Cluster RTX 4090 / Hashcat)`);
  console.log(`\n======================================================================\n`);
}

async function runWaf() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}❌ Erro: URL alvo não especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec waf <url>${ANSI.reset}`);
    process.exit(1);
  }

  const config = loadObsidianConfig();
  const scope = validateTargetScope(targetUrl, config);
  if (!scope.allowed) {
    printBanner();
    console.error(`${ANSI.red}🚫 [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
    console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}\n`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`🛡️  Inspecionando assinaturas de WAF e Firewall de Borda para ${ANSI.bold}${targetUrl}${ANSI.reset}...\n`);

  const report = await detectWaf(targetUrl);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(0);
  }

  const statusColor = report.detected ? ANSI.green : ANSI.yellow;

  console.log(`======================================================================`);
  console.log(`📊 DETECTOR DE WAF // WEB APPLICATION FIREWALL (WAFW00F ENGINE)`);
  console.log(`======================================================================`);
  console.log(`• Alvo:                ${report.targetUrl}`);
  console.log(`• Status do WAF:       ${statusColor}${ANSI.bold}${report.detected ? "ATIVO & DETECTADO" : "NÃO DETECTADO"}${ANSI.reset}`);
  console.log(`• Firewall / Shield:   ${ANSI.bold}${report.wafName}${ANSI.reset}`);
  console.log(`• Fabricante / Vendor: ${report.vendor}`);
  console.log(`• Nível de Confiança:  ${report.confidence}`);
  console.log(`• Fase de Detecção:    ${report.detectionPhase}`);
  console.log(`• Duração:             ${report.durationMs}ms`);
  console.log(`• Recomendação:        ${report.recommendation}`);
  console.log(`======================================================================\n`);

  if (report.indicators.length > 0) {
    console.log(`🔍 EVIDÊNCIAS E ASSINATURAS IDENTIFICADAS:`);
    report.indicators.forEach((ind) => console.log(`  ${ANSI.cyan}•${ANSI.reset} ${ind}`));
  }

  console.log(`\n======================================================================\n`);
}

async function runPorts() {
  const host = args[1];
  if (!host) {
    console.error(`${ANSI.red}❌ Erro: Host / IP alvo não especificado.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec ports <host>${ANSI.reset}`);
    process.exit(1);
  }

  const config = loadObsidianConfig();
  const scope = validateTargetScope(host, config);
  if (!scope.allowed) {
    printBanner();
    console.error(`${ANSI.red}🚫 [SCOPE GUARD]: Auditoria de portas bloqueada!${ANSI.reset}`);
    console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}\n`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`🚪 [Nmap Engine] Auditando 12 portas críticas e caçando bancos de dados em ${ANSI.bold}${host}${ANSI.reset}...\n`);

  const report = await scanHostCriticalPorts(host);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.overallVerdict === "CRITICAL" ? 1 : 0);
  }

  const verdictColor = report.overallVerdict === "SECURE" ? ANSI.green : report.overallVerdict === "WARNING" ? ANSI.yellow : ANSI.red;

  console.log(`======================================================================`);
  console.log(`📊 RELATÓRIO DE AUDITORIA DE PORTAS CRÍTICAS & SERVIÇOS EXPOSTOS`);
  console.log(`======================================================================`);
  console.log(`• Host Auditado:       ${report.targetHost}`);
  console.log(`• Portas Analisadas:   ${report.totalScanned}`);
  console.log(`• Portas Abertas:      ${report.openCount > 0 ? ANSI.yellow + report.openCount : ANSI.green + "0"}${ANSI.reset}`);
  console.log(`• Exposição Crítica:   ${report.criticalExposuresCount > 0 ? ANSI.red + report.criticalExposuresCount + " (RISCO GRAVE)" : ANSI.green + "0 (LIMPO)"}${ANSI.reset}`);
  console.log(`• Diagnóstico:         ${verdictColor}${ANSI.bold}${report.overallVerdict}${ANSI.reset}`);
  console.log(`• Duração:             ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  console.log(`📋 RESULTADO POR PORTA AUDITADA:`);
  report.results.forEach((r) => {
    const statusBadge = r.status === "OPEN" ? ANSI.red + "[OPEN]" : r.status === "FILTERED" ? ANSI.green + "[FILTERED]" : ANSI.gray + "[CLOSED]";
    console.log(`  ${statusBadge}${ANSI.reset} ${ANSI.bold}Porta ${r.port}/TCP${ANSI.reset} - ${r.service} (${r.responseTimeMs}ms)`);
    if (r.status === "OPEN" && (r.riskLevel === "CRITICAL" || r.riskLevel === "HIGH")) {
      console.log(`      ⚠️  ${ANSI.red}${ANSI.bold}RISCO:${ANSI.reset} ${r.exposureRisk}`);
      console.log(`      💡 ${ANSI.cyan}Mitigação:${ANSI.reset} ${r.mitigation}`);
    }
  });

  console.log(`\n======================================================================\n`);
  process.exit(report.overallVerdict === "CRITICAL" ? 1 : 0);
}

async function runSsl() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}❌ Erro: URL alvo não especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec ssl <url>${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`🔒 Inspecionando certificado SSL/TLS e criptografia para ${ANSI.bold}${targetUrl}${ANSI.reset}...\n`);

  const report = await analyzeSslTls(targetUrl);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.valid ? 0 : 1);
  }

  const gradeColor = report.grade === "A+" || report.grade === "A" ? ANSI.green : report.grade === "B" ? ANSI.yellow : ANSI.red;

  console.log(`======================================================================`);
  console.log(`📊 RELATÓRIO DE AUDITORIA SSL/TLS (SSL LABS ENGINE)`);
  console.log(`======================================================================`);
  console.log(`• Alvo Auditado:       ${report.targetUrl}`);
  console.log(`• Emissor (CA):        ${report.issuer}`);
  console.log(`• Sujeito (CN):        ${report.subject}`);
  console.log(`• Protocolo:           ${report.protocol}`);
  console.log(`• Algoritmo de Ass.:   ${report.signatureAlgorithm}`);
  console.log(`• Nota TLS:            ${gradeColor}${ANSI.bold}GRADE ${report.grade}${ANSI.reset}`);
  console.log(`• Status:              ${report.valid ? ANSI.green + "VÁLIDO & CONFIÁVEL" : ANSI.red + "INVÁLIDO / RISCO"}${ANSI.reset}`);
  console.log(`• Expiração:           ${report.validTo} (${report.daysUntilExpiry} dias restantes)`);
  console.log(`• Auto-assinado:       ${report.isSelfSigned ? ANSI.red + "SIM (RISCO)" : ANSI.green + "NÃO"}${ANSI.reset}`);
  console.log(`• Duração:             ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  if (report.subjectAltNames.length > 0) {
    console.log(`🌐 NOMES ALTERNATIVOS DO SUJEITO (SAN):`);
    report.subjectAltNames.slice(0, 10).forEach((san) => console.log(`  ${ANSI.cyan}•${ANSI.reset} ${san}`));
    if (report.subjectAltNames.length > 10) console.log(`  ... e mais ${report.subjectAltNames.length - 10} domínios.`);
    console.log("");
  }

  if (report.issues.length > 0) {
    console.log(`⚠️  VULNERABILIDADES & ALERTAS DE CERTIFICADO:`);
    report.issues.forEach((iss) => {
      const color = iss.severity === "CRITICAL" ? ANSI.red : iss.severity === "HIGH" ? ANSI.yellow : ANSI.gray;
      console.log(`  ${color}[${iss.severity}] ${iss.message}${ANSI.reset}`);
    });
    console.log(`\n======================================================================\n`);
  }

  process.exit(report.valid ? 0 : 1);
}

async function runTech() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}❌ Erro: URL alvo não especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec tech <url>${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`🧬 Identificando stack de tecnologias (Wappalyzer Engine) em ${ANSI.bold}${targetUrl}${ANSI.reset}...\n`);

  const report = await fingerprintTechStack(targetUrl);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(0);
  }

  console.log(`======================================================================`);
  console.log(`📊 SUPERFÍCIE DE TECNOLOGIAS & FINGERPRINTING DE STACK`);
  console.log(`======================================================================`);
  console.log(`• Alvo Auditado:       ${report.targetUrl}`);
  console.log(`• Servidor Web:        ${report.serverHeader}`);
  console.log(`• X-Powered-By:        ${report.poweredBy}`);
  console.log(`• Total Identificado:  ${ANSI.bold}${report.totalDetected} tecnologias${ANSI.reset}`);
  console.log(`• Duração:             ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  if (report.detections.length > 0) {
    console.log(`🛠️  TECNOLOGIAS DETECTADAS:`);
    report.detections.forEach((t) => {
      console.log(`  ${ANSI.cyan}•${ANSI.reset} ${ANSI.bold}${t.name}${ANSI.reset} [${t.category}] (Confiança: ${t.confidence})`);
      console.log(`      🔍 Evidência: ${ANSI.gray}${t.evidence}${ANSI.reset}`);
    });
  } else {
    console.log(`  Nenhuma tecnologia identificável explicitamente (Ofuscação ativa).`);
  }

  console.log(`\n======================================================================\n`);
}

async function runMethods() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}❌ Erro: URL alvo não especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec methods <url>${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`📡 Enumerando métodos HTTP e testando verbos perigosos em ${ANSI.bold}${targetUrl}${ANSI.reset}...\n`);

  const report = await analyzeHttpMethods(targetUrl);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.overallStatus === "CRITICAL" ? 1 : 0);
  }

  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;

  console.log(`======================================================================`);
  console.log(`📊 RELATÓRIO DE ENUMERAÇÃO DE MÉTODOS HTTP`);
  console.log(`======================================================================`);
  console.log(`• Alvo:                ${report.targetUrl}`);
  console.log(`• Métodos Permitidos:  ${ANSI.bold}${report.allowedMethods.join(", ")}${ANSI.reset}`);
  console.log(`• Métodos Perigosos:   ${report.riskyMethods.length > 0 ? ANSI.red + report.riskyMethods.join(", ") : ANSI.green + "NENHUM EXPOSTO"}${ANSI.reset}`);
  console.log(`• Diagnóstico Geral:   ${statusColor}${ANSI.bold}${report.overallStatus}${ANSI.reset}`);
  console.log(`• Duração:             ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  console.log(`📋 RESULTADO POR MÉTODO:`);
  report.results.forEach((m) => {
    const badge = m.risky ? ANSI.red + "[PERIGO]" : m.allowed ? ANSI.green + "[PERMITIDO]" : ANSI.gray + "[BLOQUEADO]";
    console.log(`  ${badge}${ANSI.reset} ${ANSI.bold}${m.method}${ANSI.reset} (HTTP ${m.statusCode}) — ${m.description}`);
  });

  console.log(`\n======================================================================\n`);
  process.exit(report.overallStatus === "CRITICAL" ? 1 : 0);
}

async function runRedirects() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}❌ Erro: URL alvo não especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec redirects <url>${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`🔀 Caçando Open Redirects (OWASP CWE-601) em ${ANSI.bold}${targetUrl}${ANSI.reset}...\n`);

  const report = await detectOpenRedirects(targetUrl);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.vulnerableCount > 0 ? 1 : 0);
  }

  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;

  console.log(`======================================================================`);
  console.log(`📊 DETECTOR DE OPEN REDIRECT (OWASP CWE-601)`);
  console.log(`======================================================================`);
  console.log(`• Alvo:                ${report.targetUrl}`);
  console.log(`• Parâmetros Testados: ${report.totalTested}`);
  console.log(`• Vulnerabilidades:    ${report.vulnerableCount > 0 ? ANSI.red + report.vulnerableCount + " VULNERÁVEL" : ANSI.green + "0 (SEGURO)"}${ANSI.reset}`);
  console.log(`• Diagnóstico:         ${statusColor}${ANSI.bold}${report.overallStatus}${ANSI.reset}`);
  console.log(`• Duração:             ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  if (report.results.length > 0) {
    console.log(`🔍 REDIRECIONAMENTOS IDENTIFICADOS:`);
    report.results.forEach((r) => {
      const color = r.isOpenRedirect ? ANSI.red : ANSI.yellow;
      console.log(`  ${color}• Parâmetro: '${r.parameter}'${ANSI.reset} -> ${r.redirectedTo}`);
    });
  } else {
    console.log(`  Nenhum redirecionamento aberto detectado nos parâmetros comuns.`);
  }

  console.log(`\n======================================================================\n`);
  process.exit(report.vulnerableCount > 0 ? 1 : 0);
}

async function runOrigin() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}❌ Erro: Domínio ou URL alvo não especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec origin <url|dominio>${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`🔍 Caçando vazamentos de IP real e bypass de CDN/WAF em ${ANSI.bold}${targetUrl}${ANSI.reset}...\n`);

  const report = await analyzeOriginLeak(targetUrl);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.overallStatus === "CRITICAL_BYPASS" ? 1 : 0);
  }

  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;

  console.log(`======================================================================`);
  console.log(`📊 DETECTOR DE ORIGIN BYPASS & VAZAMENTO DE IP REAL`);
  console.log(`======================================================================`);
  console.log(`• Domínio Analisado:    ${report.targetDomain}`);
  console.log(`• Protegido por CDN:    ${report.isBehindProxyOrCdn ? ANSI.green + "SIM (" + report.proxyProvider + ")" : ANSI.yellow + "NÃO (ORIGEM DIRETA)"}${ANSI.reset}`);
  console.log(`• IPs Públicos (Borda): ${report.primaryIps.join(", ") || "Nenhum"}`);
  console.log(`• Risco de Bypass:      ${statusColor}${ANSI.bold}${report.riskScore}/100 [${report.overallStatus}]${ANSI.reset}`);
  console.log(`• Duração da Análise:   ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  console.log(`📋 VETORES INSPECIONADOS:`);
  console.log(`  • Registros SPF/TXT:    ${report.testedVectors.spfIpsFound.length > 0 ? ANSI.yellow + report.testedVectors.spfIpsFound.join(", ") : ANSI.green + "Nenhum IP exposto"}${ANSI.reset}`);
  console.log(`  • Servidores de E-mail:  ${report.testedVectors.mxHostsFound.length > 0 ? report.testedVectors.mxHostsFound.join(", ") : "Nenhum MX detectado"}`);
  console.log(`  • Subdomínios Testados:  ${report.testedVectors.subdomainsProbed} sondados (${report.testedVectors.subdomainsExposed.length > 0 ? ANSI.red + report.testedVectors.subdomainsExposed.length + " expostos fora da CDN" : ANSI.green + "Todos protegidos"}${ANSI.reset})`);

  if (report.candidateOriginIps.length > 0) {
    console.log(`\n🎯 CANDIDATOS A IP REAL DE ORIGEM:`);
    report.candidateOriginIps.forEach((c) => {
      const matchBadge = c.virtualHostMatch ? ANSI.red + " [CONFIRMADO: VIRTUAL HOST MATCH]" : "";
      console.log(`  • IP: ${ANSI.bold}${c.ip}${ANSI.reset} | Vetor: ${c.sourceVector} ${c.discoveredHost ? "(" + c.discoveredHost + ")" : ""}${matchBadge}`);
    });
  }

  if (report.confirmedBypassIps.length > 0) {
    console.log(`\n${ANSI.red}🚨 ALERTA CRÍTICO: Vazamento de origem confirmado!${ANSI.reset}`);
    console.log(`O servidor físico responde diretamente em ${report.confirmedBypassIps.join(", ")}, permitindo que atacantes ignorem 100% da Cloudflare/WAF.`);
  }

  console.log(`\n🛡️  PATCH RECOMENDADO DE FIREWALL (UFW / NGINX):`);
  console.log(`  Para fechar conexões diretas na porta 443 e aceitar tráfego apenas da Cloudflare:`);
  console.log(`${ANSI.cyan}  sudo ufw default deny incoming\n  sudo ufw allow from 173.245.48.0/20 to any port 443 proto tcp\n  sudo ufw deny 443/tcp\n  sudo ufw reload${ANSI.reset}`);

  console.log(`\n======================================================================\n`);
  process.exit(report.overallStatus === "CRITICAL_BYPASS" ? 1 : 0);
}

async function runPhpAndVulns() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}❌ Erro: URL alvo não especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx chimeraguard php <url> [--json]${ANSI.reset} ou ${ANSI.bold}npx chimeraguard vulns <url>${ANSI.reset}`);
    process.exit(1);
  }

  const isJson = args.includes("--json");
  const config = loadObsidianConfig();
  const scope = validateTargetScope(targetUrl, config);
  if (!scope.allowed) {
    if (isJson) {
      console.log(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }, null, 2));
    } else {
      printBanner();
      console.error(`${ANSI.red}🚫 [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
      console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}`);
    }
    process.exit(1);
  }

  if (!isJson) {
    printBanner();
    console.log(`🐘 Auditando vulnerabilidades críticas de PHP (CVE-2024-4577 / EOL), CVEs de Servidor e Exposições em ${ANSI.bold}${targetUrl}${ANSI.reset}...\n`);
  }

  const report = await analyzePhpAndWebVulnerabilities(targetUrl);

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.overallStatus === "CRITICAL" ? 1 : 0);
  }

  const statusColor =
    report.overallStatus === "SECURE"
      ? ANSI.green
      : report.overallStatus === "WARNING"
        ? ANSI.yellow
        : ANSI.red;

  console.log(`======================================================================`);
  console.log(`${ANSI.bold}📊 AUDITORIA DE VULNERABILIDADES PHP, CVEs & EXPOSIÇÃO DE BORDA${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Alvo Auditado:       ${report.targetUrl}`);
  console.log(`• Runtime PHP:         ${report.phpDetected ? ANSI.yellow + "DETECTADO" + (report.phpVersion ? ` (v${report.phpVersion})` : " (Versão Oculta)") : ANSI.green + "Não Identificado / Oculto"}${ANSI.reset}`);
  if (report.phpVersion) {
    console.log(`• Ciclo de Vida PHP:   ${report.phpIsEol ? ANSI.red + "END-OF-LIFE (SEM SUPORTE DE SEGURANÇA)" : ANSI.green + "SUPORTADO"}${ANSI.reset}`);
  }
  console.log(`• Servidor Web:        ${report.serverBanner}`);
  console.log(`• X-Powered-By:        ${report.poweredByBanner}`);
  console.log(`• Sistema Operacional: ${report.osHint}`);
  console.log(`• security.txt (9116): ${report.securityTxtPresent ? ANSI.green + "PRESENTE" : ANSI.yellow + "AUSENTE"}${ANSI.reset}`);
  console.log(`• Nota de Blindagem:   ${statusColor}${ANSI.bold}GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100 - ${report.overallStatus})${ANSI.reset}`);
  console.log(`• Duração:             ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  if (report.cveFindings.length > 0) {
    console.log(`${ANSI.red}${ANSI.bold}🚨 VULNERABILIDADES CVE IDENTIFICADAS (${report.cveFindings.length}):${ANSI.reset}`);
    for (const cve of report.cveFindings) {
      const sevColor = cve.severity === "CRITICAL" ? ANSI.red : ANSI.yellow;
      const kevBadge = cve.inCisaKev ? ` ${ANSI.red}[🚨 CISA KEV - EXPLORADA ATIVAMENTE]${ANSI.reset}` : "";
      console.log(`  • ${sevColor}${ANSI.bold}[${cve.severity} // CVSS ${cve.cvssScore}] ${cve.cveId}${ANSI.reset}${kevBadge} (${cve.component} ${cve.detectedVersion})`);
      console.log(`    Título:   ${cve.title}`);
      console.log(`    Detalhe:  ${cve.description}`);
      console.log(`    Correção: ${ANSI.cyan}Atualizar para ${cve.patchedVersion}${ANSI.reset} — ${cve.remediation}\n`);
    }
  } else {
    console.log(`${ANSI.green}✅ Nenhuma versão vulnerável a CVEs críticas (como CVE-2024-4577) foi exposta nos banners.${ANSI.reset}\n`);
  }

  if (report.exposureFindings.length > 0) {
    console.log(`${ANSI.yellow}${ANSI.bold}🔍 EXPOSIÇÕES & PONTOS DE HARDENING (${report.exposureFindings.length}):${ANSI.reset}`);
    for (const exp of report.exposureFindings) {
      const sevColor = exp.severity === "CRITICAL" || exp.severity === "HIGH" ? ANSI.red : exp.severity === "MEDIUM" ? ANSI.yellow : ANSI.cyan;
      console.log(`  • ${sevColor}[${exp.severity}] ${exp.title}${ANSI.reset} (${exp.pathOrHeader})`);
      console.log(`    Evidência:  ${exp.evidence}`);
      console.log(`    Remediação: ${exp.remediation}\n`);
    }
  }

  console.log(`🛡️  DIRETIVAS DE BLINDAGEM RECOMENDADAS (PHP.INI):`);
  console.log(`${ANSI.cyan}${report.remediationConfig.phpIni}${ANSI.reset}\n`);
  console.log(`======================================================================\n`);
  process.exit(report.overallStatus === "CRITICAL" ? 1 : 0);
}

function shouldFailDepsGate(
  report: DependencyAuditReport,
  failOn: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
): boolean {
  if (report.summary.maliciousCount > 0 || report.summary.kevCount > 0) return true;
  const rank: Record<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW", number> = {
    CRITICAL: 4,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1,
  };
  const threshold = rank[failOn];
  const vulnFail = report.vulnerabilities.some((v) => rank[v.severity] >= threshold);
  const scFail = report.supplyChainFindings.some((f) => rank[f.severity] >= threshold);
  return vulnFail || scFail;
}

async function runUpdateDb() {
  const isJson = args.includes("--json");
  const feedArg = args.find((a) => a.startsWith("--feed-url="));
  const config = loadObsidianConfig();
  const customFeedUrl = feedArg ? feedArg.split("=").slice(1).join("=") : config.threatIntel?.feedUrl;

  if (!isJson) {
    printBanner();
    console.log(`🔄 Sincronizando Base Viva de Ameaças (CISA KEV + endoflife.date)...\n`);
  }

  const result = await syncThreatIntelDb({ customFeedUrl });

  if (isJson) {
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.success ? 0 : 1);
  }

  if (result.success) {
    console.log(`${ANSI.green}✅ Base de Inteligência atualizada com sucesso!${ANSI.reset}`);
  } else {
    console.log(`${ANSI.red}❌ Falha ao sincronizar a base de ameaças remotamente.${ANSI.reset}`);
  }
  console.log(`• Arquivo Local:     ${ANSI.cyan}${result.dbPath}${ANSI.reset}`);
  console.log(`• CISA KEV:          ${ANSI.bold}${result.kevCount}${ANSI.reset} vulnerabilidades ativamente exploradas`);
  console.log(`• Produtos EOL:      ${result.eolProductsSynced.length > 0 ? result.eolProductsSynced.join(", ") : "Nenhum atualizado"}`);
  console.log(`• Advisories Extras: ${result.advisoriesCount}`);
  console.log(`• Integridade SHA:   ${ANSI.gray}${result.sha256.slice(0, 16)}...${ANSI.reset}`);
  console.log(`• Duração:           ${result.durationMs}ms`);
  if (result.warnings.length > 0) {
    console.log(`\n${ANSI.yellow}⚠️  Avisos:${ANSI.reset}`);
    result.warnings.forEach((w) => console.log(`  - ${w}`));
  }
  console.log("");
  process.exit(result.success ? 0 : 1);
}

async function runDeps() {
  const positional = args.find(
    (a) =>
      !a.startsWith("-") &&
      a !== "deps" &&
      a !== "sca" &&
      a !== "supply-chain" &&
      a !== "npm-audit"
  );
  const dirInput = positional || process.cwd();
  const offline = args.includes("--offline");
  const includeDev = !args.includes("--no-dev");
  const vexArg = args.find((a) => a.startsWith("--vex="));
  const vexPath = vexArg ? vexArg.split("=").slice(1).join("=") : undefined;
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;

  const failArg = args.find((a) => a.startsWith("--fail-on="));
  const rawFailOn = (failArg ? failArg.split("=")[1] : "HIGH").toUpperCase();
  const failOn: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" =
    rawFailOn === "CRITICAL" || rawFailOn === "HIGH" || rawFailOn === "MEDIUM" || rawFailOn === "LOW"
      ? rawFailOn
      : "HIGH";

  if (!isJson && !isSarif) {
    printBanner();
    console.log(
      `📦 Auditando dependências & Supply Chain em ${ANSI.bold}${dirInput}${ANSI.reset}${offline ? " (Modo Offline)" : ""}...\n`
    );
  }

  const report = await auditProjectDependencies(dirInput, { offline, includeDev, vexPath });
  const gateFailed = shouldFailDepsGate(report, failOn);
  try {
    appendOcsfAuditEvent(
      {
        activity_id: 1,
        activity_name: "Scan",
        class_uid: 6007,
        class_name: "Scan Activity",
        severity_id: report.summary.critical > 0 ? 5 : report.summary.high > 0 ? 4 : report.summary.medium > 0 ? 3 : 1,
        status_id: gateFailed ? 2 : 1,
        message: `CLI deps scan em ${dirInput}: Grade ${report.securityGrade} (${report.summary.totalIssues} achados, ${report.summary.suppressedCount ?? 0} suprimidos via VEX)`,
        actor: { app_name: "chimeraguard-cli", process: { name: "node", pid: process.pid } },
        resources: [{ name: dirInput, type: "Directory" }],
        metadata: { command: "deps", grade: report.securityGrade, riskScore: report.riskScore },
      },
      { productVersion: CLI_VERSION }
    );
  } catch {
    // Non-fatal audit log failure
  }

  const sbomArg = args.find((a) => a === "--sbom" || a.startsWith("--sbom="));
  if (sbomArg) {
    const sbomPath = sbomArg.includes("=") ? sbomArg.split("=").slice(1).join("=") : "bom.cdx.json";
    const bom = generateCycloneDxSbom(dirInput, {
      includeDev,
      toolVersion: CLI_VERSION,
      auditReport: report,
    });
    fs.writeFileSync(path.resolve(process.cwd(), sbomPath), JSON.stringify(bom, null, 2), "utf-8");
    if (!isJson && !isSarif) {
      console.log(`${ANSI.green}📄 SBOM CycloneDX v1.5 salvo em:${ANSI.reset} ${sbomPath}\n`);
    }
  }

  if (isSarif) {
    const sarifDoc = convertDependencyReportToSarif(report, CLI_VERSION);
    const serialized = JSON.stringify(sarifDoc, null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório SARIF v2.1.0 gerado em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  if (outputPath) {
    fs.writeFileSync(path.resolve(process.cwd(), outputPath), JSON.stringify(report, null, 2), "utf-8");
    console.log(`${ANSI.green}📁 Cópia do relatório salva em:${ANSI.reset} ${outputPath}\n`);
  }

  const statusColor =
    report.overallStatus === "SECURE"
      ? ANSI.green
      : report.overallStatus === "WARNING"
        ? ANSI.yellow
        : ANSI.red;

  console.log(`======================================================================`);
  console.log(`${ANSI.bold}📦 AUDITORIA DE DEPENDÊNCIAS & SUPPLY CHAIN (OSV.DEV + CISA KEV)${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Ecossistemas:        ${report.ecosystemsDetected.join(", ") || "Nenhum detectado"}`);
  console.log(`• Lockfiles:           ${report.lockfilesAnalyzed.join(", ") || "Nenhum (fallback manifest)"}`);
  console.log(`• Pacotes Analisados:  ${report.totalPackagesScanned} (${report.directDependenciesCount} diretos)`);
  console.log(`• Base de Ameaças:     ${report.threatDbInfo.source} (KEV: ${report.threatDbInfo.kevCount}${report.threatDbInfo.isStale ? " — desatualizada" : ""})`);
  console.log(`• Nota de Segurança:   ${statusColor}${ANSI.bold}GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100 - ${report.overallStatus})${ANSI.reset}`);
  console.log(`• Duração:             ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  if (report.threatDbInfo.source === "BUILTIN" || report.threatDbInfo.isStale) {
    console.log(
      `${ANSI.yellow}💡 Dica: Execute '${ANSI.cyan}npx chimeraguard update-db${ANSI.yellow}' para baixar o catálogo CISA KEV e tabelas EOL mais recentes.${ANSI.reset}\n`
    );
  }

  if (report.vulnerabilities.length > 0) {
    console.log(`${ANSI.red}${ANSI.bold}🚨 VULNERABILIDADES EM DEPENDÊNCIAS (${report.vulnerabilities.length}):${ANSI.reset}`);
    for (const v of report.vulnerabilities) {
      const sevColor = v.severity === "CRITICAL" ? ANSI.red : v.severity === "HIGH" ? ANSI.yellow : ANSI.cyan;
      const malBadge = v.isMalicious ? ` ${ANSI.red}[☠️ MALICIOUS]${ANSI.reset}` : "";
      const kevBadge = v.inCisaKev ? ` ${ANSI.red}[🚨 CISA KEV]${ANSI.reset}` : "";
      console.log(`  • ${sevColor}${ANSI.bold}[${v.severity}] ${v.id}${ANSI.reset}${malBadge}${kevBadge} — ${v.packageName}@${v.installedVersion} (${v.ecosystem})`);
      console.log(`    Resumo:   ${v.summary}`);
      console.log(`    Correção: ${v.fixedVersion ? `${ANSI.green}Atualizar para >= ${v.fixedVersion}${ANSI.reset}` : "Sem patch oficial listado; avalie substituição ou mitigação"}\n`);
    }
  } else {
    console.log(`${ANSI.green}✅ Nenhuma vulnerabilidade conhecida encontrada nas dependências analisadas.${ANSI.reset}\n`);
  }

  if (report.supplyChainFindings.length > 0) {
    console.log(`${ANSI.yellow}${ANSI.bold}🛡️  ALERTAS DE SUPPLY CHAIN LOCAL (${report.supplyChainFindings.length}):${ANSI.reset}`);
    for (const f of report.supplyChainFindings) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      console.log(`  • ${sevColor}[${f.severity}] ${f.title}${ANSI.reset} (${f.filePath})`);
      console.log(`    Evidência:  ${f.evidence}`);
      console.log(`    Remediação: ${f.remediation}\n`);
    }
  }

  if (report.warnings.length > 0) {
    console.log(`${ANSI.gray}ℹ️  Avisos: ${report.warnings.join(" | ")}${ANSI.reset}\n`);
  }

  if (gateFailed) {
    console.log(`${ANSI.red}❌ [Quality Gate BLOCKED]: Achados acima do limite (--fail-on=${failOn}).${ANSI.reset}\n`);
    process.exit(1);
  } else {
    console.log(`${ANSI.green}✅ [Quality Gate APPROVED]: Nenhum achado crítico/alto acima do limite (${failOn}).${ANSI.reset}\n`);
    process.exit(0);
  }
}

function parseFailOnThreshold(): "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" {
  const failArg = args.find((a) => a.startsWith("--fail-on="));
  const raw = (failArg ? failArg.split("=")[1] : "HIGH").toUpperCase();
  if (raw === "CRITICAL" || raw === "HIGH" || raw === "MEDIUM" || raw === "LOW") {
    return raw;
  }
  return "HIGH";
}

function meetsSeverityThreshold(
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO",
  threshold: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW"
): boolean {
  const rank: Record<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO", number> = {
    CRITICAL: 4,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1,
    INFO: 0,
  };
  return rank[severity] >= rank[threshold];
}

async function runInfra() {
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "infra" && a !== "iac" && a !== "docker" && a !== "ci"
  );
  const dirInput = positional || process.cwd();
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const failOn = parseFailOnThreshold();

  if (!isJson && !isSarif) {
    printBanner();
    console.log(`🐳 Auditando Infraestrutura, Containers & CI/CD (IaC) em ${ANSI.bold}${dirInput}${ANSI.reset}...\n`);
  }

  const report = auditProjectInfra(dirInput);
  const gateFailed = report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));

  if (isSarif) {
    const serialized = JSON.stringify(convertInfraReportToSarif(report, CLI_VERSION), null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório SARIF v2.1.0 gerado em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  const statusColor =
    report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;

  console.log(`======================================================================`);
  console.log(`${ANSI.bold}🐳 AUDITORIA DE INFRAESTRUTURA, CONTAINERS & CI/CD (IaC)${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Arquivos IaC Escaneados: ${report.filesScanned}`);
  console.log(`• Categorias Detectadas:   ${report.categoriesDetected.join(", ") || "Nenhuma"}`);
  console.log(`• Nota de Segurança:       ${statusColor}${ANSI.bold}GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100 - ${report.overallStatus})${ANSI.reset}`);
  console.log(`• Duração:                 ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  if (report.findings.length > 0) {
    for (const f of report.findings) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      console.log(`  • ${sevColor}[${f.severity}] ${f.id}${ANSI.reset} — ${f.title}`);
      console.log(`    Arquivo:    ${ANSI.cyan}${f.filePath}:${f.lineNumber}${ANSI.reset} (${f.cwe})`);
      console.log(`    Evidência:  ${ANSI.gray}${f.evidence}${ANSI.reset}`);
      console.log(`    Remediação: ${f.remediation}\n`);
    }
  } else {
    console.log(`${ANSI.green}✅ Nenhuma falha de configuração IaC/Container/CI detectada!${ANSI.reset}\n`);
  }

  process.exit(gateFailed ? 1 : 0);
}

async function runCodePolyglot() {
  const positional = args.find((a) => !a.startsWith("-") && a !== "code" && a !== "polyglot");
  const dirInput = positional || process.cwd();
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const includeTests = args.includes("--include-tests");
  const failOn = parseFailOnThreshold();

  if (!isJson) {
    printBanner();
    console.log(`🧬 Auditando Código-Fonte Poliglota (SAST) em ${ANSI.bold}${dirInput}${ANSI.reset}...\n`);
  }

  const report = runPolyglotAudit(dirInput, { excludeTests: !includeTests });
  const gateFailed = report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(gateFailed ? 1 : 0);
  }

  console.log(`======================================================================`);
  console.log(`${ANSI.bold}🧬 AUDITORIA SAST POLIGLOTA${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Linguagens:          ${report.techStack.languages.join(", ") || "Nenhuma"}`);
  console.log(`• Frameworks:          ${report.techStack.frameworks.join(", ") || "Nenhum"}`);
  console.log(`• Arquivos Analisados: ${report.filesScanned}`);
  console.log(`• Achados:             ${report.findings.length}`);
  console.log(`======================================================================\n`);

  for (const f of report.findings) {
    const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
    console.log(`  • ${sevColor}[${f.severity}] ${f.ruleId}${ANSI.reset} — ${f.ruleName}`);
    console.log(`    Arquivo:    ${ANSI.cyan}${f.file}:${f.line}${ANSI.reset} (${f.cwe})`);
    console.log(`    Remediação: ${f.remediation}\n`);
  }

  if (report.findings.length === 0) {
    console.log(`${ANSI.green}✅ Nenhuma vulnerabilidade SAST poliglota detectada!${ANSI.reset}\n`);
  }

  process.exit(gateFailed ? 1 : 0);
}

async function runDbAudit() {
  const positional = args.find((a) => !a.startsWith("-") && a !== "db" && a !== "sql" && a !== "rls");
  const dirInput = positional || process.cwd();
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const includeTests = args.includes("--include-tests");
  const failOn = parseFailOnThreshold();

  if (!isJson) {
    printBanner();
    console.log(`🗄️  Auditando Banco de Dados, Migrações SQL & RLS em ${ANSI.bold}${dirInput}${ANSI.reset}...\n`);
  }

  const report = auditDatabaseSecurity(dirInput, { excludeTests: !includeTests });
  const gateFailed = report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));

  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(gateFailed ? 1 : 0);
  }

  console.log(`======================================================================`);
  console.log(`${ANSI.bold}🗄️  AUDITORIA DE BANCO DE DADOS & ROW LEVEL SECURITY (RLS)${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Arquivos SQL:  ${report.sqlFilesScanned}`);
  console.log(`• Arquivos ORM:  ${report.ormFilesScanned}`);
  console.log(`• Status:        ${report.status === "PASSED" ? ANSI.green + "PASSED" : ANSI.red + "FAILED"}${ANSI.reset}`);
  console.log(`• Duração:       ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  for (const f of report.findings) {
    const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
    console.log(`  • ${sevColor}[${f.severity}] ${f.id}${ANSI.reset} — ${f.title}`);
    console.log(`    Arquivo:    ${ANSI.cyan}${f.filePath}:${f.lineNumber}${ANSI.reset} (${f.cwe})`);
    console.log(`    Remediação: ${f.remediation}\n`);
  }

  if (report.findings.length === 0) {
    console.log(`${ANSI.green}✅ Nenhuma falha de RLS ou SQL inseguro detectada!${ANSI.reset}\n`);
  }

  process.exit(gateFailed ? 1 : 0);
}

async function runSquad() {
  const positional = args.find(
    (a) =>
      !a.startsWith("-") &&
      a !== "squad" &&
      a !== "full" &&
      a !== "full-audit" &&
      a !== "all"
  );
  const dirInput = positional || process.cwd();
  const urlArg = args.find((a) => a.startsWith("--url="));
  const targetUrl = urlArg ? urlArg.split("=").slice(1).join("=") : undefined;
  const agentsArg = args.find((a) => a.startsWith("--agents="));
  const selectedAgents = agentsArg
    ? (agentsArg
        .split("=")[1]
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean) as SquadAgentId[])
    : undefined;
  const offline = args.includes("--offline");
  const includeDev = !args.includes("--no-dev");
  const includeTests = args.includes("--include-tests");
  const changedOnly = args.includes("--changed-only");
  const baseArg = args.find((a) => a.startsWith("--base="));
  const baseRef = baseArg ? baseArg.split("=").slice(1).join("=") : undefined;
  const vexArg = args.find((a) => a.startsWith("--vex="));
  const vexPath = vexArg ? vexArg.split("=").slice(1).join("=") : undefined;
  const withAdapters = args.includes("--with-adapters");
  const adapterToolsArg = args.find((a) => a.startsWith("--adapter-tools="));
  const adapterTools = adapterToolsArg
    ? (adapterToolsArg
        .split("=")[1]
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean) as ExternalToolName[])
    : undefined;
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const failOn = parseFailOnThreshold();

  const config = loadObsidianConfig();
  if (targetUrl) {
    const scope = validateTargetScope(targetUrl, config);
    if (!scope.allowed) {
      if (isJson) {
        console.log(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }, null, 2));
      } else {
        printBanner();
        console.error(`${ANSI.red}🚫 [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
        console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}\n`);
      }
      process.exit(1);
    }
  }

  if (!isJson && !isSarif) {
    printBanner();
    console.log(
      `🛡️  Executando Esquadrão Multi-Agente Unificado em ${ANSI.bold}${dirInput}${ANSI.reset}${targetUrl ? ` + ${ANSI.cyan}${targetUrl}${ANSI.reset}` : ""}...\n`
    );
  }

  const report = await runUnifiedSquadAudit({
    targetDir: dirInput,
    targetUrl,
    agents: selectedAgents,
    offline,
    includeDev,
    includeTests,
    config,
    withAdapters,
    adapterTools,
    changedOnly,
    baseRef,
    vexPath,
  });

  const gateFailed =
    report.correlatedRisks.length > 0 ||
    report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));

  try {
    appendOcsfAuditEvent(
      {
        activity_id: 1,
        activity_name: "Scan",
        class_uid: 6007,
        class_name: "Scan Activity",
        severity_id:
          report.summary.critical > 0
            ? 5
            : report.summary.high > 0
              ? 4
              : report.summary.medium > 0
                ? 3
                : 1,
        status_id: gateFailed ? 2 : 1,
        message: `CLI squad scan em ${dirInput}: Grade ${report.securityGrade} (${report.summary.totalFindings} achados)`,
        actor: { app_name: "chimeraguard-cli", process: { name: "node", pid: process.pid } },
        resources: [{ name: dirInput, type: "Directory" }],
        metadata: {
          command: "squad",
          grade: report.securityGrade,
          riskScore: report.riskScore,
          changedOnly,
        },
      },
      { productVersion: CLI_VERSION }
    );
  } catch {
    // Non-fatal audit log failure
  }

  if (isSarif) {
    const serialized = JSON.stringify(convertSquadReportToSarif(report, CLI_VERSION), null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório SARIF v2.1.0 gerado em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  if (outputPath) {
    fs.writeFileSync(path.resolve(process.cwd(), outputPath), JSON.stringify(report, null, 2), "utf-8");
  }

  const statusColor =
    report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;

  console.log(`======================================================================`);
  console.log(`${ANSI.bold}🛡️  CHIMERAGUARD SQUAD // AUDITORIA MULTI-AGENTE UNIFICADA${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Stack Local:    ${report.techStack.languages.join(", ") || "N/A"}`);
  if (report.incremental?.enabled) {
    console.log(
      `• Incremental:    ${report.incremental.changedFilesCount} arquivo(s) alterado(s) (${report.incremental.filteredOutCount} achado(s) fora do diff ocultados)`
    );
  }
  console.log(`• Nota Global:    ${statusColor}${ANSI.bold}GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100 - ${report.overallStatus})${ANSI.reset}`);
  console.log(`• Achados:        ${report.summary.critical} CRITICAL | ${report.summary.high} HIGH | ${report.summary.medium} MEDIUM | ${report.summary.low} LOW`);
  console.log(`• Duração Total:  ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  console.log(`🤖 RESUMO DOS AGENTES:`);
  for (const agent of report.agents) {
    const badge =
      agent.status === "PASSED"
        ? `${ANSI.green}[PASSED]${ANSI.reset}`
        : agent.status === "WARNING"
          ? `${ANSI.yellow}[WARN]${ANSI.reset}`
          : agent.status === "SKIPPED"
            ? `${ANSI.gray}[SKIP]${ANSI.reset}`
            : `${ANSI.red}[${agent.status}]${ANSI.reset}`;
    console.log(`  ${badge} ${ANSI.bold}${agent.name}${ANSI.reset} — ${agent.findingsCount} achado(s) (${agent.durationMs}ms) | ${agent.summary}`);
  }

  if (report.externalAdapters && report.externalAdapters.length > 0) {
    console.log(`\n🔌 ADAPTADORES EXTERNOS HÍBRIDOS:`);
    for (const ad of report.externalAdapters) {
      const badge =
        ad.status === "PASSED"
          ? `${ANSI.green}[PASSED]${ANSI.reset}`
          : ad.status === "NOT_INSTALLED" || ad.status === "SKIPPED"
            ? `${ANSI.gray}[${ad.status}]${ANSI.reset}`
            : ad.status === "WARNING"
              ? `${ANSI.yellow}[WARN]${ANSI.reset}`
              : `${ANSI.red}[${ad.status}]${ANSI.reset}`;
      console.log(`  ${badge} ${ANSI.bold}${ad.tool}${ANSI.reset}${ad.version ? ` v${ad.version}` : ""} — ${ad.summary}`);
    }
  }

  if (report.correlatedRisks.length > 0) {
    console.log(`\n${ANSI.red}${ANSI.bold}🕸️  CADEIAS DE ATAQUE CORRELACIONADAS (${report.correlatedRisks.length}):${ANSI.reset}`);
    for (const chain of report.correlatedRisks) {
      console.log(`  • ${ANSI.red}[${chain.severity}] ${chain.title}${ANSI.reset}`);
      console.log(`    Agentes: ${chain.involvedAgents.join(" + ")}`);
      console.log(`    Impacto: ${chain.explanation}`);
      console.log(`    Ação:    ${chain.remediation}\n`);
    }
  }

  const actionable = report.findings.filter((f) => f.severity !== "INFO");
  if (actionable.length > 0) {
    console.log(`\n⚠️  PRINCIPAIS ACHADOS (${actionable.length}):`);
    for (const f of actionable.slice(0, 25)) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      const loc = f.lineNumber ? `${f.fileOrTarget}:${f.lineNumber}` : f.fileOrTarget;
      console.log(`  • ${sevColor}[${f.severity}] [${f.agent.toUpperCase()}]${ANSI.reset} ${f.title}`);
      console.log(`    Local: ${ANSI.cyan}${loc}${ANSI.reset} | Correção: ${f.remediation}`);
    }
    if (actionable.length > 25) {
      console.log(`\n  ${ANSI.gray}... e mais ${actionable.length - 25} achado(s). Use --json ou --sarif para ver todos.${ANSI.reset}`);
    }
  } else {
    console.log(`\n${ANSI.green}✅ Nenhum achado acionável detectado em nenhuma camada!${ANSI.reset}`);
  }

  console.log("");
  if (gateFailed) {
    console.log(`${ANSI.red}❌ [Squad Quality Gate BLOCKED]: Achados acima do limite (--fail-on=${failOn}).${ANSI.reset}\n`);
    process.exit(1);
  } else {
    console.log(`${ANSI.green}✅ [Squad Quality Gate APPROVED]: Sistema aprovado dentro do limite (--fail-on=${failOn}).${ANSI.reset}\n`);
    process.exit(0);
  }
}

async function runSbom() {
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "sbom" && a !== "cyclonedx"
  );
  const dirInput = positional || process.cwd();
  const includeDev = !args.includes("--no-dev");
  const withVulns = args.includes("--with-vulns");
  const offline = args.includes("--offline");
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;

  let auditReport: DependencyAuditReport | undefined;
  if (withVulns) {
    auditReport = await auditProjectDependencies(dirInput, { offline, includeDev });
  }

  const bom = generateCycloneDxSbom(dirInput, {
    includeDev,
    toolVersion: CLI_VERSION,
    auditReport,
  });
  const serialized = JSON.stringify(bom, null, 2);

  if (outputPath) {
    fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
    printBanner();
    console.log(`${ANSI.green}✅ SBOM CycloneDX v1.5 gerado com sucesso!${ANSI.reset}`);
    console.log(`• Arquivo:     ${ANSI.cyan}${outputPath}${ANSI.reset}`);
    console.log(`• Componentes: ${bom.components.length}`);
    console.log(`• Vulnerabilidades VEX: ${bom.vulnerabilities?.length || 0}\n`);
  } else {
    console.log(serialized);
  }
  process.exit(0);
}

async function runAdapters() {
  const listOnly = args.includes("--list");
  const positional = args.find(
    (a) =>
      !a.startsWith("-") &&
      a !== "adapters" &&
      a !== "tools" &&
      a !== "external" &&
      a !== "hybrid"
  );
  const dirInput = positional || process.cwd();
  const toolsArg = args.find((a) => a.startsWith("--tools="));
  const selectedTools = toolsArg
    ? (toolsArg
        .split("=")[1]
        .split(",")
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean) as ExternalToolName[])
    : undefined;
  const urlArg = args.find((a) => a.startsWith("--url="));
  const targetUrl = urlArg ? urlArg.split("=").slice(1).join("=") : undefined;
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const failOn = parseFailOnThreshold();
  const config = loadObsidianConfig();

  if (listOnly) {
    const statuses = await detectInstalledExternalTools({ cwd: dirInput });
    if (isJson) {
      console.log(JSON.stringify(statuses, null, 2));
      process.exit(0);
    }
    printBanner();
    console.log(`🔌 ADAPTADORES EXTERNOS SUPORTADOS:\n`);
    for (const s of statuses) {
      const badge = s.available
        ? `${ANSI.green}[INSTALADO v${s.version || "?"}]${ANSI.reset}`
        : `${ANSI.gray}[NÃO INSTALADO]${ANSI.reset}`;
      console.log(`  • ${ANSI.bold}${s.tool}${ANSI.reset} ${badge} — ${s.description}`);
      if (!s.available) console.log(`    Instalar: ${ANSI.cyan}${s.installHint}${ANSI.reset}`);
    }
    console.log("");
    process.exit(0);
  }

  if (targetUrl) {
    const scope = validateTargetScope(targetUrl, config);
    if (!scope.allowed) {
      if (isJson) {
        console.log(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }, null, 2));
      } else {
        printBanner();
        console.error(`${ANSI.red}🚫 [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
        console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}\n`);
      }
      process.exit(1);
    }
  }

  if (!isJson && !isSarif) {
    printBanner();
    console.log(`🔌 Executando adaptadores externos híbridos em ${ANSI.bold}${dirInput}${ANSI.reset}...\n`);
  }

  const report = await runExternalAdapters({
    targetDir: dirInput,
    targetUrl,
    tools: selectedTools,
    config,
  });

  const gateFailed = report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));

  if (isSarif) {
    const serialized = JSON.stringify(convertAdaptersReportToSarif(report, CLI_VERSION), null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório SARIF v2.1.0 salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  for (const s of report.summaries) {
    const badge =
      s.status === "PASSED"
        ? `${ANSI.green}[PASSED]${ANSI.reset}`
        : s.status === "NOT_INSTALLED" || s.status === "SKIPPED"
          ? `${ANSI.gray}[${s.status}]${ANSI.reset}`
          : s.status === "WARNING"
            ? `${ANSI.yellow}[WARN]${ANSI.reset}`
            : `${ANSI.red}[${s.status}]${ANSI.reset}`;
    console.log(`  ${badge} ${ANSI.bold}${s.tool}${ANSI.reset}${s.version ? ` v${s.version}` : ""} (${s.durationMs}ms) — ${s.summary}`);
  }

  if (report.findings.length > 0) {
    console.log(`\n⚠️  ACHADOS NORMALIZADOS (${report.findings.length}):`);
    for (const f of report.findings.slice(0, 25)) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      console.log(`  • ${sevColor}[${f.severity}] [${f.category}]${ANSI.reset} ${f.title} (${f.fileOrTarget})`);
    }
  } else {
    console.log(`\n${ANSI.green}✅ Nenhum achado reportado pelos adaptadores disponíveis.${ANSI.reset}`);
  }

  console.log("");
  process.exit(gateFailed ? 1 : 0);
}

async function runTrust() {
  const positional = args.find(
    (a) =>
      !a.startsWith("-") &&
      a !== "trust" &&
      a !== "quarantine" &&
      a !== "inspect-repo" &&
      a !== "trust-check"
  );
  const dirInput = positional || process.cwd();
  const includeTests = args.includes("--include-tests");
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const failOn = parseFailOnThreshold();

  if (!isJson && !isSarif) {
    printBanner();
    console.log(
      `🔒 Executando Auditoria de Quarentena (IDE, IA, MCP, Unicode & Scripts) em ${ANSI.bold}${dirInput}${ANSI.reset}...\n`
    );
  }

  const report = auditRepoTrust(dirInput, { excludeTests: !includeTests });
  const gateFailed =
    report.verdict === "DO_NOT_TRUST" ||
    report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));

  if (isSarif) {
    const serialized = JSON.stringify(convertRepoTrustReportToSarif(report, CLI_VERSION), null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório SARIF v2.1.0 gerado em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Relatório JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }

  const verdictBadge =
    report.verdict === "SAFE_TO_OPEN"
      ? `${ANSI.green}${ANSI.bold}✅ SAFE_TO_OPEN${ANSI.reset}`
      : report.verdict === "REVIEW_REQUIRED"
        ? `${ANSI.yellow}${ANSI.bold}⚠️  REVIEW_REQUIRED${ANSI.reset}`
        : `${ANSI.red}${ANSI.bold}🚫 DO_NOT_TRUST${ANSI.reset}`;

  console.log(`======================================================================`);
  console.log(`${ANSI.bold}🔒 AUDITORIA DE QUARENTENA & CONFIANÇA DO REPOSITÓRIO${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Arquivos Inspecionados: ${report.filesInspected}`);
  console.log(`• Veredito:               ${verdictBadge}`);
  console.log(`• Nota de Confiança:      GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100)`);
  console.log(`• Duração:                ${report.durationMs}ms`);
  console.log(`======================================================================\n`);

  if (report.findings.length > 0) {
    for (const f of report.findings) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      console.log(`  • ${sevColor}[${f.severity}] [${f.category}] ${f.id}${ANSI.reset} — ${f.title}`);
      console.log(`    Arquivo:    ${ANSI.cyan}${f.filePath}:${f.lineNumber}${ANSI.reset} (${f.cwe})`);
      console.log(`    Evidência:  ${ANSI.gray}${f.evidence}${ANSI.reset}`);
      console.log(`    Remediação: ${f.remediation}\n`);
    }
  } else {
    console.log(`${ANSI.green}✅ Nenhuma armadilha de IDE, Prompt Injection, MCP suspeito, Unicode Trojan ou script malicioso detectado!${ANSI.reset}\n`);
  }

  process.exit(gateFailed ? 1 : 0);
}

async function runFeed() {
  const forceSync = args.includes("--sync") || args.includes("--refresh");
  const offline = args.includes("--offline");
  const validatedOnly = args.includes("--validated");
  const exploitedOnly = args.includes("--exploited") || args.includes("--kev");
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;

  const daysArg = args.find((a) => a.startsWith("--days="));
  const sinceDays = daysArg ? parseInt(daysArg.split("=")[1], 10) || undefined : undefined;

  const limitArg = args.find((a) => a.startsWith("--limit="));
  const limit = limitArg ? parseInt(limitArg.split("=")[1], 10) || 15 : 15;

  const minSevArg = args.find((a) => a.startsWith("--min-severity="));
  const rawMinSev = (minSevArg ? minSevArg.split("=")[1] : "").toUpperCase();
  const minSeverity =
    rawMinSev === "CRITICAL" || rawMinSev === "HIGH" || rawMinSev === "MEDIUM" || rawMinSev === "LOW"
      ? rawMinSev
      : undefined;

  const sourcesArg = args.find((a) => a.startsWith("--sources="));
  const sources = sourcesArg
    ? (sourcesArg.split("=")[1].split(",").map((s) => s.trim().toLowerCase()).filter(Boolean) as FeedSourceId[])
    : undefined;

  const tierArg = args.find((a) => a.startsWith("--tier="));
  const rawTier = (tierArg ? tierArg.split("=")[1] : "").toUpperCase();
  const trustTier: SourceTrustTier | undefined =
    rawTier === "TIER1_OFFICIAL" || rawTier === "TIER2_VENDOR" || rawTier === "TIER3_COMMUNITY"
      ? rawTier
      : undefined;

  const ecoArg = args.find((a) => a.startsWith("--ecosystem="));
  const ecosystem = ecoArg ? ecoArg.split("=").slice(1).join("=") : undefined;

  const queryArg = args.find((a) => a.startsWith("--query="));
  const query = queryArg ? queryArg.split("=").slice(1).join("=") : undefined;

  const sortArg = args.find((a) => a.startsWith("--sort="));
  const rawSort = (sortArg ? sortArg.split("=")[1] : "newest").toLowerCase();
  const sortBy: "newest" | "severity" | "exploited" =
    rawSort === "severity" || rawSort === "exploited" ? rawSort : "newest";

  if (!isJson) {
    printBanner();
    console.log(`📰 Consultando Feed de Vulnerabilidades & Advisories Recentes...\n`);
  }

  let loaded = loadThreatFeed();
  let syncWarnings: string[] = [];

  if ((forceSync || loaded.isStale) && !offline) {
    const syncRes = await syncThreatFeed({ sources });
    syncWarnings = syncRes.warnings;
    if (syncRes.success) {
      loaded = loadThreatFeed();
    }
  }

  const items = filterThreatFeed(loaded.cache.items, {
    sinceDays,
    validatedOnly,
    exploitedOnly,
    minSeverity,
    sources,
    trustTier,
    ecosystem,
    query,
    sortBy,
    limit,
  });

  const payload = {
    source: loaded.source,
    updatedAt: loaded.cache.updatedAt,
    feedPath: loaded.feedPath,
    sourcesHealth: loaded.cache.sourcesHealth,
    warnings: syncWarnings,
    totalInCache: loaded.cache.items.length,
    returnedCount: items.length,
    items,
  };

  if (isJson) {
    const serialized = JSON.stringify(payload, null, 2);
    if (outputPath) {
      fs.writeFileSync(path.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}✅ Feed JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(0);
  }

  const okSources = loaded.cache.sourcesHealth.filter((s) => s.ok).length;
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}📰 FEED DE VULNERABILIDADES RECENTES & STATUS DE VALIDAÇÃO${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Origem do Cache:     ${loaded.source} (atualizado em ${loaded.cache.updatedAt})`);
  console.log(`• Saúde das Fontes:    ${okSources}/${loaded.cache.sourcesHealth.length} fontes ativas`);
  console.log(`• Exibindo:            ${items.length} de ${loaded.cache.items.length} alertas`);
  console.log(`======================================================================\n`);

  if (loaded.cache.sourcesHealth.length > 0) {
    console.log(`📡 FONTES MONITORADAS:`);
    for (const sh of loaded.cache.sourcesHealth) {
      const icon = sh.ok ? `${ANSI.green}[OK]${ANSI.reset}` : `${ANSI.yellow}[ERR]${ANSI.reset}`;
      console.log(`  ${icon} ${sh.name} (${sh.trustTier}) — ${sh.itemsFetched} itens (${sh.validatedCount} validados)`);
    }
    console.log("");
  }

  if (items.length === 0) {
    console.log(`${ANSI.yellow}Nenhum item corresponde aos filtros informados.${ANSI.reset}\n`);
  } else {
    for (const item of items) {
      const sevColor =
        item.severity === "CRITICAL" ? ANSI.red : item.severity === "HIGH" ? ANSI.yellow : ANSI.cyan;
      const valBadge =
        item.validationStatus === "EXPLOITED_IN_WILD"
          ? `${ANSI.red}[🚨 EXPLORADA / KEV]${ANSI.reset}`
          : item.validationStatus === "VALIDATED"
            ? `${ANSI.green}[✅ VALIDADA]${ANSI.reset}`
            : item.validationStatus === "REVIEWED"
              ? `${ANSI.green}[🔎 REVISADA]${ANSI.reset}`
              : `${ANSI.gray}[⏳ NÃO VALIDADA]${ANSI.reset}`;
      const dateShort = item.publishedAt.slice(0, 10);
      const ecoInfo = item.ecosystems.length > 0 ? ` | Eco: ${item.ecosystems.join(",")}` : "";
      console.log(`  • ${sevColor}[${item.severity}]${ANSI.reset} ${ANSI.bold}${item.id}${ANSI.reset} ${valBadge} (${dateShort})`);
      console.log(`    ${item.title}`);
      console.log(`    Fonte: ${item.sourceName}${ecoInfo}`);
      if (item.url) console.log(`    Link:  ${ANSI.cyan}${item.url}${ANSI.reset}`);
      console.log("");
    }
  }

  if (syncWarnings.length > 0) {
    console.log(`${ANSI.gray}ℹ️  Avisos de sincronização: ${syncWarnings.join(" | ")}${ANSI.reset}\n`);
  }
  process.exit(0);
}

function runMcpLock() {
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "mcp-lock" && a !== "lock-mcp"
  );
  const dirInput = positional || process.cwd();
  const isWrite = args.includes("--write") || args.includes("--generate");
  const isVerify = args.includes("--verify") || !isWrite;
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));

  if (isWrite) {
    const { lockfilePath, lockfile } = generateMcpLockfile(dirInput, { write: true });
    if (isJson) {
      console.log(JSON.stringify({ action: "write", lockfilePath, lockfile }, null, 2));
    } else {
      printBanner();
      console.log(`${ANSI.green}✅ Lockfile MCP gerado com sucesso!${ANSI.reset}`);
      console.log(`• Arquivo:            ${ANSI.cyan}${lockfilePath}${ANSI.reset}`);
      console.log(`• Servidores Fixados: ${lockfile.servers.length}\n`);
    }
    process.exit(0);
  }

  if (isVerify) {
    const res = verifyMcpLockfile(dirInput);
    if (isJson) {
      console.log(JSON.stringify(res, null, 2));
      process.exit(res.exists && res.valid ? 0 : 1);
    }
    printBanner();
    console.log(`======================================================================`);
    console.log(`${ANSI.bold}🔒 CHIMERAGUARD MCP LOCK // VERIFICAÇÃO ANTI-RUG-PULL${ANSI.reset}`);
    console.log(`======================================================================`);
    console.log(`• Lockfile:           ${ANSI.cyan}${res.lockfilePath}${ANSI.reset}`);
    console.log(`• Fixados:            ${res.pinnedCount} | Descobertos: ${res.discoveredCount}`);
    console.log(
      `• Integridade:        ${
        !res.exists
          ? `${ANSI.yellow}AUSENTE (execute --write)${ANSI.reset}`
          : res.valid
            ? `${ANSI.green}ÍNTEGRO${ANSI.reset}`
            : `${ANSI.red}DRIFT DETECTADO (${res.drifts.length})${ANSI.reset}`
      }`
    );
    console.log(`======================================================================\n`);
    for (const d of res.drifts) {
      console.log(`  • ${ANSI.red}[${d.status}] ${d.serverName}${ANSI.reset} (${d.sourceFile})`);
      console.log(`    ${d.details}\n`);
    }
    process.exit(res.exists && res.valid ? 0 : 1);
  }
}

function runLogs() {
  const verifyOnly = args.includes("--verify");
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const limitArg = args.find((a) => a.startsWith("--limit="));
  const limit = limitArg ? Math.max(1, Number(limitArg.split("=")[1]) || 20) : 20;

  const verification = verifyAuditLogChain();
  const events = readOcsfAuditEvents({ limit });

  if (isJson) {
    console.log(JSON.stringify({ verification, events }, null, 2));
    process.exit(verification.valid ? 0 : 1);
  }

  printBanner();
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}📜 CHIMERAGUARD AUDIT LOGS // OCSF + HASH CHAINING SHA-256${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Arquivo:       ${ANSI.cyan}${verification.logPath}${ANSI.reset}`);
  console.log(`• Total Entradas:${verification.totalEntries}`);
  console.log(
    `• Cadeia SHA-256:${
      verification.valid
        ? `${ANSI.green} ÍNTEGRA (${verification.lastHash.slice(0, 16)}...)${ANSI.reset}`
        : `${ANSI.red} QUEBRADA na linha ${verification.brokenAtLine}: ${verification.reason}${ANSI.reset}`
    }`
  );
  console.log(`======================================================================\n`);

  if (!verifyOnly) {
    if (events.length === 0) {
      console.log(`${ANSI.gray}Nenhum evento OCSF registrado até o momento.${ANSI.reset}\n`);
    } else {
      for (const ev of events) {
        const sevColor = ev.severity_id >= 4 ? ANSI.red : ev.severity_id === 3 ? ANSI.yellow : ANSI.green;
        console.log(
          `  • ${sevColor}[${ev.severity || "Info"}]${ANSI.reset} ${ANSI.bold}${ev.class_name} (${ev.class_uid})${ANSI.reset} — ${ev.time_dt}`
        );
        console.log(`    ${ev.message}`);
        console.log(`    Hash: ${ANSI.gray}${ev.entry_hash.slice(0, 16)}... (prev: ${ev.prev_hash.slice(0, 12)}...)${ANSI.reset}\n`);
      }
    }
  }

  process.exit(verification.valid ? 0 : 1);
}

async function runDoctor() {
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const platformInfo = detectPlatformInfo();
  const gitRes = resolveExecutable("git");
  const tools = await detectInstalledExternalTools({ cwd: process.cwd() });
  const mcpClients = getMcpClientConfigPaths();

  const payload = {
    cliVersion: CLI_VERSION,
    platform: platformInfo,
    git: gitRes,
    externalTools: tools,
    mcpClientConfigs: mcpClients,
  };

  if (isJson) {
    console.log(JSON.stringify(payload, null, 2));
    process.exit(0);
  }

  printBanner();
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}🩺 CHIMERAGUARD DOCTOR // DIAGNÓSTICO MULTI-PLATAFORMA${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`• Sistema:        ${ANSI.bold}${platformInfo.os}${ANSI.reset} (${platformInfo.platform} / ${platformInfo.arch})`);
  console.log(`• Node.js:        ${platformInfo.nodeVersion} | Release OS: ${platformInfo.release}`);
  console.log(`• Ambiente:       WSL=${platformInfo.isWSL ? "Sim" : "Não"} | Container=${platformInfo.isContainer ? "Sim" : "Não"} | CI=${platformInfo.isCI ? "Sim" : "Não"}`);
  console.log(`• Cores ANSI:     ${platformInfo.supportsColor ? "Ativadas" : "Desativadas (NO_COLOR / non-TTY)"}`);
  console.log(`• Dados Locais:   ${ANSI.cyan}${platformInfo.globalDataDir}${ANSI.reset}`);
  console.log(`• Git Binário:    ${gitRes.found ? `${ANSI.green}${gitRes.resolvedPath}${ANSI.reset}` : `${ANSI.yellow}Não encontrado no PATH${ANSI.reset}`}`);
  console.log(`======================================================================\n`);

  console.log(`🔌 FERRAMENTAS EXTERNAS OPCIONAIS:`);
  for (const t of tools) {
    const badge = t.available ? `${ANSI.green}[OK]${ANSI.reset}` : `${ANSI.gray}[OFF]${ANSI.reset}`;
    const detail = t.available
      ? `v${t.version || "?"}`
      : `Instalar (${platformInfo.os}): ${ANSI.cyan}${t.installHint}${ANSI.reset}`;
    console.log(`  ${badge} ${ANSI.bold}${t.tool}${ANSI.reset} — ${detail}`);
  }

  console.log(`\n🤖 CAMINHOS PADRÃO DE CONFIGURAÇÃO MCP (${platformInfo.os.toUpperCase()}):`);
  console.log(`  • Claude Desktop: ${ANSI.cyan}${mcpClients.claudeDesktop}${ANSI.reset}`);
  console.log(`  • Cursor:         ${ANSI.cyan}${mcpClients.cursor}${ANSI.reset}`);
  console.log(`  • VS Code:        ${ANSI.cyan}${mcpClients.vscode}${ANSI.reset}`);
  console.log(`  • Windsurf:       ${ANSI.cyan}${mcpClients.windsurf}${ANSI.reset}\n`);
  process.exit(0);
}

function runInitConfig() {
  printBanner();
  try {
    const configPath = generateDefaultConfigFile();
    console.log(`${ANSI.green}✅ Arquivo de configuração gerado com sucesso!${ANSI.reset}`);
    console.log(`📁 Local: ${ANSI.bold}${configPath}${ANSI.reset}`);
    console.log(`\nVocê pode configurar seu ${ANSI.cyan}scope.allowlist${ANSI.reset} e preferências de IA no arquivo.\n`);
  } catch (err) {
    console.error(`${ANSI.red}❌ Falha ao gerar arquivo de configuração:${ANSI.reset} ${err.message}`);
  }
}

function printHelp() {
  printBanner();
  console.log(`Arsenal de Comandos Disponíveis:

  ${ANSI.bold}chimeraguard audit <url>${ANSI.reset}           Audita cabeçalhos de borda, cookies, CORS e MITRE attack chain
    Opções:
      --min-grade=<A|B|C>         Define a nota mínima para o Quality Gate de CI/CD (padrão: B)
      --json                      Retorna o relatório completo em formato JSON

  ${ANSI.bold}chimeraguard origin <url>${ANSI.reset}          Caça vazamentos de IP real e bypass de Cloudflare/WAF (SPF, MX, Subdomínios)

  ${ANSI.bold}chimeraguard php <url>${ANSI.reset}             Audita CVEs críticas de PHP (CVE-2024-4577, 8926, EOL) e exposições (phpinfo, .env, .git)

  ${ANSI.bold}chimeraguard vulns <url>${ANSI.reset}           Scanner de CVEs de Servidores (Apache, Nginx, OpenSSL, IIS) e Exposições de Borda

  ${ANSI.bold}chimeraguard ssl <url>${ANSI.reset}             Auditoria de certificados SSL/TLS, validade, expiração e nota de segurança
  
  ${ANSI.bold}chimeraguard tech <url>${ANSI.reset}            Identificação de stack de tecnologias (Wappalyzer: React, Next, Nginx, CDNs)

  ${ANSI.bold}chimeraguard methods <url>${ANSI.reset}         Enumera métodos HTTP e caça verbos perigosos (TRACE/XST, PUT, DELETE)

  ${ANSI.bold}chimeraguard redirects <url>${ANSI.reset}       Detecta falhas de Open Redirect nos parâmetros de URL (OWASP CWE-601)

  ${ANSI.bold}chimeraguard waf <url>${ANSI.reset}             Detector de WAF & Firewall de Borda (22+ assinaturas: Cloudflare, AWS, etc)

  ${ANSI.bold}chimeraguard ports <host>${ANSI.reset}          Auditoria de 37 portas TCP críticas (Redis, Mongo, MySQL, Postgres, RDP, etc)

  ${ANSI.bold}chimeraguard scan-dir [pasta]${ANSI.reset}      Caçador de segredos & SAST local (45+ patterns: AWS, Stripe, Slack, Discord)

  ${ANSI.bold}chimeraguard deps [pasta]${ANSI.reset}          Auditoria de dependências (OSV.dev + CISA KEV) & Supply Chain npm
    Opções:
      --offline                   Usa apenas cache local sem consultar APIs externas
      --no-dev                    Ignora devDependencies
      --sbom[=arquivo]            Gera SBOM CycloneDX v1.5 (padrão: bom.cdx.json)
      --fail-on=<critical|high>   Define severidade mínima para bloquear o Quality Gate (padrão: high)
      --json / --sarif            Exporta relatório em JSON ou OASIS SARIF v2.1.0

  ${ANSI.bold}chimeraguard update-db${ANSI.reset}             Sincroniza a base local de ameaças (CISA KEV + endoflife.date)
    Opções:
      --feed-url=<https://...>    URL opcional de feed declarativo de advisories
      --json                      Retorna o resultado da sincronização em JSON

  ${ANSI.bold}chimeraguard squad [pasta]${ANSI.reset}         Orquestrador Multi-Agente (Secrets, Code, Deps, Infra, DB, DOM, AI, Edge)
    Opções:
      --url=<https://...>         Inclui auditoria de borda HTTP (protegida por Scope Guard)
      --agents=<lista>            Filtra agentes (ex: --agents=infra,db,deps)
      --offline / --no-dev        Passa opções para o scanner de dependências
      --fail-on=<critical|high>   Define severidade mínima para bloquear o Quality Gate (padrão: high)
      --json / --sarif            Exporta relatório unificado em JSON ou SARIF v2.1.0

  ${ANSI.bold}chimeraguard infra [pasta]${ANSI.reset}         Audita Dockerfile, docker-compose, GitHub Actions, Kubernetes e Terraform

  ${ANSI.bold}chimeraguard code [pasta]${ANSI.reset}          Motor SAST poliglota (Python, PHP, Java, C#, Go, JS/TS, SQL)

  ${ANSI.bold}chimeraguard db [pasta]${ANSI.reset}            Auditor de migrações SQL, RLS (Row Level Security) e Prisma unsafe queries

  ${ANSI.bold}chimeraguard sbom [pasta]${ANSI.reset}          Gera inventário SBOM padrão CycloneDX v1.5 (PURL + SHA-512 + VEX)
    Opções:
      --no-dev / --with-vulns     Exclui devDependencies / embute vulnerabilidades OSV.dev
      --output=<arquivo>          Salva o CycloneDX JSON em arquivo

  ${ANSI.bold}chimeraguard adapters [pasta]${ANSI.reset}      Orquestra ferramentas externas (semgrep, trivy, gitleaks, nuclei)
    Opções:
      --list                      Lista ferramentas instaladas no ambiente
      --tools=<lista>             Filtra adaptadores (ex: --tools=trivy,semgrep)
      --url=<https://...>         Alvo para Nuclei (protegido por Scope Guard)

  ${ANSI.bold}chimeraguard trust [pasta]${ANSI.reset}         Auditoria de quarentena pré-execução (IDE, IA, MCP, Unicode & scripts)
    Opções:
      --fail-on=<critical|high>   Define severidade mínima para bloquear (padrão: high)
      --json / --sarif            Exporta relatório em JSON ou SARIF v2.1.0

  ${ANSI.bold}chimeraguard mcp${ANSI.reset}                   Inicia servidor MCP nativo (stdio JSON-RPC 2.0 para agentes de IA)

  ${ANSI.bold}chimeraguard mcp-lock [pasta]${ANSI.reset}      Anti-Rug-Pull: fixa ou verifica hashes SHA-256 dos servidores MCP
    Opções:
      --write                     Gera/atualiza .chimeraguard/mcp-lock.json
      --verify                    Verifica integridade (exit 1 se houver drift)

  ${ANSI.bold}chimeraguard logs${ANSI.reset}                  Exibe e verifica logs imutáveis OCSF (.chimeraguard/audit-log.jsonl)
    Opções:
      --verify                    Valida a cadeia SHA-256 de ponta a ponta
      --limit=<N>                 Limita aos últimos N eventos (padrão: 20)

  ${ANSI.bold}chimeraguard feed${ANSI.reset}                  Feed de vulnerabilidades recentes com filtro de validação e fontes
    Opções:
      --sync / --offline          Sincroniza fontes ao vivo ou usa apenas cache local
      --days=<N>                  Filtra vulnerabilidades dos últimos N dias
      --validated / --exploited   Filtra apenas falhas validadas ou exploradas na natureza (KEV)
      --min-severity=<nivel>      CRITICAL | HIGH | MEDIUM | LOW
      --ecosystem=<nome>          Filtra por ecossistema/produto (ex: npm, php, next)
      --query=<texto> --limit=<N> Busca por texto/CVE e limita resultados (padrão: 15)
  
  ${ANSI.bold}chimeraguard jwt <token>${ANSI.reset}           Auditor de tokens JWT (detecta alg: none, expiração e decodifica claims)

  ${ANSI.bold}chimeraguard subdomains <dominio>${ANSI.reset}  Descoberta passiva de subdomínios via Certificate Transparency

  ${ANSI.bold}chimeraguard dns <dominio>${ANSI.reset}         Inspeciona registros anti-phishing SPF, DMARC e DNSSEC

  ${ANSI.bold}chimeraguard entropy <senha>${ANSI.reset}       Calcula bits de Shannon e tempo de quebra em GPU cluster

  ${ANSI.bold}chimeraguard init-config${ANSI.reset}           Gera o template de configuração de escopo e IA

  ${ANSI.bold}chimeraguard tasks <subcomando>${ANSI.reset}    Orquestrador stateful de tarefas (create, list, show, run, approve, retest, pause, archive)
    Opções:
      --category=<tipo>           recon | web-edge | api-hardening | code-sast | supply-chain | full-squad | red-team | purple-exercise | custom
      --target=<alvo>             URL, domínio, IP ou diretório alvo
      --engines=<lista>           Engines explícitas separadas por vírgula (ex: audit,ssl,waf)
      --auto-approve / --no-expand Aprova etapas ativas / desativa expansão determinística de regras
      --run / --json              Executa imediatamente ao criar / saída em JSON

  ${ANSI.bold}chimeraguard red-probe <url>${ANSI.reset}      Sondagem Red Team não-destrutiva (api, web, rate) sob LGPD & ScopeGuard
    Opções:
      --probes=<lista>            api,web,rate (padrão: api,web,rate)
      --confirm-auth              Confirmação explícita de autorização para alvos externos
      --legal-basis=<base>        OWNER_CONSENT | CONTRACTUAL_PENTEST | LEGITIMATE_INTEREST_SELF_AUDIT
      --burst=<3-12> --json       Tamanho da rajada rate-probe (máx 12) / saída em JSON

  ${ANSI.bold}chimeraguard blue-rules <taskId>${ANSI.reset}  Gera regras Blue Team (Sigma YAML, Cloudflare WAF, ModSecurity, Nginx) + Purple Scorecard
    Opções:
      --format=<sigma|json>       Formato de saída (padrão: sigma)
      --output=<arquivo>          Salva bundle Sigma/JSON em arquivo

  ${ANSI.bold}chimeraguard dashboard${ANSI.reset}             Inicia o Console Web local Red/Blue/Purple (padrão ao abrir o .exe)
    Opções:
      --port=<N> --host=<addr>    Porta e host local (padrão: 127.0.0.1:3333)
      --no-open                   Não abre o navegador automaticamente

  ${ANSI.bold}chimeraguard lab-init${ANSI.reset}              Gera chimeraguard.config.json com strictMode=true para seus domínios
    Opções:
      --domains=<a.com,b.com>     Domínios próprios autorizados além de localhost/127.0.0.1

  ${ANSI.bold}chimeraguard lab-target${ANSI.reset}            Sobe alvo de treino local (127.0.0.1) com modo vulnerável/hardened
    Opções:
      --port=<N> --hardened       Porta local (padrão: 4040) / inicia em modo Blue Team hardened

  ${ANSI.bold}chimeraguard assets${ANSI.reset}                Exibe o Grafo de Ativos compartilhado e Matriz de Cobertura
    Opções:
      --coverage                  Destaca matriz de cobertura e próximos checks recomendados
      --asset=<id>                Consulta contexto bidirecional de um ativo específico
      --json                      Saída em JSON

  ${ANSI.bold}chimeraguard doctor${ANSI.reset}                Diagnóstico multi-plataforma (OS, Node, Git, ferramentas & caminhos MCP)

  ${ANSI.bold}chimeraguard help${ANSI.reset}                  Exibe este menu de ajuda
`);
}

async function runTasks() {
  const sub = (args[1] || "list").toLowerCase();
  const isJson = args.includes("--json");
  const getFlag = (prefix: string): string | undefined => {
    const found = args.find((a) => a.startsWith(prefix));
    return found ? found.slice(prefix.length) : undefined;
  };

  if (sub === "--help" || sub === "-h" || sub === "help") {
    if (!isJson) printBanner();
    console.log(`Uso: chimeraguard tasks <create|list|show|run|approve|retest|pause|archive> [opções]
  create   --category=<${Object.keys(TASK_PLAYBOOKS).join("|")}|custom> --target=<alvo> [--name=...] [--goal=...] [--engines=a,b] [--url=...] [--run] [--auto-approve] [--no-expand]
  list     [--status=<status>] [--all]
  show     <taskId>
  run      <taskId> [--auto-approve] [--offline]
  approve  <taskId> [--step=<stepId>|all] [--run]
  retest   <taskId> [--finding=<findingId>] [--offline]
  pause    <taskId>
  archive  <taskId>
`);
    return;
  }

  try {
    if (sub === "create") {
      const category = (getFlag("--category=") || "web-edge") as TaskCategory;
      const target = getFlag("--target=") || args[2];
      if (!target || target.startsWith("--")) {
        console.error(`${ANSI.red}❌ Informe --target=<url|dominio|pasta>.${ANSI.reset}`);
        process.exit(1);
      }
      const enginesRaw = getFlag("--engines=");
      const engines = enginesRaw
        ? (enginesRaw.split(",").map((s) => s.trim()).filter(Boolean) as TaskEngineId[])
        : undefined;
      const autoApproveActive = args.includes("--auto-approve");
      const task = createTask({
        category,
        target,
        name: getFlag("--name="),
        goal: getFlag("--goal="),
        engines,
        secondaryUrl: getFlag("--url="),
        autoExpand: !args.includes("--no-expand"),
        requireApprovalForActive: !autoApproveActive,
      });

      const finalTask = args.includes("--run")
        ? await runTask(task.id, {
            autoApproveActive,
            offline: args.includes("--offline"),
          })
        : task;

      if (isJson) {
        console.log(JSON.stringify(finalTask, null, 2));
      } else {
        printBanner();
        console.log(`${ANSI.green}✅ Tarefa criada:${ANSI.reset} ${ANSI.bold}${finalTask.id}${ANSI.reset} (${finalTask.status})`);
        console.log(`   Alvo: ${finalTask.target} | Etapas: ${finalTask.progress.completed}/${finalTask.progress.total} | Grade: ${finalTask.securityGrade}`);
      }
      return;
    }

    if (sub === "list") {
      const status = getFlag("--status=") as TaskStatus | undefined;
      const tasks = listTasks({ status, includeArchived: args.includes("--all") });
      if (isJson) {
        console.log(JSON.stringify({ total: tasks.length, tasks }, null, 2));
      } else {
        printBanner();
        console.log(`📋 Tarefas encontradas: ${tasks.length}`);
        for (const t of tasks) {
          console.log(
            `  • ${ANSI.bold}${t.id}${ANSI.reset} [${t.status}] ${t.category} -> ${t.target} (${t.progress.completed}/${t.progress.total}, Grade ${t.securityGrade}, ${t.findings.length} achados)`
          );
        }
      }
      return;
    }

    const taskId = args[2];
    if (!taskId) {
      console.error(`${ANSI.red}❌ Informe o ID da tarefa.${ANSI.reset}`);
      process.exit(1);
    }

    if (sub === "show") {
      const task = getTask(taskId);
      if (!task) {
        console.error(`${ANSI.red}❌ Tarefa não encontrada: ${taskId}${ANSI.reset}`);
        process.exit(1);
      }
      if (isJson) {
        console.log(JSON.stringify(task, null, 2));
      } else {
        printBanner();
        console.log(`${ANSI.bold}${task.name}${ANSI.reset} (${task.id})`);
        console.log(`Status: ${task.status} | Alvo: ${task.target} | Grade: ${task.securityGrade} | Progresso: ${task.progress.completed}/${task.progress.total}`);
        for (const s of task.steps) {
          console.log(`  - [${s.status}] ${s.engineId} (${s.riskLevel}) -> ${s.target} (${s.findingsCount} achados)`);
        }
      }
      return;
    }

    if (sub === "run") {
      const task = await runTask(taskId, {
        autoApproveActive: args.includes("--auto-approve"),
        offline: args.includes("--offline"),
      });
      if (isJson) {
        console.log(JSON.stringify(task, null, 2));
      } else {
        printBanner();
        console.log(`⚡ Tarefa ${ANSI.bold}${task.id}${ANSI.reset}: ${task.status} (${task.progress.completed}/${task.progress.total}, Grade ${task.securityGrade})`);
      }
      return;
    }

    if (sub === "approve") {
      const stepFlag = getFlag("--step=");
      const stepIds = !stepFlag || stepFlag === "all" ? "all" : stepFlag.split(",").map((s) => s.trim());
      let task = approveTaskSteps(taskId, stepIds);
      if (args.includes("--run")) {
        task = await runTask(taskId, { offline: args.includes("--offline") });
      }
      if (isJson) {
        console.log(JSON.stringify(task, null, 2));
      } else {
        printBanner();
        console.log(`${ANSI.green}✅ Etapas ativas aprovadas para ${task.id}${ANSI.reset} (status: ${task.status})`);
      }
      return;
    }

    if (sub === "retest") {
      const findingFlag = getFlag("--finding=");
      const findingIds = findingFlag ? findingFlag.split(",").map((s) => s.trim()) : undefined;
      const result = await retestTask(taskId, {
        findingIds,
        offline: args.includes("--offline"),
      });
      if (isJson) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        printBanner();
        console.log(
          `🔁 Retest ${result.task.id}: ${result.report.fixedCount} FIXED, ${result.report.stillOpenCount} STILL_OPEN, ${result.report.regressedCount} REGRESSED (Grade ${result.task.securityGrade})`
        );
      }
      return;
    }

    if (sub === "pause") {
      const task = pauseTask(taskId);
      console.log(isJson ? JSON.stringify(task, null, 2) : `⏸️ Tarefa ${task.id} pausada.`);
      return;
    }

    if (sub === "archive") {
      const task = archiveTask(taskId);
      console.log(isJson ? JSON.stringify(task, null, 2) : `🗄️ Tarefa ${task.id} arquivada.`);
      return;
    }

    console.error(`${ANSI.red}❌ Subcomando desconhecido: ${sub}${ANSI.reset}`);
    process.exit(1);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (isJson) {
      console.log(JSON.stringify({ error: msg }, null, 2));
    } else {
      console.error(`${ANSI.red}❌ Erro:${ANSI.reset} ${msg}`);
    }
    process.exit(1);
  }
}

function runAssets() {
  const isJson = args.includes("--json");
  const assetFlag = args.find((a) => a.startsWith("--asset="));
  const assetGraph = loadAssetGraph();
  const expGraphs = listExplorationGraphs();

  if (assetFlag) {
    const assetId = assetFlag.slice("--asset=".length);
    const ctx = queryAssetContext(assetGraph, expGraphs, assetId);
    if (isJson) {
      console.log(JSON.stringify(ctx, null, 2));
    } else {
      printBanner();
      if (!ctx.asset) {
        console.log(`Ativo não encontrado: ${assetId}`);
      } else {
        console.log(`Asset: ${ctx.asset.label} (${ctx.asset.type}) | Findings: ${ctx.findingsCount}`);
        console.log(`Cobertura: ${ctx.coverage?.coveragePercent ?? 100}% | Faltando: ${ctx.coverage?.missingChecks.join(", ") || "nenhum"}`);
      }
    }
    return;
  }

  const coverage = computeCoverageMatrix(assetGraph, expGraphs);
  if (isJson) {
    console.log(JSON.stringify({ assetGraph, coverage }, null, 2));
  } else {
    printBanner();
    console.log(`🕸️ Ativos: ${coverage.totalAssets} | Cobertura Global: ${coverage.overallCoveragePercent}%`);
    for (const row of coverage.rows) {
      console.log(
        `  • [${row.assetType}] ${row.label} — ${row.coveragePercent}% (${row.completedChecks.length}/${row.applicableChecks.length}) | Faltam: ${row.missingChecks.join(", ") || "-"}`
      );
    }
    if (coverage.recommendedNextChecks.length > 0) {
      console.log(`\n🎯 Próximos Checks Recomendados:`);
      for (const rec of coverage.recommendedNextChecks.slice(0, 8)) {
        console.log(`  - ${rec.engineId} em ${rec.target} (${rec.reason})`);
      }
    }
  }
}

async function runRedProbeCli() {
  const targetUrl = args[1];
  const isJson = args.includes("--json");
  if (!targetUrl || targetUrl === "--help" || targetUrl === "-h") {
    if (!isJson) printBanner();
    console.log(`Uso: chimeraguard red-probe <url> [--probes=api,web,rate] [--confirm-auth] [--legal-basis=OWNER_CONSENT] [--burst=8] [--json]`);
    return;
  }

  const getFlag = (prefix: string): string | undefined => {
    const found = args.find((a) => a.startsWith(prefix));
    return found ? found.slice(prefix.length) : undefined;
  };

  const probesRaw = (getFlag("--probes=") || "api,web,rate")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  const authorizedConfirmed = args.includes("--confirm-auth");
  const legalBasis = getFlag("--legal-basis=") as LgpdLegalBasis | undefined;
  const burstRaw = getFlag("--burst=");
  const burstCount = burstRaw ? parseInt(burstRaw, 10) : undefined;
  const config = loadObsidianConfig();

  try {
    const reports: RedProbeReport[] = [];
    if (probesRaw.includes("api")) {
      reports.push(
        await runApiBoundaryProbe(targetUrl, { config, authorizedConfirmed, legalBasis })
      );
    }
    if (probesRaw.includes("web")) {
      reports.push(
        await runWebCanaryProbe(targetUrl, { config, authorizedConfirmed, legalBasis })
      );
    }
    if (probesRaw.includes("rate")) {
      reports.push(
        await runRateLimitResilienceProbe(targetUrl, {
          config,
          authorizedConfirmed,
          legalBasis,
          burstCount,
        })
      );
    }

    const scorecard = buildPurpleTeamScorecard({ target: targetUrl, redReports: reports });
    if (isJson) {
      console.log(JSON.stringify({ reports, scorecard }, null, 2));
      return;
    }

    printBanner();
    console.log(`🟣 ${ANSI.bold}Purple Scorecard (${targetUrl}):${ANSI.reset} Grade ${scorecard.grade} (${scorecard.blueDefenseScore}% Defesa)`);
    console.log(`   Blocked: ${scorecard.blockedCount} | Exposed: ${scorecard.exposedCount} | LGPD Scrubbing: ATIVO`);
    for (const rep of reports) {
      console.log(`\n  [${rep.probeId}] ${rep.blockedCount}/${rep.totalVectorsTested} bloqueados`);
      for (const f of rep.findings) {
        const badge = f.purpleVerdict === "EXPOSED" ? `${ANSI.red}EXPOSED${ANSI.reset}` : `${ANSI.green}${f.purpleVerdict}${ANSI.reset}`;
        console.log(`    • [${badge}] ${f.vector}: ${f.title}`);
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (isJson) {
      console.log(JSON.stringify({ error: msg }, null, 2));
    } else {
      console.error(`${ANSI.red}❌ Erro Red Probe:${ANSI.reset} ${msg}`);
    }
    process.exit(1);
  }
}

function runBlueRulesCli() {
  const taskId = args[1];
  const isJson = args.includes("--json") || args.includes("--format=json");
  if (!taskId || taskId === "--help" || taskId === "-h") {
    if (!isJson) printBanner();
    console.log(`Uso: chimeraguard blue-rules <taskId> [--format=sigma|json] [--output=<arquivo>]`);
    return;
  }

  const getFlag = (prefix: string): string | undefined => {
    const found = args.find((a) => a.startsWith(prefix));
    return found ? found.slice(prefix.length) : undefined;
  };

  try {
    const scorecard = getTaskPurpleScorecard(taskId);
    const task = getTask(taskId);
    const countermeasures =
      scorecard.countermeasures.length > 0
        ? scorecard.countermeasures
        : (task?.findings || []).map((f) =>
            generateBlueCountermeasureForFinding({
              category: f.category,
              title: f.title,
              severity: f.severity,
              target: f.target,
              cwe: f.cwe,
            })
          );
    const sigmaBundleYaml = exportSigmaBundleYaml(countermeasures);
    const outputFile = getFlag("--output=");
    const content = isJson
      ? JSON.stringify({ scorecard, countermeasures, sigmaBundleYaml }, null, 2)
      : sigmaBundleYaml || "# No exposed findings requiring Sigma countermeasures.";

    if (outputFile) {
      fs.writeFileSync(path.resolve(outputFile), content, "utf8");
      if (!isJson) console.log(`✅ Blue Team rules salvas em: ${outputFile}`);
      return;
    }
    console.log(content);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`${ANSI.red}❌ Erro Blue Rules:${ANSI.reset} ${msg}`);
    process.exit(1);
  }
}

async function runDashboardCli() {
  const getFlag = (prefix: string): string | undefined => {
    const found = args.find((a) => a.startsWith(prefix));
    return found ? found.slice(prefix.length) : undefined;
  };
  const portRaw = getFlag("--port=");
  const port = portRaw ? parseInt(portRaw, 10) : undefined;
  const host = getFlag("--host=") || "127.0.0.1";
  const openBrowser = !args.includes("--no-open");

  await startDashboardServer({ port, host, openBrowser });
}

function runLabInitCli() {
  const isJson = args.includes("--json");
  const domainsFlag = args.find((a) => a.startsWith("--domains="));
  const ownedDomains = domainsFlag
    ? domainsFlag
        .slice("--domains=".length)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : [];

  const { configPath, config } = generateControlledLabConfig({ ownedDomains });
  if (isJson) {
    console.log(JSON.stringify({ configPath, config }, null, 2));
    return;
  }

  printBanner();
  console.log(`${ANSI.green}✅ Ambiente Controlado (Strict Mode) inicializado:${ANSI.reset} ${configPath}`);
  console.log(`   • strictMode: ${config.scope.strictMode}`);
  console.log(`   • allowlist:  ${config.scope.allowlist.join(", ")}`);
  console.log(`   • blocklist:  ${config.scope.blocklist.join(", ")}`);
}

function runLabTargetCli() {
  const portFlag = args.find((a) => a.startsWith("--port="));
  const port = portFlag ? parseInt(portFlag.slice("--port=".length), 10) || 4040 : 4040;
  const hardened = args.includes("--hardened");
  const { server } = createControlledLabServer({ hardened });

  server.listen(port, "127.0.0.1", () => {
    const url = `http://127.0.0.1:${port}`;
    printBanner();
    console.log(`🧪 ${ANSI.bold}ChimeraGuard Controlled Cyber-Lab ativo em:${ANSI.reset} ${ANSI.cyan}${url}${ANSI.reset}`);
    console.log(`   Modo inicial: ${hardened ? `${ANSI.green}HARDENED (BLUE)${ANSI.reset}` : `${ANSI.yellow}VULNERABLE (RED PRACTICE)${ANSI.reset}`}`);
    console.log(`   Alternar modo: POST ${url}/_lab/mode {"hardened": true|false}`);
    console.log(`\n   Exemplo Red Team:  chimeraguard red-probe ${url} --confirm-auth`);
    console.log(`   Exemplo Purple:    chimeraguard tasks create --category=purple-exercise --target=${url} --run --auto-approve\n`);
  });
}

switch (command) {
  case "audit":
    runAudit();
    break;
  case "origin":
  case "origin-leak":
  case "origin-bypass":
  case "bypass":
    runOrigin();
    break;
  case "php":
  case "vulns":
  case "cve":
  case "cves":
  case "exposure":
  case "misconfig":
    runPhpAndVulns();
    break;
  case "ssl":
  case "tls":
  case "cert":
    runSsl();
    break;
  case "tech":
  case "stack":
  case "wappalyzer":
    runTech();
    break;
  case "methods":
  case "http-methods":
  case "verbs":
    runMethods();
    break;
  case "redirects":
  case "open-redirect":
  case "redirect":
    runRedirects();
    break;
  case "waf":
  case "firewall":
    runWaf();
    break;
  case "ports":
  case "port-scan":
  case "nmap":
    runPorts();
    break;
  case "dns":
    runDns();
    break;
  case "scan-dir":
  case "scan":
  case "sast":
    runScanDir();
    break;
  case "deps":
  case "sca":
  case "supply-chain":
  case "npm-audit":
    runDeps();
    break;
  case "update-db":
  case "update-intel":
  case "sync-db":
  case "threat-db":
    runUpdateDb();
    break;
  case "squad":
  case "full":
  case "full-audit":
  case "all":
    runSquad();
    break;
  case "infra":
  case "iac":
  case "docker":
  case "ci":
    runInfra();
    break;
  case "code":
  case "polyglot":
    runCodePolyglot();
    break;
  case "db":
  case "sql":
  case "rls":
    runDbAudit();
    break;
  case "sbom":
  case "cyclonedx":
    runSbom();
    break;
  case "adapters":
  case "tools":
  case "external":
  case "hybrid":
    runAdapters();
    break;
  case "trust":
  case "quarantine":
  case "inspect-repo":
  case "trust-check":
    runTrust();
    break;
  case "mcp":
  case "mcp-server":
    startMcpStdioServer({ version: CLI_VERSION });
    break;
  case "mcp-lock":
  case "lock-mcp":
    runMcpLock();
    break;
  case "logs":
  case "audit-log":
  case "audit-logs":
    runLogs();
    break;
  case "feed":
  case "news":
  case "advisories":
  case "latest-cves":
    runFeed();
    break;
  case "jwt":
    runJwt();
    break;
  case "subdomains":
  case "subs":
    runSubdomains();
    break;
  case "entropy":
    runEntropy();
    break;
  case "init-config":
  case "init":
  case "config":
    runInitConfig();
    break;
  case "doctor":
  case "env":
  case "platform":
  case "check-env":
    runDoctor();
    break;
  case "tasks":
  case "task":
  case "ops":
  case "missions":
    runTasks();
    break;
  case "assets":
  case "coverage":
  case "graph":
    runAssets();
    break;
  case "red-probe":
  case "red":
  case "purple":
    runRedProbeCli();
    break;
  case "blue-rules":
  case "sigma":
  case "blue":
    runBlueRulesCli();
    break;
  case "dashboard":
  case "studio":
  case "ui":
    runDashboardCli();
    break;
  case "lab-init":
    runLabInitCli();
    break;
  case "lab-target":
  case "lab":
    runLabTargetCli();
    break;
  case "version":
  case "-v":
  case "--version":
    console.log(`ChimeraGuard CLI v${CLI_VERSION} (formerly ObsidianSec)`);
    break;
  default:
    printHelp();
    break;
}