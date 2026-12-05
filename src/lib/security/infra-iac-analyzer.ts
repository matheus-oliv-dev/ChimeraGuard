/**
 * Infra, Container & CI/CD (IaC) Security Analyzer
 * Audita Dockerfile, docker-compose, GitHub Actions, Kubernetes e Terraform
 * sem dependências externas.
 */

import fs from "node:fs";
import path from "node:path";

export type InfraCategory =
  | "DOCKER"
  | "COMPOSE"
  | "GITHUB_ACTIONS"
  | "KUBERNETES"
  | "TERRAFORM";

export interface InfraFinding {
  id: string;
  category: InfraCategory;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cwe: string;
  filePath: string;
  lineNumber: number;
  title: string;
  evidence: string;
  remediation: string;
}

export interface InfraAuditReport {
  directory: string;
  filesScanned: number;
  categoriesDetected: InfraCategory[];
  findings: InfraFinding[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    totalIssues: number;
  };
  riskScore: number;
  securityGrade: "A+" | "A" | "B" | "C" | "D" | "F";
  overallStatus: "SECURE" | "WARNING" | "VULNERABLE" | "CRITICAL";
  durationMs: number;
}

const IGNORED_INFRA_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "vendor",
  ".venv",
  "venv",
  "bin",
  ".chimeraguard",
  ".obsidiansec",
  ".obsidiansec_test_cache",
  "tests",
]);

const SENSITIVE_VAR_NAME =
  /(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|DATABASE_URL|AWS_SECRET_ACCESS_KEY)/i;

/**
 * Audita um Dockerfile em busca de execução como root, tags mutáveis, segredos e downloads inseguros.
 */
export function analyzeDockerfile(content: string, relPath: string = "Dockerfile"): InfraFinding[] {
  const findings: InfraFinding[] = [];
  const lines = content.split(/\r?\n/);

  let hasFrom = false;
  let onlyScratch = true;
  let lastUser: string | null = null;
  let lastUserLine = 1;
  const stageAliases = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    const fromMatch = trimmed.match(/^FROM\s+(?:--platform=[^\s]+\s+)?([^\s]+)(?:\s+AS\s+([a-zA-Z0-9_.-]+))?/i);
    if (fromMatch) {
      hasFrom = true;
      const imageRef = fromMatch[1];
      const alias = fromMatch[2];
      const imageLower = imageRef.toLowerCase();

      if (imageLower !== "scratch") {
        onlyScratch = false;
      }

      if (alias) {
        stageAliases.add(alias.toLowerCase());
      }

      const isStageRef = stageAliases.has(imageLower) && !imageRef.includes("/") && !imageRef.includes(":");
      if (imageLower !== "scratch" && !isStageRef && !imageRef.includes("@sha256:")) {
        if (/:latest$/i.test(imageRef) || !imageRef.includes(":")) {
          findings.push({
            id: "DOCKER-LATEST-TAG",
            category: "DOCKER",
            severity: "MEDIUM",
            cwe: "CWE-1104",
            filePath: relPath,
            lineNumber: lineNum,
            title: `Imagem base Docker sem versão fixa ou usando ':latest' (${imageRef})`,
            evidence: trimmed.slice(0, 120),
            remediation: "Fixe uma tag semântica específica ou digest imutável (@sha256:...).",
          });
        }
      }
      continue;
    }

    const userMatch = trimmed.match(/^USER\s+([^\s:]+)/i);
    if (userMatch) {
      lastUser = userMatch[1].toLowerCase();
      lastUserLine = lineNum;
      continue;
    }

    // ENV / ARG com segredo literal
    const envArgMatch = trimmed.match(/^(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s+)\s*(.+)$/i);
    if (envArgMatch) {
      const varName = envArgMatch[1];
      const varVal = envArgMatch[2].trim().replace(/^["']|["']$/g, "");
      if (
        SENSITIVE_VAR_NAME.test(varName) &&
        varVal.length > 0 &&
        !varVal.startsWith("$")
      ) {
        findings.push({
          id: "DOCKER-SECRET-ENV-ARG",
          category: "DOCKER",
          severity: "CRITICAL",
          cwe: "CWE-798",
          filePath: relPath,
          lineNumber: lineNum,
          title: `Credencial ou segredo hardcoded em ${trimmed.split(/\s+/)[0].toUpperCase()} (${varName})`,
          evidence: `${varName}=[REDACTED]`,
          remediation: "Use runtime secrets (--mount=type=secret ou variáveis de ambiente em runtime), nunca embutidos na imagem.",
        });
      }
      continue;
    }

    if (/^RUN\b/i.test(trimmed) && /\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash)\b/i.test(trimmed)) {
      findings.push({
        id: "DOCKER-PIPE-SHELL",
        category: "DOCKER",
        severity: "HIGH",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Download e execução direta via pipe para shell em instrução RUN",
        evidence: trimmed.slice(0, 120),
        remediation: "Baixe o script, valide checksum SHA-256 antes de executar ou use pacotes oficiais.",
      });
      continue;
    }

    if (/^ADD\s+https?:\/\//i.test(trimmed)) {
      findings.push({
        id: "DOCKER-ADD-URL",
        category: "DOCKER",
        severity: "MEDIUM",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Uso de ADD com URL remota sem verificação de integridade",
        evidence: trimmed.slice(0, 120),
        remediation: "Prefira curl/wget com verificação de hash SHA-256 ou COPY de arquivos locais.",
      });
      continue;
    }

    const exposeMatch = trimmed.match(/^EXPOSE\s+(.+)$/i);
    if (exposeMatch) {
      const ports = exposeMatch[1].match(/\b(22|3306|5432|6379|27017|9200)\b/g);
      if (ports && ports.length > 0) {
        findings.push({
          id: "DOCKER-SENSITIVE-PORT",
          category: "DOCKER",
          severity: "MEDIUM",
          cwe: "CWE-200",
          filePath: relPath,
          lineNumber: lineNum,
          title: `Porta sensível de banco/administração exposta no Dockerfile (${ports.join(", ")})`,
          evidence: trimmed,
          remediation: "Evite expor portas administrativas ou de banco de dados diretamente na imagem.",
        });
      }
    }
  }

  if (hasFrom && !onlyScratch && (lastUser === null || lastUser === "root" || lastUser === "0")) {
    findings.push({
      id: "DOCKER-ROOT-USER",
      category: "DOCKER",
      severity: "HIGH",
      cwe: "CWE-250",
      filePath: relPath,
      lineNumber: lastUserLine,
      title: "Container configurado para executar como usuário 'root'",
      evidence: lastUser ? `USER ${lastUser}` : "Nenhuma instrução USER não-root definida",
      remediation: "Crie e utilize um usuário sem privilégios (ex: 'USER node' ou 'USER 10001').",
    });
  }

  return findings;
}

/**
 * Audita arquivos docker-compose.yml / compose.yaml.
 */
export function analyzeDockerCompose(
  content: string,
  relPath: string = "docker-compose.yml"
): InfraFinding[] {
  const findings: InfraFinding[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (/^privileged:\s*true\b/i.test(trimmed)) {
      findings.push({
        id: "COMPOSE-PRIVILEGED",
        category: "COMPOSE",
        severity: "CRITICAL",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Serviço Docker Compose rodando em modo 'privileged: true'",
        evidence: trimmed,
        remediation: "Remova 'privileged: true' e conceda apenas capabilities mínimas em 'cap_add'.",
      });
    } else if (/\/var\/run\/docker\.sock/i.test(trimmed)) {
      findings.push({
        id: "COMPOSE-DOCKER-SOCKET",
        category: "COMPOSE",
        severity: "CRITICAL",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Montagem do socket do Docker (/var/run/docker.sock) dentro do container",
        evidence: trimmed.slice(0, 120),
        remediation: "Evite montar o docker.sock; o acesso ao socket equivale a root no host.",
      });
    } else if (/^(?:network_mode|pid|ipc):\s*["']?host["']?\s*$/i.test(trimmed)) {
      findings.push({
        id: "COMPOSE-HOST-NAMESPACE",
        category: "COMPOSE",
        severity: "HIGH",
        cwe: "CWE-284",
        filePath: relPath,
        lineNumber: lineNum,
        title: `Compartilhamento de namespace do host (${trimmed})`,
        evidence: trimmed,
        remediation: "Remova o compartilhamento de namespace 'host' e use redes Docker isoladas.",
      });
    } else if (
      /^-\s*["']?(?:0\.0\.0\.0:)?(?:5432|3306|6379|27017|9200):\d+["']?\s*$/.test(trimmed)
    ) {
      findings.push({
        id: "COMPOSE-DB-PUBLIC-PORT",
        category: "COMPOSE",
        severity: "HIGH",
        cwe: "CWE-284",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Porta de banco de dados publicada em todas as interfaces (0.0.0.0)",
        evidence: trimmed,
        remediation: "Restrinja o bind para localhost (ex: '127.0.0.1:5432:5432') ou mantenha apenas na rede interna.",
      });
    } else {
      const secretMatch = trimmed.match(
        /^-?\s*(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|JWT_SECRET|SECRET_KEY)\s*(?:=|:)\s*(.+)$/i
      );
      if (secretMatch) {
        const key = secretMatch[1];
        const val = secretMatch[2].trim().replace(/^["']|["']$/g, "");
        if (val.length > 0 && !val.startsWith("${") && !val.startsWith("$")) {
          findings.push({
            id: "COMPOSE-HARDCODED-SECRET",
            category: "COMPOSE",
            severity: "HIGH",
            cwe: "CWE-798",
            filePath: relPath,
            lineNumber: lineNum,
            title: `Segredo hardcoded no Compose (${key})`,
            evidence: `${key}=[REDACTED]`,
            remediation: "Substitua por interpolação de variável de ambiente (${" + key + "}) ou Docker secrets.",
          });
        }
      }
    }
  }

  return findings;
}

/**
 * Audita workflows do GitHub Actions (.github/workflows/*.yml).
 */
export function analyzeGitHubWorkflow(
  content: string,
  relPath: string
): InfraFinding[] {
  const findings: InfraFinding[] = [];
  const lines = content.split(/\r?\n/);

  const hasPermissionsBlock = /^\s*permissions\s*:/m.test(content);
  const hasPullRequestTarget = /\bpull_request_target\b/.test(content);
  const hasPrHeadCheckout = /github\.event\.pull_request\.head\.(?:ref|sha)/.test(content);

  if (!hasPermissionsBlock) {
    findings.push({
      id: "GHA-MISSING-PERMISSIONS",
      category: "GITHUB_ACTIONS",
      severity: "LOW",
      cwe: "CWE-276",
      filePath: relPath,
      lineNumber: 1,
      title: "Workflow GitHub Actions sem declaração explícita de 'permissions'",
      evidence: "Bloco 'permissions:' ausente (pode herdar permissões amplas do GITHUB_TOKEN).",
      remediation: "Declare 'permissions: { contents: read }' no topo do workflow seguindo o princípio do menor privilégio.",
    });
  }

  if (hasPullRequestTarget && hasPrHeadCheckout) {
    const lineIdx = lines.findIndex((l) => /pull_request_target/.test(l));
    findings.push({
      id: "GHA-PULL-REQUEST-TARGET",
      category: "GITHUB_ACTIONS",
      severity: "HIGH",
      cwe: "CWE-829",
      filePath: relPath,
      lineNumber: lineIdx >= 0 ? lineIdx + 1 : 1,
      title: "Combinação perigosa de 'pull_request_target' com checkout do código do PR (Pwn Request)",
      evidence: "pull_request_target + checkout de github.event.pull_request.head",
      remediation: "Use 'pull_request' padrão ou não faça checkout/execução de código não confiável com secrets expostos.",
    });
  }

  const dangerousContextRegex =
    /\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|discussion|head_commit)\.(?:title|body|message)|github\.head_ref)\s*\}\}/;

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (/^permissions\s*:\s*write-all\b/i.test(trimmed)) {
      findings.push({
        id: "GHA-WRITE-ALL-PERMISSIONS",
        category: "GITHUB_ACTIONS",
        severity: "HIGH",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Permissão excessiva 'permissions: write-all' no GitHub Actions",
        evidence: trimmed,
        remediation: "Conceda apenas os escopos mínimos necessários (ex: contents: read).",
      });
    }

    // Script injection: ignora linhas seguras de declaração de env/if/name
    if (
      dangerousContextRegex.test(trimmed) &&
      !/^(?:if|name)\s*:/.test(trimmed) &&
      !/^[A-Z0-9_]+\s*:\s*\$\{\{/.test(trimmed)
    ) {
      findings.push({
        id: "GHA-SCRIPT-INJECTION",
        category: "GITHUB_ACTIONS",
        severity: "CRITICAL",
        cwe: "CWE-94",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Script Injection em GitHub Actions via contexto controlável por atacante",
        evidence: trimmed.slice(0, 120),
        remediation: "Passe a expressão via variável de ambiente intermediária ('env:') antes de usar no bloco 'run:'.",
      });
    }

    const usesMatch = trimmed.match(/^-?\s*uses\s*:\s*([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)@(main|master|HEAD)\b/i);
    if (usesMatch) {
      const owner = usesMatch[1].toLowerCase();
      if (owner !== "actions" && owner !== "github") {
        findings.push({
          id: "GHA-UNPINNED-THIRD-PARTY-ACTION",
          category: "GITHUB_ACTIONS",
          severity: "MEDIUM",
          cwe: "CWE-829",
          filePath: relPath,
          lineNumber: lineNum,
          title: `Action de terceiros sem commit SHA imutável (${usesMatch[1]}/${usesMatch[2]}@${usesMatch[3]})`,
          evidence: trimmed,
          remediation: "Fixe a action pelo hash SHA-1 completo de 40 caracteres do commit.",
        });
      }
    }
  }

  return findings;
}

/**
 * Audita manifestos Kubernetes (Deployment, Pod, DaemonSet, etc.).
 */
export function analyzeKubernetesManifest(
  content: string,
  relPath: string
): InfraFinding[] {
  const findings: InfraFinding[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
      findings.push({
        id: "K8S-PRIVILEGED",
        category: "KUBERNETES",
        severity: "CRITICAL",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Container Kubernetes com 'privileged: true'",
        evidence: trimmed,
        remediation: "Defina 'privileged: false' e 'allowPrivilegeEscalation: false' no securityContext.",
      });
    } else if (/^(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b/i.test(trimmed)) {
      findings.push({
        id: "K8S-HOST-NAMESPACE",
        category: "KUBERNETES",
        severity: "HIGH",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: `Pod Kubernetes compartilhando namespace do nó (${trimmed})`,
        evidence: trimmed,
        remediation: "Remova hostNetwork/hostPID/hostIPC para manter o isolamento do pod.",
      });
    } else if (
      /^allowPrivilegeEscalation\s*:\s*true\b/i.test(trimmed) ||
      /^runAsUser\s*:\s*0\b/i.test(trimmed)
    ) {
      findings.push({
        id: "K8S-ROOT-OR-PRIV-ESC",
        category: "KUBERNETES",
        severity: "HIGH",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: `SecurityContext Kubernetes permissivo (${trimmed})`,
        evidence: trimmed,
        remediation: "Configure 'runAsNonRoot: true', 'runAsUser' > 0 e 'allowPrivilegeEscalation: false'.",
      });
    }
  }

  return findings;
}

/**
 * Audita arquivos Terraform (*.tf).
 */
export function analyzeTerraformFile(content: string, relPath: string): InfraFinding[] {
  const findings: InfraFinding[] = [];
  const lines = content.split(/\r?\n/);

  let inIngressBlock = false;
  let braceDepth = 0;

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;

    if (/\bingress\s*\{/.test(trimmed)) {
      inIngressBlock = true;
      braceDepth = 1;
    } else if (inIngressBlock) {
      const opens = (trimmed.match(/\{/g) || []).length;
      const closes = (trimmed.match(/\}/g) || []).length;
      braceDepth += opens - closes;
      if (braceDepth <= 0) {
        inIngressBlock = false;
        braceDepth = 0;
      }
    }

    if (/acl\s*=\s*["']public-read(?:-write)?["']/i.test(trimmed)) {
      findings.push({
        id: "TF-PUBLIC-S3-ACL",
        category: "TERRAFORM",
        severity: "CRITICAL",
        cwe: "CWE-284",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Bucket S3 Terraform com ACL pública (public-read / public-read-write)",
        evidence: trimmed,
        remediation: "Defina 'acl = \"private\"' e habilite 'aws_s3_bucket_public_access_block'.",
      });
    }

    if (
      (inIngressBlock || /cidr_blocks\s*=/.test(trimmed)) &&
      !(/\begress\b/i.test(trimmed)) &&
      (/["']0\.0\.0\.0\/0["']/.test(trimmed) || /["']::\/0["']/.test(trimmed))
    ) {
      if (inIngressBlock) {
        findings.push({
          id: "TF-PUBLIC-CIDR-INGRESS",
          category: "TERRAFORM",
          severity: "HIGH",
          cwe: "CWE-284",
          filePath: relPath,
          lineNumber: lineNum,
          title: "Regra de ingress aberta para toda a Internet (0.0.0.0/0 ou ::/0)",
          evidence: trimmed.slice(0, 120),
          remediation: "Restrinja cidr_blocks apenas às faixas de IP autorizadas.",
        });
      }
    }

    if (/(?:storage_)?encrypted\s*=\s*false\b/i.test(trimmed)) {
      findings.push({
        id: "TF-UNENCRYPTED-STORAGE",
        category: "TERRAFORM",
        severity: "MEDIUM",
        cwe: "CWE-311",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Armazenamento Terraform configurado sem criptografia em repouso",
        evidence: trimmed,
        remediation: "Defina 'encrypted = true' (ou 'storage_encrypted = true').",
      });
    }
  }

  return findings;
}

/**
 * Varre o diretório do projeto e executa todos os auditores de Infra & CI/CD.
 */
export function auditProjectInfra(targetDir: string = "."): InfraAuditReport {
  const start = Date.now();
  const absDir = path.resolve(targetDir);
  const findings: InfraFinding[] = [];
  const categories = new Set<InfraCategory>();
  let filesScanned = 0;

  function walk(currentDir: string, depth: number) {
    if (depth > 6 || !fs.existsSync(currentDir)) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const relPath = path.relative(absDir, fullPath).replace(/\\/g, "/");

      if (entry.isDirectory()) {
        if (!IGNORED_INFRA_DIRS.has(entry.name)) {
          walk(fullPath, depth + 1);
        }
        continue;
      }

      if (!entry.isFile()) continue;
      const lower = entry.name.toLowerCase();
      if (lower.startsWith(".env")) continue; // Nunca lê .env

      try {
        if (lower === "dockerfile" || lower.startsWith("dockerfile.") || lower.endsWith(".dockerfile")) {
          filesScanned++;
          categories.add("DOCKER");
          findings.push(...analyzeDockerfile(fs.readFileSync(fullPath, "utf-8"), relPath));
        } else if (
          lower === "docker-compose.yml" ||
          lower === "docker-compose.yaml" ||
          lower === "compose.yml" ||
          lower === "compose.yaml"
        ) {
          filesScanned++;
          categories.add("COMPOSE");
          findings.push(...analyzeDockerCompose(fs.readFileSync(fullPath, "utf-8"), relPath));
        } else if (
          relPath.startsWith(".github/workflows/") &&
          (lower.endsWith(".yml") || lower.endsWith(".yaml"))
        ) {
          filesScanned++;
          categories.add("GITHUB_ACTIONS");
          findings.push(...analyzeGitHubWorkflow(fs.readFileSync(fullPath, "utf-8"), relPath));
        } else if (lower.endsWith(".tf")) {
          filesScanned++;
          categories.add("TERRAFORM");
          findings.push(...analyzeTerraformFile(fs.readFileSync(fullPath, "utf-8"), relPath));
        } else if (lower.endsWith(".yml") || lower.endsWith(".yaml")) {
          const content = fs.readFileSync(fullPath, "utf-8");
          if (/^\s*apiVersion\s*:/m.test(content) && /^\s*kind\s*:/m.test(content)) {
            filesScanned++;
            categories.add("KUBERNETES");
            findings.push(...analyzeKubernetesManifest(content, relPath));
          }
        }
      } catch {
        // Ignora arquivos ilegíveis
      }
    }
  }

  walk(absDir, 0);

  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let riskScore = 0;

  for (const f of findings) {
    if (f.severity === "CRITICAL") {
      critical++;
      riskScore += 40;
    } else if (f.severity === "HIGH") {
      high++;
      riskScore += 20;
    } else if (f.severity === "MEDIUM") {
      medium++;
      riskScore += 10;
    } else {
      low++;
      riskScore += 3;
    }
  }

  riskScore = Math.min(100, riskScore);
  let securityGrade: InfraAuditReport["securityGrade"] = "A+";
  if (riskScore === 0) securityGrade = "A+";
  else if (riskScore <= 10) securityGrade = "A";
  else if (riskScore <= 25) securityGrade = "B";
  else if (riskScore <= 50) securityGrade = "C";
  else if (riskScore <= 75) securityGrade = "D";
  else securityGrade = "F";

  let overallStatus: InfraAuditReport["overallStatus"] = "SECURE";
  if (critical > 0) overallStatus = "CRITICAL";
  else if (high > 0) overallStatus = "VULNERABLE";
  else if (medium > 0 || low > 0) overallStatus = "WARNING";

  return {
    directory: absDir,
    filesScanned,
    categoriesDetected: Array.from(categories),
    findings,
    summary: {
      critical,
      high,
      medium,
      low,
      totalIssues: findings.length,
    },
    riskScore,
    securityGrade,
    overallStatus,
    durationMs: Date.now() - start,
  };
}
