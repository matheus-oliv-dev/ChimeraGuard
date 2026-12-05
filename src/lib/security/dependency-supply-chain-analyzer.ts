/**
 * Multi-Ecosystem Dependency & Supply Chain Security Analyzer
 * Camada 1: Parsers de lockfiles (npm, pnpm, yarn, PyPI, Packagist, Go)
 * Camada 2: Consulta OSV.dev (CVEs + pacotes maliciosos MAL-*) com cache local + CISA KEV
 * Camada 3: Auditoria local de Supply Chain npm (lifecycle scripts, typosquatting, .npmrc, integridade)
 */

import fs from "node:fs";
import path from "node:path";
import {
  loadThreatIntelDb,
  lookupKev,
  type ThreatIntelDatabase,
} from "./threat-intel-db.ts";
import {
  fetchEpssScores,
  loadOpenVexStatements,
  matchVexStatement,
  type VexStatus,
} from "./epss-vex-analyzer.ts";

export type SupportedEcosystem = "npm" | "PyPI" | "Packagist" | "Go";

export interface ParsedDependency {
  name: string;
  version: string;
  ecosystem: SupportedEcosystem;
  isDev: boolean;
  isDirect: boolean;
  sourceFile: string;
  resolvedUrl?: string;
  integrity?: string;
}

export interface DependencyVulnerability {
  id: string;
  aliases: string[];
  cveIds: string[];
  packageName: string;
  installedVersion: string;
  ecosystem: SupportedEcosystem;
  sourceFile: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cvssScore: number | null;
  isMalicious: boolean;
  inCisaKev: boolean;
  kevDateAdded?: string;
  epssScore?: number;
  epssPercentile?: number;
  vexStatus?: VexStatus;
  vexJustification?: string;
  suppressed?: boolean;
  fixedVersion: string | null;
  summary: string;
  references: string[];
}

export interface SupplyChainFinding {
  id: string;
  category:
    | "MALICIOUS_SCRIPT"
    | "TYPOSQUATTING"
    | "LOCKFILE_INTEGRITY"
    | "UNPINNED_DEP"
    | "NPMRC_EXPOSURE"
    | "MISSING_LOCKFILE";
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  packageName?: string;
  filePath: string;
  title: string;
  evidence: string;
  remediation: string;
}

export interface DependencyAuditOptions {
  offline?: boolean;
  includeDev?: boolean;
  cacheDir?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  threatDb?: ThreatIntelDatabase;
  maxNodeModulesInspect?: number;
  vexPath?: string;
  disableEpss?: boolean;
}

export interface DependencyAuditReport {
  directory: string;
  scannedAt: string;
  offlineMode: boolean;
  ecosystemsDetected: SupportedEcosystem[];
  lockfilesAnalyzed: string[];
  totalPackagesScanned: number;
  directDependenciesCount: number;
  vulnerabilities: DependencyVulnerability[];
  suppressedVulnerabilities?: DependencyVulnerability[];
  supplyChainFindings: SupplyChainFinding[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    maliciousCount: number;
    kevCount: number;
    highEpssCount?: number;
    suppressedCount?: number;
    totalIssues: number;
  };
  riskScore: number;
  securityGrade: "A+" | "A" | "B" | "C" | "D" | "F";
  overallStatus: "SECURE" | "WARNING" | "VULNERABLE" | "CRITICAL";
  threatDbInfo: {
    source: "CACHE" | "BUILTIN";
    updatedAt: string;
    kevCount: number;
    isStale: boolean;
  };
  warnings: string[];
  durationMs: number;
}

const OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_BASE_URL = "https://api.osv.dev/v1/vulns";
const OSV_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_OSV_DETAILS_PER_RUN = 60;

// ============================================================================
// CAMADA 1: PARSERS DE LOCKFILES & MANIFESTS
// ============================================================================

/**
 * Faz o parse de package-lock.json (v1, v2 e v3).
 */
export function parsePackageLockJson(
  content: string,
  sourceFile: string = "package-lock.json"
): ParsedDependency[] {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return [];
  }

  const results: ParsedDependency[] = [];
  const seen = new Set<string>();

  // Formato v2/v3: campo `packages`
  if (parsed.packages && typeof parsed.packages === "object") {
    const packages = parsed.packages as Record<string, Record<string, unknown>>;
    const rootPkg = packages[""] || {};
    const directDeps = new Set<string>([
      ...Object.keys((rootPkg.dependencies as Record<string, unknown>) || {}),
      ...Object.keys((rootPkg.devDependencies as Record<string, unknown>) || {}),
      ...Object.keys((rootPkg.optionalDependencies as Record<string, unknown>) || {}),
    ]);

    for (const [pkgPath, meta] of Object.entries(packages)) {
      if (pkgPath === "" || !meta || typeof meta !== "object") continue;
      if (meta.link === true) continue;

      const version = typeof meta.version === "string" ? meta.version : "";
      if (!version) continue;

      const segments = pkgPath.split("node_modules/");
      const rawName = segments[segments.length - 1];
      if (!rawName) continue;

      const name = typeof meta.name === "string" ? meta.name : rawName;
      const isDirect = segments.length === 2 && directDeps.has(name);
      const isDev = meta.dev === true || meta.devOptional === true;
      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);

      results.push({
        name,
        version,
        ecosystem: "npm",
        isDev,
        isDirect,
        sourceFile,
        resolvedUrl: typeof meta.resolved === "string" ? meta.resolved : undefined,
        integrity: typeof meta.integrity === "string" ? meta.integrity : undefined,
      });
    }
    return results;
  }

  // Formato v1: campo `dependencies` recursivo
  const walkV1 = (depsMap: Record<string, Record<string, unknown>>, depth: number) => {
    for (const [name, meta] of Object.entries(depsMap)) {
      if (!meta || typeof meta !== "object") continue;
      const version = typeof meta.version === "string" ? meta.version : "";
      if (version) {
        const key = `${name}@${version}`;
        if (!seen.has(key)) {
          seen.add(key);
          results.push({
            name,
            version,
            ecosystem: "npm",
            isDev: meta.dev === true,
            isDirect: depth === 0,
            sourceFile,
            resolvedUrl: typeof meta.resolved === "string" ? meta.resolved : undefined,
            integrity: typeof meta.integrity === "string" ? meta.integrity : undefined,
          });
        }
      }
      if (meta.dependencies && typeof meta.dependencies === "object") {
        walkV1(meta.dependencies as Record<string, Record<string, unknown>>, depth + 1);
      }
    }
  };

  if (parsed.dependencies && typeof parsed.dependencies === "object") {
    walkV1(parsed.dependencies as Record<string, Record<string, unknown>>, 0);
  }

  return results;
}

/**
 * Faz o parse de pnpm-lock.yaml (v6 e v9) sem dependências externas.
 */
export function parsePnpmLockYaml(
  content: string,
  sourceFile: string = "pnpm-lock.yaml"
): ParsedDependency[] {
  const results: ParsedDependency[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  let inPackages = false;
  for (const rawLine of lines) {
    if (/^packages:\s*$/.test(rawLine)) {
      inPackages = true;
      continue;
    }
    if (inPackages && /^[a-zA-Z0-9_-]+:\s*/.test(rawLine)) {
      // Saiu do bloco packages:
      break;
    }
    if (!inPackages) continue;

    // Exemplos:
    //   /@scope/pkg@1.2.3(react@18.0.0):
    //   /lodash@4.17.21:
    //   'lodash@4.17.21':
    //   '@scope/pkg@1.2.3(peer@1.0.0)':
    const match = rawLine.match(/^\s{2,4}['"]?\/?((?:@[^/@'"\s]+\/)?[^@'"\s(]+)@([^('"：\s:]+)(?:\([^)]*\))?['"]?:\s*$/);
    if (!match) continue;

    const name = match[1];
    const version = match[2];
    if (!name || !version || version.startsWith("link:") || version.startsWith("file:")) continue;

    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    results.push({
      name,
      version,
      ecosystem: "npm",
      isDev: false,
      isDirect: false,
      sourceFile,
    });
  }

  return results;
}

/**
 * Faz o parse de yarn.lock (v1 e Berry/v2+).
 */
export function parseYarnLock(
  content: string,
  sourceFile: string = "yarn.lock"
): ParsedDependency[] {
  const results: ParsedDependency[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  let currentNames: string[] = [];
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    // Cabeçalho de entrada sem indentação terminando em ':'
    if (!rawLine.startsWith(" ") && !rawLine.startsWith("\t") && trimmed.endsWith(":")) {
      const header = trimmed.slice(0, -1);
      const specs = header.split(",").map((s) => s.trim().replace(/^['"]|['"]$/g, ""));
      const names = new Set<string>();
      for (const spec of specs) {
        if (spec === "__metadata") continue;
        // Extrai nome antes do último '@' (ou @npm: em yarn berry)
        const berryIdx = spec.indexOf("@npm:");
        if (berryIdx > 0) {
          names.add(spec.slice(0, berryIdx));
        } else {
          const atIdx = spec.lastIndexOf("@");
          if (atIdx > 0) {
            names.add(spec.slice(0, atIdx));
          }
        }
      }
      currentNames = Array.from(names);
      continue;
    }

    // Linha de versão: `  version "4.17.21"` ou `  version: 4.17.21`
    if (currentNames.length > 0) {
      const verMatch = trimmed.match(/^version(?::\s*|\s+)["']?([^"'\s]+)["']?$/);
      if (verMatch) {
        const version = verMatch[1];
        for (const name of currentNames) {
          const key = `${name}@${version}`;
          if (!seen.has(key)) {
            seen.add(key);
            results.push({
              name,
              version,
              ecosystem: "npm",
              isDev: false,
              isDirect: false,
              sourceFile,
            });
          }
        }
        currentNames = [];
      }
    }
  }

  return results;
}

/**
 * Faz o parse de requirements.txt (PyPI).
 */
export function parseRequirementsTxt(
  content: string,
  sourceFile: string = "requirements.txt"
): ParsedDependency[] {
  const results: ParsedDependency[] = [];
  const seen = new Set<string>();

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;

    const match = line.match(/^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*===\s*([^\s;]+)|^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*==\s*([^\s;]+)/);
    if (!match) continue;

    const name = match[1] || match[3];
    const version = match[2] || match[4];
    if (!name || !version) continue;

    const key = `${name.toLowerCase()}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    results.push({
      name,
      version,
      ecosystem: "PyPI",
      isDev: false,
      isDirect: true,
      sourceFile,
    });
  }

  return results;
}

/**
 * Faz o parse de composer.lock (PHP / Packagist).
 */
export function parseComposerLock(
  content: string,
  sourceFile: string = "composer.lock"
): ParsedDependency[] {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch {
    return [];
  }

  const results: ParsedDependency[] = [];
  const addPackages = (list: unknown, isDev: boolean) => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const pkg = item as Record<string, unknown>;
      const name = typeof pkg.name === "string" ? pkg.name : "";
      const rawVer = typeof pkg.version === "string" ? pkg.version : "";
      if (!name || !rawVer) continue;
      const version = rawVer.replace(/^v/i, "");
      results.push({
        name,
        version,
        ecosystem: "Packagist",
        isDev,
        isDirect: false,
        sourceFile,
      });
    }
  };

  addPackages(parsed.packages, false);
  addPackages(parsed["packages-dev"], true);
  return results;
}

/**
 * Faz o parse de go.mod (Go modules).
 */
export function parseGoMod(
  content: string,
  sourceFile: string = "go.mod"
): ParsedDependency[] {
  const results: ParsedDependency[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  let inRequireBlock = false;
  for (const rawLine of lines) {
    const line = rawLine.split("//")[0].trim();
    if (!line) continue;

    if (/^require\s*\($/.test(line)) {
      inRequireBlock = true;
      continue;
    }
    if (inRequireBlock && line === ")") {
      inRequireBlock = false;
      continue;
    }

    let match: RegExpMatchArray | null = null;
    if (inRequireBlock) {
      match = line.match(/^([^\s]+)\s+(v[^\s]+)$/);
    } else if (line.startsWith("require ")) {
      match = line.match(/^require\s+([^\s]+)\s+(v[^\s]+)$/);
    }

    if (!match) continue;
    const name = match[1];
    const version = match[2];
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    results.push({
      name,
      version,
      ecosystem: "Go",
      isDev: false,
      isDirect: !rawLine.includes("// indirect"),
      sourceFile,
    });
  }

  return results;
}

export interface ExtractedProjectDeps {
  dependencies: ParsedDependency[];
  lockfilesAnalyzed: string[];
  ecosystemsDetected: SupportedEcosystem[];
  hasJsManifest: boolean;
  hasJsLockfile: boolean;
}

/**
 * Descobre e extrai todas as dependências de um diretório de projeto.
 */
export function extractProjectDependencies(
  targetDir: string,
  includeDev: boolean = true
): ExtractedProjectDeps {
  const absDir = path.resolve(targetDir);
  const dependencies: ParsedDependency[] = [];
  const lockfilesAnalyzed: string[] = [];

  const pkgJsonPath = path.join(absDir, "package.json");
  const pkgLockPath = path.join(absDir, "package-lock.json");
  const pnpmLockPath = path.join(absDir, "pnpm-lock.yaml");
  const yarnLockPath = path.join(absDir, "yarn.lock");
  const reqTxtPath = path.join(absDir, "requirements.txt");
  const composerLockPath = path.join(absDir, "composer.lock");
  const goModPath = path.join(absDir, "go.mod");

  const hasJsManifest = fs.existsSync(pkgJsonPath);
  let hasJsLockfile = false;

  if (fs.existsSync(pkgLockPath)) {
    hasJsLockfile = true;
    lockfilesAnalyzed.push("package-lock.json");
    dependencies.push(
      ...parsePackageLockJson(fs.readFileSync(pkgLockPath, "utf-8"), "package-lock.json")
    );
  } else if (fs.existsSync(pnpmLockPath)) {
    hasJsLockfile = true;
    lockfilesAnalyzed.push("pnpm-lock.yaml");
    dependencies.push(
      ...parsePnpmLockYaml(fs.readFileSync(pnpmLockPath, "utf-8"), "pnpm-lock.yaml")
    );
  } else if (fs.existsSync(yarnLockPath)) {
    hasJsLockfile = true;
    lockfilesAnalyzed.push("yarn.lock");
    dependencies.push(
      ...parseYarnLock(fs.readFileSync(yarnLockPath, "utf-8"), "yarn.lock")
    );
  } else if (hasJsManifest) {
    // Fallback para package.json quando não há lockfile
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf-8")) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const addFromManifest = (map: Record<string, string> | undefined, isDev: boolean) => {
        if (!map) return;
        for (const [name, rawRange] of Object.entries(map)) {
          const clean = rawRange.replace(/^[\^~>=<\s]+/, "").trim();
          if (/^\d+\.\d+\.\d+/.test(clean)) {
            dependencies.push({
              name,
              version: clean,
              ecosystem: "npm",
              isDev,
              isDirect: true,
              sourceFile: "package.json",
            });
          }
        }
      };
      addFromManifest(pkg.dependencies, false);
      addFromManifest(pkg.devDependencies, true);
    } catch {
      // Ignora JSON inválido
    }
  }

  if (fs.existsSync(reqTxtPath)) {
    lockfilesAnalyzed.push("requirements.txt");
    dependencies.push(
      ...parseRequirementsTxt(fs.readFileSync(reqTxtPath, "utf-8"), "requirements.txt")
    );
  }

  if (fs.existsSync(composerLockPath)) {
    lockfilesAnalyzed.push("composer.lock");
    dependencies.push(
      ...parseComposerLock(fs.readFileSync(composerLockPath, "utf-8"), "composer.lock")
    );
  }

  if (fs.existsSync(goModPath)) {
    lockfilesAnalyzed.push("go.mod");
    dependencies.push(
      ...parseGoMod(fs.readFileSync(goModPath, "utf-8"), "go.mod")
    );
  }

  const filtered = includeDev ? dependencies : dependencies.filter((d) => !d.isDev);
  const ecosystems = Array.from(new Set(filtered.map((d) => d.ecosystem)));
  if (ecosystems.length === 0 && hasJsManifest) {
    ecosystems.push("npm");
  }

  return {
    dependencies: filtered,
    lockfilesAnalyzed,
    ecosystemsDetected: ecosystems,
    hasJsManifest,
    hasJsLockfile,
  };
}

// ============================================================================
// CAMADA 2: CONSULTA OSV.DEV + CACHE LOCAL + ENRIQUECIMENTO KEV
// ============================================================================

interface OsvCacheEntry {
  cachedAt: number;
  vulns: DependencyVulnerability[];
}

type OsvCacheStore = Record<string, OsvCacheEntry>;

function resolveOsvCachePath(cacheDir?: string): string {
  const dir = cacheDir || path.resolve(process.cwd(), ".chimeraguard");
  return path.join(dir, "osv-cache.json");
}

function loadOsvCache(cacheFile: string): OsvCacheStore {
  try {
    if (fs.existsSync(cacheFile)) {
      const parsed = JSON.parse(fs.readFileSync(cacheFile, "utf-8"));
      if (parsed && typeof parsed === "object") {
        return parsed as OsvCacheStore;
      }
    }
  } catch {
    // Cache corrompido é ignorado
  }
  return {};
}

function saveOsvCache(cacheFile: string, store: OsvCacheStore): void {
  try {
    const dir = path.dirname(cacheFile);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }
    fs.writeFileSync(cacheFile, JSON.stringify(store), "utf-8");
  } catch {
    // Silencioso em FS somente leitura
  }
}

async function runWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T) => Promise<R>
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let cursor = 0;

  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await worker(items[idx]);
    }
  });

  await Promise.all(runners);
  return results;
}

function mapScoreToSeverity(score: number | null): DependencyVulnerability["severity"] {
  if (score === null) return "MEDIUM";
  if (score >= 9.0) return "CRITICAL";
  if (score >= 7.0) return "HIGH";
  if (score >= 4.0) return "MEDIUM";
  return "LOW";
}

function parseOsvSeverity(
  vuln: Record<string, unknown>,
  isMalicious: boolean
): { severity: DependencyVulnerability["severity"]; cvssScore: number | null } {
  if (isMalicious) {
    return { severity: "CRITICAL", cvssScore: 10.0 };
  }

  let cvssScore: number | null = null;
  if (Array.isArray(vuln.severity)) {
    for (const s of vuln.severity) {
      if (s && typeof s === "object") {
        const rawScore = (s as { score?: unknown }).score;
        if (typeof rawScore === "number") {
          cvssScore = rawScore;
          break;
        }
        if (typeof rawScore === "string" && /^\d+(\.\d+)?$/.test(rawScore)) {
          cvssScore = parseFloat(rawScore);
          break;
        }
      }
    }
  }

  const dbSpec = vuln.database_specific as Record<string, unknown> | undefined;
  if (dbSpec && typeof dbSpec.severity === "string") {
    const raw = dbSpec.severity.toUpperCase();
    if (raw === "CRITICAL") return { severity: "CRITICAL", cvssScore: cvssScore ?? 9.5 };
    if (raw === "HIGH") return { severity: "HIGH", cvssScore: cvssScore ?? 7.8 };
    if (raw === "MODERATE" || raw === "MEDIUM") {
      return { severity: "MEDIUM", cvssScore: cvssScore ?? 5.5 };
    }
    if (raw === "LOW") return { severity: "LOW", cvssScore: cvssScore ?? 3.1 };
  }

  return {
    severity: mapScoreToSeverity(cvssScore),
    cvssScore,
  };
}

function extractFixedVersion(vuln: Record<string, unknown>, packageName: string): string | null {
  if (!Array.isArray(vuln.affected)) return null;
  for (const aff of vuln.affected) {
    if (!aff || typeof aff !== "object") continue;
    const affObj = aff as Record<string, unknown>;
    const pkg = affObj.package as { name?: string } | undefined;
    if (pkg?.name && pkg.name.toLowerCase() !== packageName.toLowerCase()) continue;
    if (!Array.isArray(affObj.ranges)) continue;
    for (const range of affObj.ranges) {
      if (!range || typeof range !== "object") continue;
      const events = (range as { events?: unknown[] }).events;
      if (!Array.isArray(events)) continue;
      for (const ev of events) {
        if (ev && typeof ev === "object" && typeof (ev as { fixed?: unknown }).fixed === "string") {
          return (ev as { fixed: string }).fixed;
        }
      }
    }
  }
  return null;
}

/**
 * Consulta vulnerabilidades e pacotes maliciosos no OSV.dev com cache local e enriquecimento CISA KEV.
 */
export async function queryOsvVulnerabilities(
  deps: ParsedDependency[],
  options?: {
    offline?: boolean;
    cacheDir?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
    threatDb?: ThreatIntelDatabase;
  }
): Promise<{ vulnerabilities: DependencyVulnerability[]; warnings: string[] }> {
  const warnings: string[] = [];
  if (deps.length === 0) return { vulnerabilities: [], warnings };

  const threatDb = options?.threatDb ?? loadThreatIntelDb({ cacheDir: options?.cacheDir }).db;
  const cacheFile = resolveOsvCachePath(options?.cacheDir);
  const cache = loadOsvCache(cacheFile);
  const now = Date.now();

  // Deduplica pacotes por ecosystem:name@version
  const uniqueMap = new Map<string, ParsedDependency>();
  for (const dep of deps) {
    const key = `${dep.ecosystem}:${dep.name}@${dep.version}`;
    if (!uniqueMap.has(key)) uniqueMap.set(key, dep);
  }

  const vulnerabilities: DependencyVulnerability[] = [];
  const toQuery: ParsedDependency[] = [];

  for (const [key, dep] of uniqueMap.entries()) {
    const cached = cache[key];
    if (cached && now - cached.cachedAt < OSV_CACHE_TTL_MS) {
      for (const v of cached.vulns) {
        const kev = lookupKev([v.id, ...v.aliases, ...v.cveIds], threatDb);
        vulnerabilities.push({
          ...v,
          sourceFile: dep.sourceFile,
          inCisaKev: Boolean(kev),
          kevDateAdded: kev?.dateAdded,
        });
      }
    } else {
      toQuery.push(dep);
    }
  }

  if (options?.offline) {
    if (toQuery.length > 0) {
      warnings.push(
        `Modo offline: ${toQuery.length} pacote(s) sem cache OSV local não foram consultados remotamente.`
      );
    }
    return { vulnerabilities, warnings };
  }

  if (toQuery.length === 0) {
    return { vulnerabilities, warnings };
  }

  const fetchFn = options?.fetchImpl ?? fetch;
  const timeoutMs = options?.timeoutMs ?? 8000;
  const batchSize = 100;

  // Map de cacheKey -> lista de IDs OSV encontrados
  const depToVulnIds = new Map<string, string[]>();
  const uniqueVulnIds = new Set<string>();

  for (let i = 0; i < toQuery.length; i += batchSize) {
    const slice = toQuery.slice(i, i + batchSize);
    const body = {
      queries: slice.map((d) => ({
        package: { name: d.name, ecosystem: d.ecosystem },
        version: d.version,
      })),
    };

    try {
      const res = await fetchFn(OSV_QUERYBATCH_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "ChimeraGuard-DepsAudit/1.6",
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!res.ok) {
        warnings.push(`OSV querybatch retornou HTTP ${res.status}.`);
        continue;
      }

      const data = (await res.json()) as {
        results?: Array<{ vulns?: Array<{ id?: string }> }>;
      };
      const results = data.results || [];
      slice.forEach((dep, idx) => {
        const key = `${dep.ecosystem}:${dep.name}@${dep.version}`;
        const ids = (results[idx]?.vulns || [])
          .map((v) => v.id)
          .filter((id): id is string => typeof id === "string" && id.length > 0);
        depToVulnIds.set(key, ids);
        ids.forEach((id) => uniqueVulnIds.add(id));
      });
    } catch (err) {
      warnings.push(
        `Falha ao consultar OSV.dev (usando análise local): ${err instanceof Error ? err.message : String(err)}`
      );
      return { vulnerabilities, warnings };
    }
  }

  // Busca detalhes de cada ID único com concorrência controlada
  const allIds = Array.from(uniqueVulnIds);
  const idsToFetch = allIds.slice(0, MAX_OSV_DETAILS_PER_RUN);
  if (allIds.length > MAX_OSV_DETAILS_PER_RUN) {
    warnings.push(
      `${allIds.length} vulnerabilidades únicas encontradas; detalhando as primeiras ${MAX_OSV_DETAILS_PER_RUN}.`
    );
  }

  const detailsMap = new Map<string, Record<string, unknown>>();
  await runWithConcurrency(idsToFetch, 6, async (id) => {
    try {
      const res = await fetchFn(`${OSV_VULN_BASE_URL}/${encodeURIComponent(id)}`, {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent": "ChimeraGuard-DepsAudit/1.6",
        },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) {
        const detail = (await res.json()) as Record<string, unknown>;
        detailsMap.set(id, detail);
      }
    } catch {
      // Fallback com metadados mínimos se um detalhe falhar
    }
  });

  // Monta DependencyVulnerability[] e atualiza cache
  for (const dep of toQuery) {
    const key = `${dep.ecosystem}:${dep.name}@${dep.version}`;
    const ids = depToVulnIds.get(key);
    if (!ids) continue;

    const depVulns: DependencyVulnerability[] = [];
    for (const id of ids) {
      const detail = detailsMap.get(id) || {};
      const aliases = Array.isArray(detail.aliases)
        ? detail.aliases.filter((a): a is string => typeof a === "string")
        : [];
      const cveIds = [id, ...aliases].filter((x) => /^CVE-\d{4}-\d{4,7}$/i.test(x));
      const isMalicious =
        id.startsWith("MAL-") || aliases.some((a) => a.startsWith("MAL-"));
      const { severity, cvssScore } = parseOsvSeverity(detail, isMalicious);
      const kev = lookupKev([id, ...aliases], threatDb);
      const summary =
        typeof detail.summary === "string" && detail.summary.trim()
          ? detail.summary.trim()
          : typeof detail.details === "string" && detail.details.trim()
            ? detail.details.trim().slice(0, 180)
            : isMalicious
              ? `Pacote malicioso identificado no registro (${id})`
              : `Vulnerabilidade ${id} reportada pelo OSV.dev`;

      const references = Array.isArray(detail.references)
        ? detail.references
            .map((r) => (r && typeof r === "object" ? (r as { url?: unknown }).url : undefined))
            .filter((u): u is string => typeof u === "string")
            .slice(0, 3)
        : [];

      const entry: DependencyVulnerability = {
        id,
        aliases,
        cveIds,
        packageName: dep.name,
        installedVersion: dep.version,
        ecosystem: dep.ecosystem,
        sourceFile: dep.sourceFile,
        severity,
        cvssScore,
        isMalicious,
        inCisaKev: Boolean(kev),
        kevDateAdded: kev?.dateAdded,
        fixedVersion: extractFixedVersion(detail, dep.name),
        summary,
        references,
      };
      depVulns.push(entry);
      vulnerabilities.push(entry);
    }

    cache[key] = {
      cachedAt: now,
      vulns: depVulns,
    };
  }

  saveOsvCache(cacheFile, cache);
  return { vulnerabilities, warnings };
}

// ============================================================================
// CAMADA 3: AUDITORIA LOCAL DE SUPPLY CHAIN NPM
// ============================================================================

const LIFECYCLE_HOOKS = ["preinstall", "install", "postinstall", "prepare", "preuninstall"];

const SUSPICIOUS_SCRIPT_PATTERNS: Array<{
  id: string;
  regex: RegExp;
  severity: "CRITICAL" | "HIGH";
  title: string;
}> = [
  {
    id: "NPM-SCRIPT-RCE-PIPE",
    regex: /\b(?:curl|wget|fetch)\b[^|;&\n]*\|\s*(?:sh|bash|zsh|dash|pwsh|powershell|node)\b/i,
    severity: "CRITICAL",
    title: "Script de instalação baixa e executa payload remoto via pipe",
  },
  {
    id: "NPM-SCRIPT-EXFIL",
    regex: /\b(?:curl|wget|Invoke-WebRequest|iwr|fetch|https?\.request|axios)\b[^;\n]*(?:\.npmrc|\.ssh|\.env|AWS_SECRET|GITHUB_TOKEN|NPM_TOKEN|process\.env|--data|-d\s)/i,
    severity: "CRITICAL",
    title: "Possível exfiltração de credenciais (.npmrc/.env/tokens) em hook npm",
  },
  {
    id: "NPM-SCRIPT-POWERSHELL",
    regex: /\b(?:powershell(?:\.exe)?|pwsh)\b[^;\n]*(?:-enc\b|-EncodedCommand|Invoke-Expression|\biex\b|DownloadString)/i,
    severity: "CRITICAL",
    title: "Execução ofuscada via PowerShell em script de ciclo de vida npm",
  },
  {
    id: "NPM-SCRIPT-OBFUSCATED-EVAL",
    regex: /(?:Buffer\.from\([^)]*['"]base64['"]|\batob\s*\(|\beval\s*\(|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){5,}|child_process)/i,
    severity: "HIGH",
    title: "Código ofuscado ou spawn de processo suspeito em lifecycle script",
  },
];

const POPULAR_NPM_TARGETS = [
  "lodash",
  "express",
  "react",
  "react-dom",
  "next",
  "axios",
  "chalk",
  "commander",
  "dotenv",
  "ethers",
  "typescript",
  "eslint",
  "webpack",
  "vite",
  "tailwindcss",
  "mongoose",
  "prisma",
  "stripe",
  "jsonwebtoken",
  "bcryptjs",
  "yargs",
  "minimist",
  "semver",
  "esbuild",
  "vitest",
  "zod",
  "cross-env",
  "nodemon",
  "colors",
  "debug",
  "uuid",
  "moment",
  "dayjs",
  "puppeteer",
  "playwright",
  "openai",
  "socket.io",
  "fastify",
  "koa",
  "nestjs",
  "sequelize",
  "mysql2",
  "redis",
  "ioredis",
  "cors",
  "helmet",
  "multer",
  "nodemailer",
  "sharp",
];

// Pacotes legítimos conhecidos com distância de edição 1 de algum alvo popular
const LEGITIMATE_SIMILAR_PACKAGES = new Set([
  "dayjs",
  "clsx",
  "tsx",
  "undici",
  "nanoid",
  "colorette",
  "postcss",
  "fast-glob",
  "vitest",
  "esbuild",
  "zod",
  "cors",
  "next",
  "nest",
  "got",
  "ky",
  "pino",
  "winston",
  "prettier",
  "rollup",
  "turbo",
  "biome",
  "oxlint",
  "colors",
  "chalk",
]);

function levenshteinDistance(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[] = Array.from({ length: n + 1 }, (_, j) => j);

  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n];
}

function isAdjacentTransposition(a: string, b: string): boolean {
  if (a.length !== b.length || a === b) return false;
  let diffIdx = -1;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      if (diffIdx !== -1) return false;
      if (i + 1 < a.length && a[i] === b[i + 1] && a[i + 1] === b[i]) {
        diffIdx = i;
        i++; // pula o par transposto
      } else {
        return false;
      }
    }
  }
  return diffIdx !== -1;
}

function inspectPackageJsonScripts(
  pkgJsonPath: string,
  relPath: string,
  pkgNameFallback: string,
  findings: SupplyChainFinding[]
): void {
  try {
    const raw = fs.readFileSync(pkgJsonPath, "utf-8");
    const parsed = JSON.parse(raw) as {
      name?: string;
      scripts?: Record<string, unknown>;
    };
    const scripts = parsed.scripts;
    if (!scripts || typeof scripts !== "object") return;

    const pkgName = typeof parsed.name === "string" ? parsed.name : pkgNameFallback;

    for (const hook of LIFECYCLE_HOOKS) {
      const cmd = scripts[hook];
      if (typeof cmd !== "string" || !cmd.trim()) continue;

      for (const pattern of SUSPICIOUS_SCRIPT_PATTERNS) {
        if (pattern.regex.test(cmd)) {
          findings.push({
            id: `${pattern.id}-${hook.toUpperCase()}`,
            category: "MALICIOUS_SCRIPT",
            severity: pattern.severity,
            packageName: pkgName,
            filePath: relPath,
            title: `${pattern.title} (${pkgName} -> scripts.${hook})`,
            evidence: cmd.slice(0, 180),
            remediation: `Audite imediatamente o pacote '${pkgName}', bloqueie lifecycle scripts com 'npm install --ignore-scripts' e remova o pacote se não for confiável.`,
          });
          break;
        }
      }
    }
  } catch {
    // Ignora JSON inválido
  }
}

/**
 * Executa auditoria local de Supply Chain para ecossistema npm/Node.js.
 */
export function analyzeNpmSupplyChain(
  targetDir: string,
  options?: { maxNodeModulesInspect?: number }
): SupplyChainFinding[] {
  const absDir = path.resolve(targetDir);
  const findings: SupplyChainFinding[] = [];
  const maxInspect = options?.maxNodeModulesInspect ?? 600;

  const pkgJsonPath = path.join(absDir, "package.json");
  const hasPkgJson = fs.existsSync(pkgJsonPath);

  if (hasPkgJson) {
    inspectPackageJsonScripts(pkgJsonPath, "package.json", path.basename(absDir), findings);

    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf-8")) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const allDirect = {
        ...(pkg.dependencies || {}),
        ...(pkg.devDependencies || {}),
      };

      const directNames = Object.keys(allDirect);

      // 1. Missing lockfile check
      const hasLockfile =
        fs.existsSync(path.join(absDir, "package-lock.json")) ||
        fs.existsSync(path.join(absDir, "pnpm-lock.yaml")) ||
        fs.existsSync(path.join(absDir, "yarn.lock"));

      if (directNames.length > 0 && !hasLockfile) {
        findings.push({
          id: "NPM-MISSING-LOCKFILE",
          category: "MISSING_LOCKFILE",
          severity: "MEDIUM",
          filePath: "package.json",
          title: "Projeto Node.js sem arquivo de lockfile (package-lock.json / pnpm-lock.yaml)",
          evidence: `${directNames.length} dependência(s) declarada(s) sem travamento de versão nem hash de integridade.`,
          remediation: "Execute 'npm install --package-lock-only' e versione o lockfile no Git.",
        });
      }

      // 2. Unpinned / insecure dependency specifiers & Typosquatting
      for (const [depName, spec] of Object.entries(allDirect)) {
        if (typeof spec !== "string") continue;
        const trimmedSpec = spec.trim();

        if (/^http:\/\//i.test(trimmedSpec)) {
          findings.push({
            id: "NPM-INSECURE-HTTP-DEP",
            category: "UNPINNED_DEP",
            severity: "HIGH",
            packageName: depName,
            filePath: "package.json",
            title: `Dependência '${depName}' aponta para URL HTTP sem TLS`,
            evidence: `"${depName}": "${trimmedSpec}"`,
            remediation: "Substitua por versão publicada no registro HTTPS com integridade no lockfile.",
          });
        } else if (
          trimmedSpec === "*" ||
          trimmedSpec.toLowerCase() === "latest" ||
          (/^git\+https?:\/\//i.test(trimmedSpec) && !trimmedSpec.includes("#"))
        ) {
          findings.push({
            id: "NPM-UNPINNED-VERSION",
            category: "UNPINNED_DEP",
            severity: "MEDIUM",
            packageName: depName,
            filePath: "package.json",
            title: `Dependência '${depName}' com versão aberta/não fixada (${trimmedSpec})`,
            evidence: `"${depName}": "${trimmedSpec}"`,
            remediation: "Fixe uma versão semântica exata ou commit hash imutável (#sha).",
          });
        }

        // Typosquatting check apenas em pacotes não escopados com comprimento >= 4
        const lower = depName.toLowerCase();
        if (!lower.startsWith("@") && lower.length >= 4 && !LEGITIMATE_SIMILAR_PACKAGES.has(lower)) {
          const strippedDep = lower.replace(/[-_.]/g, "");
          for (const target of POPULAR_NPM_TARGETS) {
            if (lower === target) break;
            const dist = levenshteinDistance(lower, target);
            const sameWithoutSep = strippedDep === target.replace(/[-_.]/g, "");
            if (dist === 1 || sameWithoutSep || isAdjacentTransposition(lower, target)) {
              findings.push({
                id: "NPM-TYPOSQUATTING-SUSPECT",
                category: "TYPOSQUATTING",
                severity: "HIGH",
                packageName: depName,
                filePath: "package.json",
                title: `Suspeita de Typosquatting: '${depName}' é muito similar ao pacote popular '${target}'`,
                evidence: `Dependência direta "${depName}" (distância de edição ${dist} de "${target}").`,
                remediation: `Verifique se você não pretendia instalar '${target}'. Ataques de typosquatting exploram erros de digitação.`,
              });
              break;
            }
          }
        }
      }
    } catch {
      // Ignora JSON inválido
    }
  }

  // 3. Integridade do package-lock.json
  const pkgLockPath = path.join(absDir, "package-lock.json");
  if (fs.existsSync(pkgLockPath)) {
    const parsedDeps = parsePackageLockJson(
      fs.readFileSync(pkgLockPath, "utf-8"),
      "package-lock.json"
    );
    let httpReported = false;
    let missingIntegrityCount = 0;

    for (const d of parsedDeps) {
      if (d.resolvedUrl && /^http:\/\//i.test(d.resolvedUrl) && !httpReported) {
        httpReported = true;
        findings.push({
          id: "NPM-LOCKFILE-HTTP-RESOLVED",
          category: "LOCKFILE_INTEGRITY",
          severity: "HIGH",
          packageName: d.name,
          filePath: "package-lock.json",
          title: "Lockfile contém tarball resolvido via HTTP inseguro",
          evidence: `${d.name}@${d.version} -> ${d.resolvedUrl}`,
          remediation: "Regenere o package-lock.json usando registro HTTPS oficial.",
        });
      }
      if (d.resolvedUrl && !d.integrity) {
        missingIntegrityCount++;
      }
    }

    if (missingIntegrityCount > 0) {
      findings.push({
        id: "NPM-LOCKFILE-MISSING-INTEGRITY",
        category: "LOCKFILE_INTEGRITY",
        severity: "MEDIUM",
        filePath: "package-lock.json",
        title: `Lockfile possui ${missingIntegrityCount} pacote(s) externo(s) sem hash SHA-512 de integridade`,
        evidence: `${missingIntegrityCount} entradas com 'resolved' sem campo 'integrity'.`,
        remediation: "Execute 'npm ci' ou regenere o package-lock.json para garantir verificação de integridade.",
      });
    }
  }

  // 4. Inspeção de lifecycle scripts em node_modules/ (1º nível, sem seguir symlinks)
  const nodeModulesDir = path.join(absDir, "node_modules");
  if (fs.existsSync(nodeModulesDir)) {
    let inspected = 0;
    try {
      const entries = fs.readdirSync(nodeModulesDir, { withFileTypes: true });
      for (const entry of entries) {
        if (inspected >= maxInspect) break;
        if (!entry.isDirectory() || entry.isSymbolicLink() || entry.name.startsWith(".")) continue;

        if (entry.name.startsWith("@")) {
          const scopeDir = path.join(nodeModulesDir, entry.name);
          const scopedEntries = fs.readdirSync(scopeDir, { withFileTypes: true });
          for (const sub of scopedEntries) {
            if (inspected >= maxInspect) break;
            if (!sub.isDirectory() || sub.isSymbolicLink()) continue;
            const subPkg = path.join(scopeDir, sub.name, "package.json");
            if (fs.existsSync(subPkg)) {
              inspected++;
              inspectPackageJsonScripts(
                subPkg,
                `node_modules/${entry.name}/${sub.name}/package.json`,
                `${entry.name}/${sub.name}`,
                findings
              );
            }
          }
        } else {
          const pkgFile = path.join(nodeModulesDir, entry.name, "package.json");
          if (fs.existsSync(pkgFile)) {
            inspected++;
            inspectPackageJsonScripts(
              pkgFile,
              `node_modules/${entry.name}/package.json`,
              entry.name,
              findings
            );
          }
        }
      }
    } catch {
      // Ignora erros de leitura em node_modules
    }
  }

  // 5. Auditoria de .npmrc local (tokens expostos ou strict-ssl=false)
  const npmrcPath = path.join(absDir, ".npmrc");
  if (fs.existsSync(npmrcPath)) {
    try {
      const content = fs.readFileSync(npmrcPath, "utf-8");
      const lines = content.split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";")) continue;

        if (/(?:_authToken|_auth)\s*=\s*(?!\$\{)[^\s]+/i.test(trimmed)) {
          findings.push({
            id: "NPMRC-AUTH-TOKEN-EXPOSED",
            category: "NPMRC_EXPOSURE",
            severity: "CRITICAL",
            filePath: ".npmrc",
            title: "Token de autenticação npm hardcoded em arquivo .npmrc",
            evidence: trimmed.replace(/(=).+$/, "$1[REDACTED]"),
            remediation: "Remova o token literal e use variável de ambiente: //registry.npmjs.org/:_authToken=${NPM_TOKEN}.",
          });
        } else if (/strict-ssl\s*=\s*false/i.test(trimmed) || /registry\s*=\s*http:\/\//i.test(trimmed)) {
          findings.push({
            id: "NPMRC-INSECURE-REGISTRY",
            category: "NPMRC_EXPOSURE",
            severity: "HIGH",
            filePath: ".npmrc",
            title: "Configuração insegura de registro npm em .npmrc (TLS desabilitado ou HTTP)",
            evidence: trimmed,
            remediation: "Use registro HTTPS e remova 'strict-ssl=false' para evitar ataques MitM.",
          });
        }
      }
    } catch {
      // Ignora erro de leitura
    }
  }

  return findings;
}

// ============================================================================
// ORQUESTRADOR PRINCIPAL
// ============================================================================

const SEVERITY_RANK: Record<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW", number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

/**
 * Executa auditoria completa de dependências (OSV.dev + CISA KEV) e Supply Chain local.
 */
export async function auditProjectDependencies(
  targetDir: string = process.cwd(),
  options?: DependencyAuditOptions
): Promise<DependencyAuditReport> {
  const start = Date.now();
  const absDir = path.resolve(targetDir);
  const loadedDb = options?.threatDb
    ? {
        db: options.threatDb,
        source: "CACHE" as const,
        dbPath: "",
        isStale: false,
        integrityValid: true,
      }
    : loadThreatIntelDb({ cacheDir: options?.cacheDir });

  const extracted = extractProjectDependencies(absDir, options?.includeDev ?? true);
  const directCount = extracted.dependencies.filter((d) => d.isDirect).length;

  const { vulnerabilities: rawVulnerabilities, warnings } = await queryOsvVulnerabilities(
    extracted.dependencies,
    {
      offline: options?.offline,
      cacheDir: options?.cacheDir,
      timeoutMs: options?.timeoutMs,
      fetchImpl: options?.fetchImpl,
      threatDb: loadedDb.db,
    }
  );

  // Enriquecimento EPSS (FIRST.org)
  if (!options?.disableEpss && rawVulnerabilities.length > 0) {
    const allCves = rawVulnerabilities.flatMap((v) => v.cveIds);
    const epssMap = await fetchEpssScores(allCves, {
      offline: options?.offline,
      cacheDir: options?.cacheDir,
      timeoutMs: options?.timeoutMs,
      fetchImpl: options?.fetchImpl,
    });
    for (const v of rawVulnerabilities) {
      let bestEpss: number | undefined;
      let bestPercentile: number | undefined;
      for (const cve of v.cveIds) {
        const hit = epssMap.get(cve.toUpperCase());
        if (hit && (bestEpss === undefined || hit.epss > bestEpss)) {
          bestEpss = hit.epss;
          bestPercentile = hit.percentile;
        }
      }
      if (bestEpss !== undefined) {
        v.epssScore = bestEpss;
        v.epssPercentile = bestPercentile;
      }
    }
  }

  // Supressão OpenVEX (.chimeraguard/vex.json, openvex.json ou --vex)
  const vexStatements = loadOpenVexStatements(absDir, options?.vexPath);
  const vulnerabilities: DependencyVulnerability[] = [];
  const suppressedVulnerabilities: DependencyVulnerability[] = [];

  for (const v of rawVulnerabilities) {
    const stmt = matchVexStatement(v, vexStatements);
    if (stmt) {
      v.vexStatus = stmt.status;
      if (stmt.justification || stmt.impactStatement) {
        v.vexJustification = stmt.justification ?? stmt.impactStatement;
      }
      if (stmt.status === "not_affected" || stmt.status === "fixed") {
        v.suppressed = true;
        suppressedVulnerabilities.push(v);
        continue;
      }
    }
    vulnerabilities.push(v);
  }

  const supplyChainFindings = analyzeNpmSupplyChain(absDir, {
    maxNodeModulesInspect: options?.maxNodeModulesInspect,
  });

  vulnerabilities.sort((a, b) => {
    if (a.isMalicious !== b.isMalicious) return a.isMalicious ? -1 : 1;
    if (a.inCisaKev !== b.inCisaKev) return a.inCisaKev ? -1 : 1;
    if ((b.epssScore ?? 0) !== (a.epssScore ?? 0)) return (b.epssScore ?? 0) - (a.epssScore ?? 0);
    return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  });

  supplyChainFindings.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
  );

  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let maliciousCount = 0;
  let kevCount = 0;
  let highEpssCount = 0;
  let riskScore = 0;

  for (const v of vulnerabilities) {
    if (v.isMalicious) maliciousCount++;
    if (v.inCisaKev) kevCount++;
    if (v.epssScore !== undefined && v.epssScore >= 0.5) highEpssCount++;

    if (v.severity === "CRITICAL") critical++;
    else if (v.severity === "HIGH") high++;
    else if (v.severity === "MEDIUM") medium++;
    else low++;

    if (v.isMalicious || v.inCisaKev) riskScore += 50;
    else if (v.severity === "CRITICAL") riskScore += 40;
    else if (v.severity === "HIGH") riskScore += 20;
    else if (v.severity === "MEDIUM") riskScore += 10;
    else riskScore += 3;
  }

  for (const f of supplyChainFindings) {
    if (f.severity === "CRITICAL") critical++;
    else if (f.severity === "HIGH") high++;
    else if (f.severity === "MEDIUM") medium++;
    else low++;

    if (f.severity === "CRITICAL") riskScore += 40;
    else if (f.severity === "HIGH") riskScore += 20;
    else if (f.severity === "MEDIUM") riskScore += 10;
    else riskScore += 3;
  }

  riskScore = Math.min(100, riskScore);

  let securityGrade: DependencyAuditReport["securityGrade"] = "A+";
  if (riskScore === 0) securityGrade = "A+";
  else if (riskScore <= 10) securityGrade = "A";
  else if (riskScore <= 25) securityGrade = "B";
  else if (riskScore <= 50) securityGrade = "C";
  else if (riskScore <= 75) securityGrade = "D";
  else securityGrade = "F";

  let overallStatus: DependencyAuditReport["overallStatus"] = "SECURE";
  if (maliciousCount > 0 || kevCount > 0 || critical > 0) {
    overallStatus = "CRITICAL";
  } else if (high > 0) {
    overallStatus = "VULNERABLE";
  } else if (medium > 0 || low > 0) {
    overallStatus = "WARNING";
  }

  if (loadedDb.warning) {
    warnings.push(loadedDb.warning);
  }

  return {
    directory: absDir,
    scannedAt: new Date().toISOString(),
    offlineMode: Boolean(options?.offline),
    ecosystemsDetected: extracted.ecosystemsDetected,
    lockfilesAnalyzed: extracted.lockfilesAnalyzed,
    totalPackagesScanned: extracted.dependencies.length,
    directDependenciesCount: directCount,
    vulnerabilities,
    ...(suppressedVulnerabilities.length > 0 ? { suppressedVulnerabilities } : {}),
    supplyChainFindings,
    summary: {
      critical,
      high,
      medium,
      low,
      maliciousCount,
      kevCount,
      highEpssCount,
      suppressedCount: suppressedVulnerabilities.length,
      totalIssues: vulnerabilities.length + supplyChainFindings.length,
    },
    riskScore,
    securityGrade,
    overallStatus,
    threatDbInfo: {
      source: loadedDb.source,
      updatedAt: loadedDb.db.updatedAt,
      kevCount: Object.keys(loadedDb.db.kev).length,
      isStale: loadedDb.isStale,
    },
    warnings,
    durationMs: Date.now() - start,
  };
}
