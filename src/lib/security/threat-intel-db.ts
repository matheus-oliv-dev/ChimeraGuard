/**
 * Threat Intelligence Live Database Engine
 * Mantém uma base local atualizável de ameaças (CISA KEV, endoflife.date e advisories declarativos)
 * com verificação criptográfica SHA-256 e fallback 100% offline.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isPrivateOrMetadataIp } from "./cloud-guard.ts";

export interface KevEntry {
  cveId: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: string;
  dueDate?: string;
  knownRansomwareCampaignUse?: string;
  requiredAction?: string;
}

export interface EolCycleEntry {
  cycle: string;
  eol: string | boolean;
  latest?: string;
  lts?: boolean | string;
}

export interface ServerAdvisoryRange {
  branch?: string;
  lessThan: string;
  minVersion?: string;
}

export interface ServerAdvisoryRule {
  cveId: string;
  component: string;
  productKey: "php" | "apache" | "nginx" | "openssl" | "iis" | "other";
  affectedRanges: ServerAdvisoryRange[];
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cvssScore: number;
  title: string;
  description: string;
  patchedVersion: string;
  remediation: string;
}

export interface ThreatIntelDatabase {
  schemaVersion: "1.0.0";
  updatedAt: string;
  sha256: string;
  sources: {
    cisaKevCount: number;
    eolProducts: string[];
    advisoriesCount: number;
  };
  kev: Record<string, KevEntry>;
  eol: Record<string, EolCycleEntry[]>;
  advisories: ServerAdvisoryRule[];
}

export interface LoadedThreatDb {
  db: ThreatIntelDatabase;
  source: "CACHE" | "BUILTIN";
  dbPath: string;
  isStale: boolean;
  integrityValid: boolean;
  warning?: string;
}

export interface ThreatDbSyncOptions {
  cacheDir?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  eolProducts?: string[];
  customFeedUrl?: string;
  allowInsecureLocalFeed?: boolean;
  now?: Date;
}

export interface ThreatDbSyncResult {
  success: boolean;
  dbPath: string;
  updatedAt: string;
  sha256: string;
  kevCount: number;
  eolProductsSynced: string[];
  advisoriesCount: number;
  warnings: string[];
  durationMs: number;
}

const CISA_KEV_FEED_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const DEFAULT_EOL_PRODUCTS = ["php", "nodejs", "nginx", "openssl", "python"];

/**
 * Calcula o hash SHA-256 canônico do conteúdo da base (excluindo o próprio campo sha256).
 */
export function computeThreatDbHash(db: Omit<ThreatIntelDatabase, "sha256">): string {
  const payload = JSON.stringify({
    schemaVersion: db.schemaVersion,
    updatedAt: db.updatedAt,
    sources: db.sources,
    kev: db.kev,
    eol: db.eol,
    advisories: db.advisories,
  });
  return crypto.createHash("sha256").update(payload, "utf-8").digest("hex");
}

/**
 * Valida estrutura básica e integridade SHA-256 em tempo constante.
 */
export function verifyThreatDbIntegrity(db: unknown): db is ThreatIntelDatabase {
  if (!db || typeof db !== "object") return false;
  const candidate = db as Partial<ThreatIntelDatabase>;
  if (
    candidate.schemaVersion !== "1.0.0" ||
    typeof candidate.updatedAt !== "string" ||
    typeof candidate.sha256 !== "string" ||
    !candidate.sources ||
    typeof candidate.sources !== "object" ||
    !candidate.kev ||
    typeof candidate.kev !== "object" ||
    !candidate.eol ||
    typeof candidate.eol !== "object" ||
    !Array.isArray(candidate.advisories)
  ) {
    return false;
  }

  const expected = computeThreatDbHash({
    schemaVersion: candidate.schemaVersion,
    updatedAt: candidate.updatedAt,
    sources: candidate.sources,
    kev: candidate.kev,
    eol: candidate.eol,
    advisories: candidate.advisories,
  });

  const actualBuf = Buffer.from(candidate.sha256, "utf-8");
  const expectedBuf = Buffer.from(expected, "utf-8");
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

const BUILTIN_SEED_BODY: Omit<ThreatIntelDatabase, "sha256"> = {
  schemaVersion: "1.0.0",
  updatedAt: "2026-12-01T00:00:00.000Z",
  sources: {
    cisaKevCount: 6,
    eolProducts: ["php", "nodejs", "openssl", "nginx"],
    advisoriesCount: 0,
  },
  kev: {
    "CVE-2024-4577": {
      cveId: "CVE-2024-4577",
      vendorProject: "PHP Group",
      product: "PHP",
      vulnerabilityName: "PHP-CGI Argument Injection Vulnerability",
      dateAdded: "2024-06-12",
      knownRansomwareCampaignUse: "Known",
    },
    "CVE-2024-38476": {
      cveId: "CVE-2024-38476",
      vendorProject: "Apache",
      product: "HTTP Server",
      vulnerabilityName: "Apache HTTP Server mod_proxy / mod_rewrite SSRF & Disclosure",
      dateAdded: "2024-07-15",
    },
    "CVE-2024-21626": {
      cveId: "CVE-2024-21626",
      vendorProject: "OpenContainers",
      product: "runc",
      vulnerabilityName: "runc Container Breakout via Leaked File Descriptor",
      dateAdded: "2024-02-05",
    },
    "CVE-2025-29927": {
      cveId: "CVE-2025-29927",
      vendorProject: "Vercel",
      product: "Next.js",
      vulnerabilityName: "Next.js Middleware Authorization Bypass",
      dateAdded: "2025-03-25",
    },
    "CVE-2024-6387": {
      cveId: "CVE-2024-6387",
      vendorProject: "OpenBSD",
      product: "OpenSSH",
      vulnerabilityName: "OpenSSH regreSSHion Signal Handler Race Condition RCE",
      dateAdded: "2024-07-02",
    },
    "CVE-2023-44487": {
      cveId: "CVE-2023-44487",
      vendorProject: "IETF / Multiple",
      product: "HTTP/2",
      vulnerabilityName: "HTTP/2 Rapid Reset Denial-of-Service Vulnerability",
      dateAdded: "2023-10-10",
    },
  },
  eol: {
    php: [
      { cycle: "7.4", eol: "2022-11-28", latest: "7.4.33" },
      { cycle: "8.0", eol: "2023-11-26", latest: "8.0.30" },
      { cycle: "8.1", eol: "2025-12-31", latest: "8.1.31" },
      { cycle: "8.2", eol: "2026-12-31", latest: "8.2.27" },
      { cycle: "8.3", eol: "2027-12-31", latest: "8.3.15" },
      { cycle: "8.4", eol: "2028-12-31", latest: "8.4.2" },
    ],
    nodejs: [
      { cycle: "18", eol: "2025-04-30", lts: true },
      { cycle: "20", eol: "2026-04-30", lts: true },
      { cycle: "22", eol: "2027-04-30", lts: true },
      { cycle: "24", eol: "2028-04-30", lts: true },
    ],
    openssl: [
      { cycle: "1.1.1", eol: "2023-09-11" },
      { cycle: "3.0", eol: "2026-09-07", lts: true },
      { cycle: "3.2", eol: "2025-11-23" },
      { cycle: "3.5", eol: "2030-04-08", lts: true },
    ],
    nginx: [
      { cycle: "1.24", eol: "2024-04-16" },
      { cycle: "1.26", eol: "2025-04-23" },
      { cycle: "1.28", eol: "2026-04-23" },
    ],
  },
  advisories: [],
};

export const BUILTIN_THREAT_DB: ThreatIntelDatabase = {
  ...BUILTIN_SEED_BODY,
  sha256: computeThreatDbHash(BUILTIN_SEED_BODY),
};

/**
 * Resolve o caminho do arquivo threat-db.json local.
 */
export function resolveThreatDbPath(cacheDir?: string): string {
  if (cacheDir) {
    return path.join(cacheDir, "threat-db.json");
  }
  if (process.env.CHIMERAGUARD_DB_PATH) {
    return path.resolve(process.env.CHIMERAGUARD_DB_PATH);
  }
  return path.resolve(process.cwd(), ".chimeraguard", "threat-db.json");
}

/**
 * Carrega a base local de ameaças com validação SHA-256 e fallback seguro para BUILTIN_THREAT_DB.
 */
export function loadThreatIntelDb(options?: {
  cacheDir?: string;
  ttlHours?: number;
  now?: Date;
}): LoadedThreatDb {
  const dbPath = resolveThreatDbPath(options?.cacheDir);
  const ttlHours = options?.ttlHours ?? 24;
  const now = options?.now ?? new Date();

  const computeIsStale = (updatedAt: string): boolean => {
    const ts = Date.parse(updatedAt);
    if (Number.isNaN(ts)) return true;
    return now.getTime() - ts > ttlHours * 3600 * 1000;
  };

  try {
    if (fs.existsSync(dbPath)) {
      const raw = fs.readFileSync(dbPath, "utf-8");
      const parsed: unknown = JSON.parse(raw);
      if (!verifyThreatDbIntegrity(parsed)) {
        return {
          db: BUILTIN_THREAT_DB,
          source: "BUILTIN",
          dbPath,
          isStale: computeIsStale(BUILTIN_THREAT_DB.updatedAt),
          integrityValid: false,
          warning: "Base local threat-db.json falhou na verificação SHA-256; usando base interna segura.",
        };
      }
      return {
        db: parsed,
        source: "CACHE",
        dbPath,
        isStale: computeIsStale(parsed.updatedAt),
        integrityValid: true,
      };
    }
  } catch (err) {
    return {
      db: BUILTIN_THREAT_DB,
      source: "BUILTIN",
      dbPath,
      isStale: computeIsStale(BUILTIN_THREAT_DB.updatedAt),
      integrityValid: false,
      warning: `Falha ao ler ${dbPath}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  return {
    db: BUILTIN_THREAT_DB,
    source: "BUILTIN",
    dbPath,
    isStale: computeIsStale(BUILTIN_THREAT_DB.updatedAt),
    integrityValid: true,
  };
}

function validateCustomFeedUrl(rawUrl: string, allowInsecureLocalFeed: boolean): { valid: boolean; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: "URL de feed customizado inválida." };
  }

  if (!allowInsecureLocalFeed) {
    if (parsed.protocol !== "https:") {
      return { valid: false, reason: "Feed customizado deve usar HTTPS." };
    }
    const host = parsed.hostname.toLowerCase();
    if (
      isPrivateOrMetadataIp(host) ||
      host.endsWith(".local") ||
      host.endsWith(".internal")
    ) {
      return { valid: false, reason: `Host bloqueado por proteção SSRF: ${host}` };
    }
  }

  return { valid: true };
}

function parseCisaKevPayload(payload: unknown): Record<string, KevEntry> | null {
  if (!payload || typeof payload !== "object") return null;
  const vulns = (payload as { vulnerabilities?: unknown }).vulnerabilities;
  if (!Array.isArray(vulns)) return null;

  const kevMap: Record<string, KevEntry> = {};
  for (const item of vulns) {
    if (!item || typeof item !== "object") continue;
    const row = item as Record<string, unknown>;
    const cveId = typeof row.cveID === "string" ? row.cveID.toUpperCase() : "";
    if (!/^CVE-\d{4}-\d{4,7}$/.test(cveId)) continue;
    kevMap[cveId] = {
      cveId,
      vendorProject: typeof row.vendorProject === "string" ? row.vendorProject : "Unknown",
      product: typeof row.product === "string" ? row.product : "Unknown",
      vulnerabilityName:
        typeof row.vulnerabilityName === "string" ? row.vulnerabilityName : cveId,
      dateAdded: typeof row.dateAdded === "string" ? row.dateAdded : "",
      dueDate: typeof row.dueDate === "string" ? row.dueDate : undefined,
      knownRansomwareCampaignUse:
        typeof row.knownRansomwareCampaignUse === "string"
          ? row.knownRansomwareCampaignUse
          : undefined,
      requiredAction: typeof row.requiredAction === "string" ? row.requiredAction : undefined,
    };
  }
  return kevMap;
}

function parseEndOfLifePayload(payload: unknown): EolCycleEntry[] | null {
  if (!Array.isArray(payload)) return null;
  const entries: EolCycleEntry[] = [];
  for (const item of payload) {
    if (!item || typeof item !== "object") continue;
    const row = item as Record<string, unknown>;
    const cycle =
      typeof row.cycle === "string"
        ? row.cycle
        : typeof row.cycle === "number"
          ? String(row.cycle)
          : "";
    if (!cycle) continue;
    if (typeof row.eol !== "string" && typeof row.eol !== "boolean") continue;
    entries.push({
      cycle,
      eol: row.eol,
      latest: typeof row.latest === "string" ? row.latest : undefined,
      lts:
        typeof row.lts === "boolean" || typeof row.lts === "string" ? row.lts : undefined,
    });
  }
  return entries;
}

function parseCustomAdvisoriesPayload(payload: unknown): ServerAdvisoryRule[] | null {
  const list = Array.isArray(payload)
    ? payload
    : payload && typeof payload === "object" && Array.isArray((payload as { advisories?: unknown }).advisories)
      ? (payload as { advisories: unknown[] }).advisories
      : null;
  if (!list) return null;

  const valid: ServerAdvisoryRule[] = [];
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const rule = item as Partial<ServerAdvisoryRule>;
    if (
      typeof rule.cveId === "string" &&
      typeof rule.component === "string" &&
      typeof rule.productKey === "string" &&
      Array.isArray(rule.affectedRanges) &&
      typeof rule.severity === "string" &&
      typeof rule.cvssScore === "number" &&
      typeof rule.title === "string" &&
      typeof rule.description === "string" &&
      typeof rule.patchedVersion === "string" &&
      typeof rule.remediation === "string"
    ) {
      valid.push(rule as ServerAdvisoryRule);
    }
  }
  return valid;
}

/**
 * Sincroniza a base viva de ameaças com CISA KEV, endoflife.date e feed declarativo opcional.
 * Tolerante a falhas parciais: nunca sobrescreve um cache válido se todas as fontes falharem.
 */
export async function syncThreatIntelDb(
  options?: ThreatDbSyncOptions
): Promise<ThreatDbSyncResult> {
  const start = Date.now();
  const fetchFn = options?.fetchImpl ?? fetch;
  const timeoutMs = options?.timeoutMs ?? 8000;
  const eolProducts = options?.eolProducts ?? DEFAULT_EOL_PRODUCTS;
  const now = options?.now ?? new Date();
  const loadedPrevious = loadThreatIntelDb({ cacheDir: options?.cacheDir, now });
  const dbPath = loadedPrevious.dbPath;
  const baseDb = loadedPrevious.db;

  const warnings: string[] = [];
  const headers = {
    "User-Agent": "ChimeraGuard-ThreatIntel/1.6",
    Accept: "application/json",
  };

  let kevData: Record<string, KevEntry> = { ...baseDb.kev };
  const eolData: Record<string, EolCycleEntry[]> = { ...baseDb.eol };
  let advisoriesData: ServerAdvisoryRule[] = [...baseDb.advisories];

  let anySourceSucceeded = false;
  const eolProductsSynced: string[] = [];

  const fetchJson = async (url: string): Promise<unknown> => {
    const res = await fetchFn(url, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ao consultar ${url}`);
    }
    return res.json();
  };

  const kevPromise = fetchJson(CISA_KEV_FEED_URL);
  const eolPromises = eolProducts.map((product) =>
    fetchJson(`https://endoflife.date/api/${encodeURIComponent(product.toLowerCase())}.json`).then(
      (data) => ({ product: product.toLowerCase(), data })
    )
  );

  const customFeedUrl = options?.customFeedUrl ?? process.env.CHIMERAGUARD_FEED_URL;
  let customFeedPromise: Promise<unknown> | null = null;
  if (customFeedUrl) {
    const check = validateCustomFeedUrl(customFeedUrl, Boolean(options?.allowInsecureLocalFeed));
    if (!check.valid) {
      warnings.push(`Feed customizado ignorado: ${check.reason}`);
    } else {
      customFeedPromise = fetchJson(customFeedUrl);
    }
  }

  const [kevResult, eolResults, customResult] = await Promise.all([
    Promise.allSettled([kevPromise]),
    Promise.allSettled(eolPromises),
    customFeedPromise ? Promise.allSettled([customFeedPromise]) : Promise.resolve(null),
  ]);

  // Processa CISA KEV
  if (kevResult[0].status === "fulfilled") {
    const parsedKev = parseCisaKevPayload(kevResult[0].value);
    if (parsedKev && Object.keys(parsedKev).length > 0) {
      kevData = parsedKev;
      anySourceSucceeded = true;
    } else {
      warnings.push("Resposta do feed CISA KEV vazia ou em formato inesperado; mantendo base anterior.");
    }
  } else {
    warnings.push(
      `Falha ao baixar CISA KEV: ${kevResult[0].reason instanceof Error ? kevResult[0].reason.message : String(kevResult[0].reason)}`
    );
  }

  // Processa endoflife.date
  eolResults.forEach((res, idx) => {
    const prod = eolProducts[idx].toLowerCase();
    if (res.status === "fulfilled") {
      const parsedEol = parseEndOfLifePayload(res.value.data);
      if (parsedEol && parsedEol.length > 0) {
        eolData[prod] = parsedEol;
        eolProductsSynced.push(prod);
        anySourceSucceeded = true;
      } else {
        warnings.push(`Dados EOL vazios para '${prod}'; mantendo ciclos anteriores.`);
      }
    } else {
      warnings.push(
        `Falha ao consultar endoflife.date (${prod}): ${res.reason instanceof Error ? res.reason.message : String(res.reason)}`
      );
    }
  });

  // Processa feed customizado opcional
  if (customResult) {
    if (customResult[0].status === "fulfilled") {
      const parsedAdvisories = parseCustomAdvisoriesPayload(customResult[0].value);
      if (parsedAdvisories) {
        advisoriesData = parsedAdvisories;
        anySourceSucceeded = true;
      } else {
        warnings.push("Feed customizado de advisories em formato inválido; mantendo anterior.");
      }
    } else {
      warnings.push(
        `Falha ao baixar feed customizado: ${customResult[0].reason instanceof Error ? customResult[0].reason.message : String(customResult[0].reason)}`
      );
    }
  }

  if (!anySourceSucceeded) {
    return {
      success: false,
      dbPath,
      updatedAt: baseDb.updatedAt,
      sha256: baseDb.sha256,
      kevCount: Object.keys(baseDb.kev).length,
      eolProductsSynced: [],
      advisoriesCount: baseDb.advisories.length,
      warnings,
      durationMs: Date.now() - start,
    };
  }

  const updatedAt = now.toISOString();
  const nextBody: Omit<ThreatIntelDatabase, "sha256"> = {
    schemaVersion: "1.0.0",
    updatedAt,
    sources: {
      cisaKevCount: Object.keys(kevData).length,
      eolProducts: Object.keys(eolData).sort(),
      advisoriesCount: advisoriesData.length,
    },
    kev: kevData,
    eol: eolData,
    advisories: advisoriesData,
  };
  const sha256 = computeThreatDbHash(nextBody);
  const fullDb: ThreatIntelDatabase = { ...nextBody, sha256 };

  // Escrita atômica em disco
  const dir = path.dirname(dbPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const tmpPath = `${dbPath}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(fullDb, null, 2), "utf-8");
  fs.renameSync(tmpPath, dbPath);

  return {
    success: true,
    dbPath,
    updatedAt,
    sha256,
    kevCount: Object.keys(kevData).length,
    eolProductsSynced,
    advisoriesCount: advisoriesData.length,
    warnings,
    durationMs: Date.now() - start,
  };
}

/**
 * Comparação numérica segura entre versões semânticas (ex: "8.3.7" vs "8.3.14").
 */
export function compareVersionStrings(v1: string, v2: string): number {
  const clean1 = v1.replace(/[^0-9.]/g, "").split(".").map((n) => parseInt(n, 10) || 0);
  const clean2 = v2.replace(/[^0-9.]/g, "").split(".").map((n) => parseInt(n, 10) || 0);
  const len = Math.max(clean1.length, clean2.length);

  for (let i = 0; i < len; i++) {
    const a = clean1[i] ?? 0;
    const b = clean2[i] ?? 0;
    if (a < b) return -1;
    if (a > b) return 1;
  }
  return 0;
}

/**
 * Busca um ou mais CVE IDs no catálogo CISA KEV.
 */
export function lookupKev(
  cveIdOrList: string | string[],
  db: ThreatIntelDatabase = BUILTIN_THREAT_DB
): KevEntry | null {
  const raw = Array.isArray(cveIdOrList) ? cveIdOrList.join(" ") : cveIdOrList;
  const matches = raw.match(/CVE-\d{4}-\d{4,7}/gi);
  if (!matches) return null;

  for (const id of matches) {
    const entry = db.kev[id.toUpperCase()];
    if (entry) return entry;
  }
  return null;
}

/**
 * Verifica se a versão de um produto atingiu End-of-Life (EOL) com base na tabela da base viva.
 * Retorna null caso o produto ou ciclo não esteja mapeado.
 */
export function isCycleEol(
  product: string,
  version: string,
  db: ThreatIntelDatabase = BUILTIN_THREAT_DB,
  referenceDate: Date = new Date()
): boolean | null {
  const cycles = db.eol[product.toLowerCase()];
  if (!cycles || cycles.length === 0) return null;

  const parts = version.replace(/[^0-9.]/g, "").split(".").filter(Boolean);
  if (parts.length === 0) return null;

  const candidates =
    parts.length >= 2 ? [`${parts[0]}.${parts[1]}`, parts[0]] : [parts[0]];

  let matched: EolCycleEntry | undefined;
  for (const c of candidates) {
    matched = cycles.find((entry) => entry.cycle === c);
    if (matched) break;
  }

  // Fallback para versões muito antigas de produtos conhecidos (ex: PHP 5.x/7.x abaixo do ciclo mais antigo)
  if (!matched && parts.length >= 2) {
    const firstNumericCycle = cycles
      .map((c) => c.cycle)
      .sort((a, b) => compareVersionStrings(a, b))[0];
    if (firstNumericCycle && compareVersionStrings(`${parts[0]}.${parts[1]}`, firstNumericCycle) < 0) {
      return true;
    }
    return null;
  }

  if (!matched) return null;
  if (typeof matched.eol === "boolean") return matched.eol;

  const eolTs = Date.parse(matched.eol);
  if (Number.isNaN(eolTs)) return null;
  return eolTs <= referenceDate.getTime();
}

export interface EvaluatedAdvisoryMatch {
  cveId: string;
  component: string;
  detectedVersion: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  cvssScore: number;
  title: string;
  description: string;
  patchedVersion: string;
  remediation: string;
  inCisaKev?: boolean;
  kevDateAdded?: string;
}

/**
 * Avalia regras declarativas de advisories para um componente e versão detectada.
 */
export function evaluateDeclarativeAdvisories(
  productKey: ServerAdvisoryRule["productKey"],
  detectedVersion: string,
  db: ThreatIntelDatabase = BUILTIN_THREAT_DB
): EvaluatedAdvisoryMatch[] {
  const parts = detectedVersion.replace(/[^0-9.]/g, "").split(".");
  const majorMinor = parts.length >= 2 ? `${parts[0]}.${parts[1]}` : parts[0] || "";
  const matches: EvaluatedAdvisoryMatch[] = [];

  for (const rule of db.advisories) {
    if (rule.productKey !== productKey) continue;

    const isAffected = rule.affectedRanges.some((range) => {
      if (range.branch && range.branch !== "*" && range.branch !== majorMinor) {
        return false;
      }
      if (compareVersionStrings(detectedVersion, range.lessThan) >= 0) {
        return false;
      }
      if (range.minVersion && compareVersionStrings(detectedVersion, range.minVersion) < 0) {
        return false;
      }
      return true;
    });

    if (isAffected) {
      const kev = lookupKev(rule.cveId, db);
      matches.push({
        cveId: rule.cveId,
        component: rule.component,
        detectedVersion,
        severity: rule.severity,
        cvssScore: rule.cvssScore,
        title: rule.title,
        description: rule.description,
        patchedVersion: rule.patchedVersion,
        remediation: rule.remediation,
        ...(kev ? { inCisaKev: true, kevDateAdded: kev.dateAdded } : {}),
      });
    }
  }

  return matches;
}
