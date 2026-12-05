import fs from "node:fs";
import path from "node:path";

export interface EpssScore {
  cve: string;
  epss: number;
  percentile: number;
  date?: string;
}

export type VexStatus =
  | "not_affected"
  | "affected"
  | "fixed"
  | "under_investigation";

export interface OpenVexStatement {
  vulnerability: string;
  products: string[];
  status: VexStatus;
  justification?: string;
  impactStatement?: string;
  timestamp?: string;
}

interface EpssCachePayload {
  updatedAt: number;
  scores: Record<string, EpssScore>;
}

const EPSS_API_BASE = "https://api.first.org/data/v1/epss";
const EPSS_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const EPSS_CHUNK_SIZE = 50;

function readEpssCache(cachePath: string): EpssCachePayload {
  try {
    if (!fs.existsSync(cachePath)) {
      return { updatedAt: 0, scores: {} };
    }
    const parsed = JSON.parse(fs.readFileSync(cachePath, "utf8")) as Partial<EpssCachePayload>;
    if (!parsed || typeof parsed !== "object" || !parsed.scores) {
      return { updatedAt: 0, scores: {} };
    }
    return {
      updatedAt: typeof parsed.updatedAt === "number" ? parsed.updatedAt : 0,
      scores: parsed.scores,
    };
  } catch {
    return { updatedAt: 0, scores: {} };
  }
}

function writeEpssCache(cachePath: string, payload: EpssCachePayload): void {
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    fs.writeFileSync(cachePath, JSON.stringify(payload, null, 2), "utf8");
  } catch {
    // Non-fatal cache write failure
  }
}

export async function fetchEpssScores(
  cveIds: string[],
  options?: {
    offline?: boolean;
    cacheDir?: string;
    timeoutMs?: number;
    fetchImpl?: typeof fetch;
    nowMs?: number;
  }
): Promise<Map<string, EpssScore>> {
  const normalized = Array.from(
    new Set(
      cveIds
        .map((id) => id.trim().toUpperCase())
        .filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id))
    )
  );

  const result = new Map<string, EpssScore>();
  if (normalized.length === 0) return result;

  const cacheDir = options?.cacheDir ?? path.join(process.cwd(), ".chimeraguard", "cache");
  const cachePath = path.join(cacheDir, "epss-cache.json");
  const now = options?.nowMs ?? Date.now();
  const cache = readEpssCache(cachePath);
  const cacheFresh = now - cache.updatedAt < EPSS_CACHE_TTL_MS;

  const missing: string[] = [];
  for (const cve of normalized) {
    const cached = cache.scores[cve];
    if (cached && cacheFresh) {
      result.set(cve, cached);
    } else if (options?.offline && cached) {
      result.set(cve, cached);
    } else {
      missing.push(cve);
    }
  }

  if (options?.offline || missing.length === 0) {
    return result;
  }

  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    return result;
  }

  const timeoutMs = options?.timeoutMs ?? 8000;
  let updatedCache = false;

  for (let i = 0; i < missing.length; i += EPSS_CHUNK_SIZE) {
    const chunk = missing.slice(i, i + EPSS_CHUNK_SIZE);
    const url = `${EPSS_API_BASE}?cve=${encodeURIComponent(chunk.join(","))}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetchFn(url, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: controller.signal,
      });
      if (!resp.ok) continue;
      const body = (await resp.json()) as {
        data?: Array<{
          cve?: string;
          epss?: string | number;
          percentile?: string | number;
          date?: string;
        }>;
      };
      if (!Array.isArray(body.data)) continue;
      for (const row of body.data) {
        const cve = String(row.cve ?? "").trim().toUpperCase();
        const epss = Number(row.epss);
        const percentile = Number(row.percentile);
        if (!/^CVE-\d{4}-\d{4,}$/.test(cve) || !Number.isFinite(epss)) continue;
        const score: EpssScore = {
          cve,
          epss,
          percentile: Number.isFinite(percentile) ? percentile : 0,
          ...(row.date ? { date: row.date } : {}),
        };
        result.set(cve, score);
        cache.scores[cve] = score;
        updatedCache = true;
      }
    } catch {
      // Network error or timeout is non-fatal
    } finally {
      clearTimeout(timer);
    }
  }

  if (updatedCache) {
    cache.updatedAt = now;
    writeEpssCache(cachePath, cache);
  }

  return result;
}

function normalizeVexStatus(raw: unknown): VexStatus | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim().toLowerCase();
  if (s === "not_affected" || s === "affected" || s === "fixed" || s === "under_investigation") {
    return s;
  }
  return null;
}

function extractProductIdentifiers(rawProducts: unknown): string[] {
  if (!Array.isArray(rawProducts)) return [];
  const out: string[] = [];
  for (const item of rawProducts) {
    if (typeof item === "string") {
      out.push(item.trim());
    } else if (item && typeof item === "object") {
      const rec = item as Record<string, unknown>;
      if (typeof rec["@id"] === "string") out.push(rec["@id"].trim());
      if (typeof rec.id === "string") out.push(rec.id.trim());
      if (typeof rec.name === "string") out.push(rec.name.trim());
      const identifiers = rec.identifiers as Record<string, unknown> | undefined;
      if (identifiers && typeof identifiers.purl === "string") {
        out.push(identifiers.purl.trim());
      }
    }
  }
  return out.filter((x) => x.length > 0);
}

function extractVulnerabilityId(rawVuln: unknown): string {
  if (typeof rawVuln === "string") return rawVuln.trim().toUpperCase();
  if (rawVuln && typeof rawVuln === "object") {
    const rec = rawVuln as Record<string, unknown>;
    if (typeof rec.name === "string") return rec.name.trim().toUpperCase();
    if (typeof rec["@id"] === "string") {
      const val = rec["@id"].trim();
      const tail = val.split("/").pop() ?? val;
      return tail.toUpperCase();
    }
    if (typeof rec.id === "string") return rec.id.trim().toUpperCase();
  }
  return "";
}

export function loadOpenVexStatements(
  targetDir = process.cwd(),
  explicitPath?: string
): OpenVexStatement[] {
  const candidates = explicitPath
    ? [path.resolve(targetDir, explicitPath)]
    : [
        path.resolve(targetDir, ".chimeraguard", "vex.json"),
        path.resolve(targetDir, "openvex.json"),
      ];

  const statements: OpenVexStatement[] = [];
  for (const filePath of candidates) {
    if (!fs.existsSync(filePath)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as {
        statements?: Array<Record<string, unknown>>;
      };
      if (!Array.isArray(parsed.statements)) continue;
      for (const raw of parsed.statements) {
        const status = normalizeVexStatus(raw.status);
        const vulnerability = extractVulnerabilityId(raw.vulnerability);
        if (!status || !vulnerability) continue;
        statements.push({
          vulnerability,
          products: extractProductIdentifiers(raw.products),
          status,
          ...(typeof raw.justification === "string" ? { justification: raw.justification } : {}),
          ...(typeof raw.impact_statement === "string"
            ? { impactStatement: raw.impact_statement }
            : typeof raw.impactStatement === "string"
              ? { impactStatement: raw.impactStatement }
              : {}),
          ...(typeof raw.timestamp === "string" ? { timestamp: raw.timestamp } : {}),
        });
      }
    } catch {
      // Malformed VEX file is ignored safely
    }
  }
  return statements;
}

function productMatchesPackage(product: string, packageName: string, ecosystem?: string): boolean {
  const p = product.toLowerCase();
  const pkg = packageName.toLowerCase();
  if (p === pkg) return true;
  if (p.startsWith(`${pkg}@`)) return true;
  if (p.startsWith("pkg:")) {
    // Match PURL like pkg:npm/zod@3.25.76 or pkg:npm/%40scope/pkg@1.0.0
    const decoded = decodeURIComponent(p);
    const slashIdx = decoded.indexOf("/");
    if (slashIdx !== -1) {
      const ecoPart = decoded.slice(4, slashIdx);
      const rest = decoded.slice(slashIdx + 1).split("@")[0];
      if (ecosystem && ecoPart !== ecosystem.toLowerCase()) {
        return false;
      }
      return rest === pkg;
    }
  }
  return false;
}

export function matchVexStatement(
  vuln: { id: string; aliases?: string[]; cveIds?: string[]; packageName: string; ecosystem?: string },
  statements: OpenVexStatement[]
): OpenVexStatement | null {
  if (statements.length === 0) return null;
  const candidateIds = new Set(
    [vuln.id, ...(vuln.aliases ?? []), ...(vuln.cveIds ?? [])]
      .map((x) => x.trim().toUpperCase())
      .filter(Boolean)
  );

  for (const stmt of statements) {
    if (!candidateIds.has(stmt.vulnerability.toUpperCase())) continue;
    if (stmt.products.length === 0) return stmt;
    if (stmt.products.some((prod) => productMatchesPackage(prod, vuln.packageName, vuln.ecosystem))) {
      return stmt;
    }
  }
  return null;
}
