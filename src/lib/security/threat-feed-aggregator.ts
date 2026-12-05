/**
 * Threat Feed Aggregator & Validation Filter (`chimeraguard feed`)
 * Agrega notícias e alertas de vulnerabilidades recentes de múltiplas fontes oficiais
 * (CISA KEV, GitHub Security Advisories, NVD 2.0, CISA Advisories RSS e RSS/Atom customizado),
 * classifica o status de validação, deduplica por CVE e persiste cache local com SHA-256.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isPrivateOrMetadataIp } from "./cloud-guard.ts";

export type FeedSourceId =
  | "cisa-kev"
  | "ghsa"
  | "nvd"
  | "cisa-advisories"
  | "custom-rss";

export type ValidationStatus =
  | "EXPLOITED_IN_WILD"
  | "VALIDATED"
  | "REVIEWED"
  | "UNVALIDATED"
  | "REJECTED";

export type SourceTrustTier =
  | "TIER1_OFFICIAL"
  | "TIER2_VENDOR"
  | "TIER3_COMMUNITY";

export interface ThreatFeedItem {
  id: string;
  cveIds: string[];
  title: string;
  summary: string;
  source: FeedSourceId;
  sourceName: string;
  trustTier: SourceTrustTier;
  validationStatus: ValidationStatus;
  validated: boolean;
  exploitedInWild: boolean;
  ransomwareUse?: boolean;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
  cvssScore: number | null;
  ecosystems: string[];
  products: string[];
  publishedAt: string;
  updatedAt?: string;
  url: string;
  remediation?: string;
}

export interface FeedSourceHealth {
  source: FeedSourceId;
  name: string;
  trustTier: SourceTrustTier;
  ok: boolean;
  itemsFetched: number;
  validatedCount: number;
  latencyMs: number;
  error?: string;
}

export interface ThreatFeedCache {
  schemaVersion: "1.0.0";
  updatedAt: string;
  sha256: string;
  sourcesHealth: FeedSourceHealth[];
  items: ThreatFeedItem[];
}

export interface ThreatFeedFilter {
  sinceDays?: number;
  validatedOnly?: boolean;
  exploitedOnly?: boolean;
  minSeverity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  sources?: FeedSourceId[];
  trustTier?: SourceTrustTier;
  ecosystem?: string;
  query?: string;
  excludeRejected?: boolean;
  sortBy?: "newest" | "severity" | "exploited";
  limit?: number;
  now?: Date;
}

export interface ThreatFeedSyncOptions {
  cacheDir?: string;
  sources?: FeedSourceId[];
  customRssUrls?: string[];
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  allowInsecureLocalFeed?: boolean;
  now?: Date;
}

export interface LoadedThreatFeed {
  cache: ThreatFeedCache;
  source: "CACHE" | "BUILTIN";
  feedPath: string;
  isStale: boolean;
  integrityValid: boolean;
  warning?: string;
}

const CISA_KEV_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const GHSA_REVIEWED_URL =
  "https://api.github.com/advisories?type=reviewed&per_page=40";
const NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const CISA_ADVISORIES_RSS_URL =
  "https://www.cisa.gov/cybersecurity-advisories/all.xml";

const VALIDATION_RANK: Record<ValidationStatus, number> = {
  EXPLOITED_IN_WILD: 5,
  VALIDATED: 4,
  REVIEWED: 3,
  UNVALIDATED: 2,
  REJECTED: 1,
};

const SEVERITY_RANK: Record<ThreatFeedItem["severity"], number> = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  UNKNOWN: 1,
};

const TIER_RANK: Record<SourceTrustTier, number> = {
  TIER1_OFFICIAL: 3,
  TIER2_VENDOR: 2,
  TIER3_COMMUNITY: 1,
};

function computeThreatFeedHash(body: Omit<ThreatFeedCache, "sha256">): string {
  const payload = JSON.stringify({
    schemaVersion: body.schemaVersion,
    updatedAt: body.updatedAt,
    sourcesHealth: body.sourcesHealth,
    items: body.items,
  });
  return crypto.createHash("sha256").update(payload, "utf-8").digest("hex");
}

export function verifyThreatFeedIntegrity(cache: unknown): cache is ThreatFeedCache {
  if (!cache || typeof cache !== "object") return false;
  const c = cache as Partial<ThreatFeedCache>;
  if (
    c.schemaVersion !== "1.0.0" ||
    typeof c.updatedAt !== "string" ||
    typeof c.sha256 !== "string" ||
    !Array.isArray(c.sourcesHealth) ||
    !Array.isArray(c.items)
  ) {
    return false;
  }

  const expected = computeThreatFeedHash({
    schemaVersion: c.schemaVersion,
    updatedAt: c.updatedAt,
    sourcesHealth: c.sourcesHealth,
    items: c.items,
  });
  const actualBuf = Buffer.from(c.sha256, "utf-8");
  const expectedBuf = Buffer.from(expected, "utf-8");
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

const BUILTIN_FEED_BODY: Omit<ThreatFeedCache, "sha256"> = {
  schemaVersion: "1.0.0",
  updatedAt: "2026-12-01T00:00:00.000Z",
  sourcesHealth: [
    {
      source: "cisa-kev",
      name: "CISA KEV (Seed Offline)",
      trustTier: "TIER1_OFFICIAL",
      ok: true,
      itemsFetched: 4,
      validatedCount: 4,
      latencyMs: 0,
    },
  ],
  items: [
    {
      id: "CVE-2025-29927",
      cveIds: ["CVE-2025-29927"],
      title: "Next.js Middleware Authorization Bypass",
      summary:
        "Falha crítica no cabeçalho x-middleware-subrequest permitindo contornar controles de autorização no middleware Next.js.",
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      severity: "CRITICAL",
      cvssScore: 9.1,
      ecosystems: ["npm"],
      products: ["next"],
      publishedAt: "2025-03-25T00:00:00.000Z",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2025-29927",
      remediation: "Atualizar Next.js para >= 14.2.25 / >= 15.2.3 e bloquear x-middleware-subrequest na borda.",
    },
    {
      id: "CVE-2024-4577",
      cveIds: ["CVE-2024-4577"],
      title: "PHP-CGI Argument Injection (Windows Best-Fit)",
      summary:
        "Injeção de argumentos e RCE em PHP-CGI no Windows via conversão Best-Fit de soft-hyphen (%AD).",
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      ransomwareUse: true,
      severity: "CRITICAL",
      cvssScore: 9.8,
      ecosystems: ["php"],
      products: ["php"],
      publishedAt: "2024-06-12T00:00:00.000Z",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
      remediation: "Atualizar PHP para >= 8.3.8 / 8.2.20 / 8.1.29 ou migrar para PHP-FPM.",
    },
    {
      id: "CVE-2024-6387",
      cveIds: ["CVE-2024-6387"],
      title: "OpenSSH regreSSHion Remote Code Execution",
      summary:
        "Condição de corrida em manipulador de sinais do sshd permitindo RCE não autenticado como root em sistemas glibc.",
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      severity: "HIGH",
      cvssScore: 8.1,
      ecosystems: ["linux"],
      products: ["openssh"],
      publishedAt: "2024-07-02T00:00:00.000Z",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
      remediation: "Atualizar OpenSSH para >= 9.8p1.",
    },
    {
      id: "CVE-2024-38476",
      cveIds: ["CVE-2024-38476"],
      title: "Apache HTTP Server mod_proxy / mod_rewrite SSRF & Disclosure",
      summary:
        "Manipulação insegura de cabeçalhos de backend no Apache HTTP Server < 2.4.62 levando a SSRF e vazamento de código.",
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      severity: "CRITICAL",
      cvssScore: 9.1,
      ecosystems: ["http-server"],
      products: ["apache"],
      publishedAt: "2024-07-15T00:00:00.000Z",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2024-38476",
      remediation: "Atualizar Apache HTTP Server para >= 2.4.62.",
    },
  ],
};

export const BUILTIN_FEED_SEED: ThreatFeedCache = {
  ...BUILTIN_FEED_BODY,
  sha256: computeThreatFeedHash(BUILTIN_FEED_BODY),
};

// ============================================================================
// PARSERS NATIVOS POR FONTE
// ============================================================================

function toIsoDate(raw: unknown): string {
  if (typeof raw !== "string" || !raw.trim()) return new Date(0).toISOString();
  const ts = Date.parse(raw);
  return Number.isNaN(ts) ? new Date(0).toISOString() : new Date(ts).toISOString();
}

function normalizeSeverity(raw: unknown): ThreatFeedItem["severity"] {
  const s = typeof raw === "string" ? raw.toUpperCase() : "";
  if (s === "CRITICAL") return "CRITICAL";
  if (s === "HIGH") return "HIGH";
  if (s === "MEDIUM" || s === "MODERATE") return "MEDIUM";
  if (s === "LOW") return "LOW";
  return "UNKNOWN";
}

function extractCveIds(text: string): string[] {
  const matches = text.match(/CVE-\d{4}-\d{4,7}/gi);
  if (!matches) return [];
  return Array.from(new Set(matches.map((m) => m.toUpperCase())));
}

/**
 * Converte catálogo CISA KEV para ThreatFeedItem[].
 */
export function parseCisaKevToFeedItems(payload: unknown): ThreatFeedItem[] {
  if (!payload || typeof payload !== "object") return [];
  const vulns = (payload as { vulnerabilities?: unknown }).vulnerabilities;
  if (!Array.isArray(vulns)) return [];

  const items: ThreatFeedItem[] = [];
  for (const row of vulns) {
    if (!row || typeof row !== "object") continue;
    const r = row as Record<string, unknown>;
    const cveId = typeof r.cveID === "string" ? r.cveID.toUpperCase() : "";
    if (!/^CVE-\d{4}-\d{4,7}$/.test(cveId)) continue;

    const vendor = typeof r.vendorProject === "string" ? r.vendorProject : "";
    const product = typeof r.product === "string" ? r.product : "";
    const vulnName = typeof r.vulnerabilityName === "string" ? r.vulnerabilityName : cveId;
    const desc = typeof r.shortDescription === "string" ? r.shortDescription : vulnName;
    const action = typeof r.requiredAction === "string" ? r.requiredAction : undefined;

    items.push({
      id: cveId,
      cveIds: [cveId],
      title: vulnName,
      summary: desc,
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      ransomwareUse: r.knownRansomwareCampaignUse === "Known",
      severity: "CRITICAL",
      cvssScore: null,
      ecosystems: [],
      products: [vendor, product].filter(Boolean),
      publishedAt: toIsoDate(r.dateAdded),
      url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
      remediation: action,
    });
  }

  return items;
}

/**
 * Converte resposta da API pública GitHub Security Advisories (`type=reviewed`) para ThreatFeedItem[].
 */
export function parseGhsaToFeedItems(payload: unknown): ThreatFeedItem[] {
  if (!Array.isArray(payload)) return [];
  const items: ThreatFeedItem[] = [];

  for (const row of payload) {
    if (!row || typeof row !== "object") continue;
    const r = row as Record<string, unknown>;
    const ghsaId = typeof r.ghsa_id === "string" ? r.ghsa_id : "";
    if (!ghsaId) continue;

    const cveId =
      typeof r.cve_id === "string" && /^CVE-\d{4}-\d{4,7}$/i.test(r.cve_id)
        ? r.cve_id.toUpperCase()
        : null;
    const cvssObj = (r.cvss as { score?: unknown } | undefined) || {};
    const cvssScore = typeof cvssObj.score === "number" ? cvssObj.score : null;

    const ecosystems = new Set<string>();
    const products = new Set<string>();
    if (Array.isArray(r.vulnerabilities)) {
      for (const v of r.vulnerabilities) {
        if (!v || typeof v !== "object") continue;
        const pkg = (v as { package?: { ecosystem?: string; name?: string } }).package;
        if (pkg?.ecosystem) ecosystems.add(pkg.ecosystem.toLowerCase());
        if (pkg?.name) products.add(pkg.name);
      }
    }

    items.push({
      id: ghsaId,
      cveIds: cveId ? [cveId] : [],
      title: typeof r.summary === "string" ? r.summary : ghsaId,
      summary:
        typeof r.description === "string"
          ? r.description.replace(/\s+/g, " ").trim().slice(0, 220)
          : typeof r.summary === "string"
            ? r.summary
            : ghsaId,
      source: "ghsa",
      sourceName: "GitHub Advisory (Reviewed)",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "REVIEWED",
      validated: true,
      exploitedInWild: false,
      severity: normalizeSeverity(r.severity),
      cvssScore,
      ecosystems: Array.from(ecosystems),
      products: Array.from(products),
      publishedAt: toIsoDate(r.published_at),
      updatedAt: typeof r.updated_at === "string" ? toIsoDate(r.updated_at) : undefined,
      url:
        typeof r.html_url === "string"
          ? r.html_url
          : `https://github.com/advisories/${encodeURIComponent(ghsaId)}`,
    });
  }

  return items;
}

/**
 * Converte resposta da API NVD 2.0 para ThreatFeedItem[], preservando o status de análise/validação.
 */
export function parseNvdToFeedItems(payload: unknown): ThreatFeedItem[] {
  if (!payload || typeof payload !== "object") return [];
  const vulns = (payload as { vulnerabilities?: unknown }).vulnerabilities;
  if (!Array.isArray(vulns)) return [];

  const items: ThreatFeedItem[] = [];
  for (const wrapper of vulns) {
    if (!wrapper || typeof wrapper !== "object") continue;
    const cve = (wrapper as { cve?: Record<string, unknown> }).cve;
    if (!cve || typeof cve !== "object") continue;

    const id = typeof cve.id === "string" ? cve.id.toUpperCase() : "";
    if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) continue;

    const rawStatus = typeof cve.vulnStatus === "string" ? cve.vulnStatus.toLowerCase() : "";
    let validationStatus: ValidationStatus = "UNVALIDATED";
    let validated = false;
    if (rawStatus === "analyzed" || rawStatus === "modified") {
      validationStatus = "VALIDATED";
      validated = true;
    } else if (rawStatus === "rejected") {
      validationStatus = "REJECTED";
      validated = false;
    }

    let summary = id;
    if (Array.isArray(cve.descriptions)) {
      const en = cve.descriptions.find(
        (d) => d && typeof d === "object" && (d as { lang?: string }).lang === "en"
      ) as { value?: string } | undefined;
      const first = cve.descriptions[0] as { value?: string } | undefined;
      const text = en?.value || first?.value;
      if (typeof text === "string" && text.trim()) {
        summary = text.trim().slice(0, 240);
      }
    }

    let cvssScore: number | null = null;
    let severity: ThreatFeedItem["severity"] = "UNKNOWN";
    const metrics = (cve.metrics as Record<string, unknown> | undefined) || {};
    const metricList =
      (Array.isArray(metrics.cvssMetricV31) && metrics.cvssMetricV31) ||
      (Array.isArray(metrics.cvssMetricV30) && metrics.cvssMetricV30) ||
      (Array.isArray(metrics.cvssMetricV40) && metrics.cvssMetricV40) ||
      [];
    if (metricList.length > 0 && metricList[0] && typeof metricList[0] === "object") {
      const cvssData = (metricList[0] as { cvssData?: { baseScore?: number; baseSeverity?: string } })
        .cvssData;
      if (typeof cvssData?.baseScore === "number") cvssScore = cvssData.baseScore;
      if (typeof cvssData?.baseSeverity === "string") {
        severity = normalizeSeverity(cvssData.baseSeverity);
      }
    }

    items.push({
      id,
      cveIds: [id],
      title: `${id} (${typeof cve.vulnStatus === "string" ? cve.vulnStatus : "NVD"})`,
      summary,
      source: "nvd",
      sourceName: "NIST NVD 2.0",
      trustTier: "TIER1_OFFICIAL",
      validationStatus,
      validated,
      exploitedInWild: false,
      severity,
      cvssScore,
      ecosystems: [],
      products: [],
      publishedAt: toIsoDate(cve.published),
      updatedAt: typeof cve.lastModified === "string" ? toIsoDate(cve.lastModified) : undefined,
      url: `https://nvd.nist.gov/vuln/detail/${id}`,
    });
  }

  return items;
}

function decodeXmlEntities(raw: string): string {
  return raw
    .replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/, "$1")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ")
    .trim();
}

function extractXmlTag(block: string, tag: string): string {
  const regex = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, "i");
  const match = block.match(regex);
  return match ? decodeXmlEntities(match[1].trim()) : "";
}

/**
 * Faz parse leve de feeds RSS 2.0 (`<item>`) e Atom (`<entry>`) sem dependências externas.
 */
export function parseRssOrAtomXml(
  xml: string,
  source: FeedSourceId,
  sourceName: string,
  trustTier: SourceTrustTier
): ThreatFeedItem[] {
  if (!xml || !xml.trim()) return [];
  const items: ThreatFeedItem[] = [];

  const isOfficialCisa = source === "cisa-advisories";
  const validationStatus: ValidationStatus = isOfficialCisa ? "VALIDATED" : "UNVALIDATED";
  const validated = isOfficialCisa;

  // RSS <item>
  const rssMatches = xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi);
  for (const m of rssMatches) {
    const block = m[1];
    const title = extractXmlTag(block, "title");
    const link = extractXmlTag(block, "link");
    const summary = extractXmlTag(block, "description") || title;
    const pubDate = extractXmlTag(block, "pubDate");
    const guid = extractXmlTag(block, "guid") || link || title;
    if (!title) continue;

    const cveIds = extractCveIds(`${title} ${summary}`);
    const sevMatch = `${title} ${summary}`.match(/\b(CRITICAL|HIGH|MEDIUM|LOW)\b/i);

    items.push({
      id: cveIds[0] || guid.slice(0, 80),
      cveIds,
      title,
      summary: summary.slice(0, 240),
      source,
      sourceName,
      trustTier,
      validationStatus,
      validated,
      exploitedInWild: false,
      severity: sevMatch ? normalizeSeverity(sevMatch[1]) : isOfficialCisa ? "HIGH" : "UNKNOWN",
      cvssScore: null,
      ecosystems: [],
      products: [],
      publishedAt: toIsoDate(pubDate),
      url: link || "https://www.cisa.gov/news-events/cybersecurity-advisories",
    });
  }

  // Atom <entry>
  if (items.length === 0) {
    const atomMatches = xml.matchAll(/<entry\b[^>]*>([\s\S]*?)<\/entry>/gi);
    for (const m of atomMatches) {
      const block = m[1];
      const title = extractXmlTag(block, "title");
      const linkAttr = block.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*\/?>/i);
      const link = linkAttr ? linkAttr[1] : extractXmlTag(block, "link");
      const summary = extractXmlTag(block, "summary") || extractXmlTag(block, "content") || title;
      const updated = extractXmlTag(block, "updated") || extractXmlTag(block, "published");
      const id = extractXmlTag(block, "id") || link || title;
      if (!title) continue;

      const cveIds = extractCveIds(`${title} ${summary}`);
      items.push({
        id: cveIds[0] || id.slice(0, 80),
        cveIds,
        title,
        summary: summary.slice(0, 240),
        source,
        sourceName,
        trustTier,
        validationStatus,
        validated,
        exploitedInWild: false,
        severity: "UNKNOWN",
        cvssScore: null,
        ecosystems: [],
        products: [],
        publishedAt: toIsoDate(updated),
        url: link || "",
      });
    }
  }

  return items;
}

// ============================================================================
// DEDUPLICAÇÃO CRUZADA & MOTOR DE FILTROS
// ============================================================================

/**
 * Mescla e deduplica itens de múltiplas fontes, promovendo maior nível de validação e severidade.
 */
export function mergeAndDeduplicateFeedItems(items: ThreatFeedItem[]): ThreatFeedItem[] {
  const byKey = new Map<string, ThreatFeedItem>();

  for (const item of items) {
    const key = item.cveIds[0] || item.id;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, {
        ...item,
        cveIds: [...item.cveIds],
        ecosystems: [...item.ecosystems],
        products: [...item.products],
      });
      continue;
    }

    const preferNewValidation =
      VALIDATION_RANK[item.validationStatus] > VALIDATION_RANK[existing.validationStatus];
    const preferNewSeverity =
      SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity];

    const mergedCves = Array.from(new Set([...existing.cveIds, ...item.cveIds]));
    const mergedEco = Array.from(new Set([...existing.ecosystems, ...item.ecosystems]));
    const mergedProd = Array.from(new Set([...existing.products, ...item.products]));

    const bestCvss =
      existing.cvssScore !== null && item.cvssScore !== null
        ? Math.max(existing.cvssScore, item.cvssScore)
        : existing.cvssScore ?? item.cvssScore;

    const latestPub =
      Date.parse(item.publishedAt) > Date.parse(existing.publishedAt)
        ? item.publishedAt
        : existing.publishedAt;

    byKey.set(key, {
      ...existing,
      id: existing.cveIds[0] || item.cveIds[0] || existing.id,
      cveIds: mergedCves,
      title: preferNewValidation && item.title.length > 5 ? item.title : existing.title,
      summary: item.summary.length > existing.summary.length ? item.summary : existing.summary,
      source: preferNewValidation ? item.source : existing.source,
      sourceName: existing.sourceName.includes(item.sourceName)
        ? existing.sourceName
        : `${existing.sourceName}, ${item.sourceName}`,
      trustTier:
        TIER_RANK[item.trustTier] > TIER_RANK[existing.trustTier]
          ? item.trustTier
          : existing.trustTier,
      validationStatus: preferNewValidation
        ? item.validationStatus
        : existing.validationStatus,
      validated: existing.validated || item.validated,
      exploitedInWild: existing.exploitedInWild || item.exploitedInWild,
      ransomwareUse: existing.ransomwareUse || item.ransomwareUse || undefined,
      severity: preferNewSeverity ? item.severity : existing.severity,
      cvssScore: bestCvss,
      ecosystems: mergedEco,
      products: mergedProd,
      publishedAt: latestPub,
      url: existing.url || item.url,
      remediation: existing.remediation || item.remediation,
    });
  }

  return Array.from(byKey.values());
}

/**
 * Filtra e ordena itens do feed de ameaças conforme critérios de tempo, validação, severidade e ecossistema.
 */
export function filterThreatFeed(
  items: ThreatFeedItem[],
  filter: ThreatFeedFilter = {}
): ThreatFeedItem[] {
  const nowMs = (filter.now ?? new Date()).getTime();
  const excludeRejected = filter.excludeRejected ?? true;

  let filtered = items.filter((item) => {
    if (excludeRejected && item.validationStatus === "REJECTED") return false;
    if (filter.validatedOnly && !item.validated) return false;
    if (filter.exploitedOnly && !item.exploitedInWild) return false;

    if (typeof filter.sinceDays === "number" && filter.sinceDays > 0) {
      const pubMs = Date.parse(item.publishedAt);
      if (Number.isNaN(pubMs) || nowMs - pubMs > filter.sinceDays * 86_400_000) {
        return false;
      }
    }

    if (filter.minSeverity) {
      if (SEVERITY_RANK[item.severity] < SEVERITY_RANK[filter.minSeverity]) {
        return false;
      }
    }

    if (filter.sources && filter.sources.length > 0) {
      const matchedSource = filter.sources.some(
        (s) => item.source === s || item.sourceName.toLowerCase().includes(s)
      );
      if (!matchedSource) return false;
    }

    if (filter.trustTier && item.trustTier !== filter.trustTier) {
      return false;
    }

    if (filter.ecosystem) {
      const ecoQuery = filter.ecosystem.toLowerCase();
      const hasEco =
        item.ecosystems.some((e) => e.toLowerCase().includes(ecoQuery)) ||
        item.products.some((p) => p.toLowerCase().includes(ecoQuery)) ||
        item.title.toLowerCase().includes(ecoQuery);
      if (!hasEco) return false;
    }

    if (filter.query) {
      const q = filter.query.toLowerCase();
      const haystack = [
        item.id,
        ...item.cveIds,
        item.title,
        item.summary,
        ...item.ecosystems,
        ...item.products,
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(q)) return false;
    }

    return true;
  });

  const sortBy = filter.sortBy ?? "newest";
  filtered.sort((a, b) => {
    if (sortBy === "exploited") {
      if (a.exploitedInWild !== b.exploitedInWild) return a.exploitedInWild ? -1 : 1;
    } else if (sortBy === "severity") {
      if (SEVERITY_RANK[b.severity] !== SEVERITY_RANK[a.severity]) {
        return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      }
      if (a.exploitedInWild !== b.exploitedInWild) return a.exploitedInWild ? -1 : 1;
    }

    const timeDiff = Date.parse(b.publishedAt) - Date.parse(a.publishedAt);
    if (timeDiff !== 0) return timeDiff;
    return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  });

  if (typeof filter.limit === "number" && filter.limit > 0) {
    filtered = filtered.slice(0, filter.limit);
  }

  return filtered;
}

// ============================================================================
// CACHE LOCAL ASSINADO & SINCRONIZAÇÃO MULTI-FONTE
// ============================================================================

export function resolveThreatFeedPath(cacheDir?: string): string {
  if (cacheDir) return path.join(cacheDir, "threat-feed.json");
  if (process.env.CHIMERAGUARD_FEED_CACHE_PATH) {
    return path.resolve(process.env.CHIMERAGUARD_FEED_CACHE_PATH);
  }
  return path.resolve(process.cwd(), ".chimeraguard", "threat-feed.json");
}

export function loadThreatFeed(options?: {
  cacheDir?: string;
  ttlHours?: number;
  now?: Date;
}): LoadedThreatFeed {
  const feedPath = resolveThreatFeedPath(options?.cacheDir);
  const ttlHours = options?.ttlHours ?? 6;
  const now = options?.now ?? new Date();

  const computeStale = (updatedAt: string) => {
    const ts = Date.parse(updatedAt);
    if (Number.isNaN(ts)) return true;
    return now.getTime() - ts > ttlHours * 3600 * 1000;
  };

  try {
    if (fs.existsSync(feedPath)) {
      const parsed: unknown = JSON.parse(fs.readFileSync(feedPath, "utf-8"));
      if (!verifyThreatFeedIntegrity(parsed)) {
        return {
          cache: BUILTIN_FEED_SEED,
          source: "BUILTIN",
          feedPath,
          isStale: true,
          integrityValid: false,
          warning: "Arquivo threat-feed.json falhou na verificação SHA-256; usando seed segura.",
        };
      }
      return {
        cache: parsed,
        source: "CACHE",
        feedPath,
        isStale: computeStale(parsed.updatedAt),
        integrityValid: true,
      };
    }
  } catch (err) {
    return {
      cache: BUILTIN_FEED_SEED,
      source: "BUILTIN",
      feedPath,
      isStale: true,
      integrityValid: false,
      warning: `Falha ao ler ${feedPath}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  return {
    cache: BUILTIN_FEED_SEED,
    source: "BUILTIN",
    feedPath,
    isStale: true,
    integrityValid: true,
  };
}

function validateFeedUrl(rawUrl: string, allowInsecureLocalFeed: boolean): { ok: boolean; reason?: string } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "URL inválida" };
  }
  if (!allowInsecureLocalFeed) {
    if (parsed.protocol !== "https:") {
      return { ok: false, reason: "Apenas HTTPS é permitido para feeds externos" };
    }
    const host = parsed.hostname.toLowerCase();
    if (isPrivateOrMetadataIp(host) || host.endsWith(".local") || host.endsWith(".internal")) {
      return { ok: false, reason: `Host bloqueado por proteção SSRF: ${host}` };
    }
  }
  return { ok: true };
}

/**
 * Sincroniza o feed de vulnerabilidades recentes a partir de CISA KEV, GHSA, NVD 2.0 e CISA RSS.
 */
export async function syncThreatFeed(
  options?: ThreatFeedSyncOptions
): Promise<{
  success: boolean;
  feedPath: string;
  cache: ThreatFeedCache;
  warnings: string[];
}> {
  const fetchFn = options?.fetchImpl ?? fetch;
  const timeoutMs = options?.timeoutMs ?? 8000;
  const now = options?.now ?? new Date();
  const previous = loadThreatFeed({ cacheDir: options?.cacheDir, now });
  const requested = new Set<FeedSourceId>(
    options?.sources && options.sources.length > 0
      ? options.sources
      : ["cisa-kev", "ghsa", "nvd", "cisa-advisories"]
  );

  const headers = {
    "User-Agent": "ChimeraGuard-ThreatFeed/1.6",
    Accept: "application/json, application/xml, text/xml",
  };

  const warnings: string[] = [];
  const sourcesHealth: FeedSourceHealth[] = [];
  const rawItems: ThreatFeedItem[] = [];
  let anySuccess = false;

  const runFetcher = async (
    source: FeedSourceId,
    name: string,
    trustTier: SourceTrustTier,
    url: string,
    parser: (res: Response) => Promise<ThreatFeedItem[]>
  ) => {
    const t0 = Date.now();
    try {
      const res = await fetchFn(url, {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const parsed = await parser(res);
      const validatedCount = parsed.filter((i) => i.validated).length;
      rawItems.push(...parsed);
      anySuccess = true;
      sourcesHealth.push({
        source,
        name,
        trustTier,
        ok: true,
        itemsFetched: parsed.length,
        validatedCount,
        latencyMs: Date.now() - t0,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      warnings.push(`${name}: ${msg}`);
      sourcesHealth.push({
        source,
        name,
        trustTier,
        ok: false,
        itemsFetched: 0,
        validatedCount: 0,
        latencyMs: Date.now() - t0,
        error: msg,
      });
    }
  };

  const tasks: Array<Promise<void>> = [];

  if (requested.has("cisa-kev")) {
    tasks.push(
      runFetcher("cisa-kev", "CISA KEV", "TIER1_OFFICIAL", CISA_KEV_URL, async (res) =>
        parseCisaKevToFeedItems(await res.json())
      )
    );
  }

  if (requested.has("ghsa")) {
    tasks.push(
      runFetcher(
        "ghsa",
        "GitHub Security Advisories",
        "TIER1_OFFICIAL",
        GHSA_REVIEWED_URL,
        async (res) => parseGhsaToFeedItems(await res.json())
      )
    );
  }

  if (requested.has("nvd")) {
    const startDate = new Date(now.getTime() - 14 * 86_400_000).toISOString();
    const endDate = now.toISOString();
    const nvdUrl = `${NVD_API_BASE}?pubStartDate=${encodeURIComponent(startDate)}&pubEndDate=${encodeURIComponent(endDate)}&resultsPerPage=40`;
    tasks.push(
      runFetcher("nvd", "NIST NVD 2.0", "TIER1_OFFICIAL", nvdUrl, async (res) =>
        parseNvdToFeedItems(await res.json())
      )
    );
  }

  if (requested.has("cisa-advisories")) {
    tasks.push(
      runFetcher(
        "cisa-advisories",
        "CISA Advisories RSS",
        "TIER1_OFFICIAL",
        CISA_ADVISORIES_RSS_URL,
        async (res) =>
          parseRssOrAtomXml(
            await res.text(),
            "cisa-advisories",
            "CISA Advisories RSS",
            "TIER1_OFFICIAL"
          )
      )
    );
  }

  for (const rssUrl of options?.customRssUrls || []) {
    const check = validateFeedUrl(rssUrl, Boolean(options?.allowInsecureLocalFeed));
    if (!check.ok) {
      warnings.push(`Custom RSS ignorado (${rssUrl}): ${check.reason}`);
      sourcesHealth.push({
        source: "custom-rss",
        name: rssUrl,
        trustTier: "TIER3_COMMUNITY",
        ok: false,
        itemsFetched: 0,
        validatedCount: 0,
        latencyMs: 0,
        error: check.reason,
      });
      continue;
    }
    tasks.push(
      runFetcher("custom-rss", rssUrl, "TIER3_COMMUNITY", rssUrl, async (res) =>
        parseRssOrAtomXml(await res.text(), "custom-rss", rssUrl, "TIER3_COMMUNITY")
      )
    );
  }

  await Promise.all(tasks);

  if (!anySuccess) {
    return {
      success: false,
      feedPath: previous.feedPath,
      cache: previous.cache,
      warnings,
    };
  }

  const merged = mergeAndDeduplicateFeedItems(rawItems);
  const sorted = filterThreatFeed(merged, { excludeRejected: false, sortBy: "newest", now });

  const nextBody: Omit<ThreatFeedCache, "sha256"> = {
    schemaVersion: "1.0.0",
    updatedAt: now.toISOString(),
    sourcesHealth,
    items: sorted,
  };
  const nextCache: ThreatFeedCache = {
    ...nextBody,
    sha256: computeThreatFeedHash(nextBody),
  };

  const dir = path.dirname(previous.feedPath);
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${previous.feedPath}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(nextCache, null, 2), "utf-8");
  fs.renameSync(tmpPath, previous.feedPath);

  return {
    success: true,
    feedPath: previous.feedPath,
    cache: nextCache,
    warnings,
  };
}
