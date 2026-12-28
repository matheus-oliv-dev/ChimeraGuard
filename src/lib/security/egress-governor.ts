import { createHash, randomUUID } from "node:crypto";
import { DEFAULT_OBSIDIAN_CONFIG, type ObsidianConfig } from "../config/obsidian-config.ts";
import { isPrivateOrMetadataIp } from "./cloud-guard.ts";
import { scrubPiiFromText } from "./lgpd-compliance-guard.ts";
import { validateTargetScope } from "./scope-guard.ts";

export interface EgressPolicy {
  maxRequestsPerHostPerMin: number;
  minDelayMs: number;
  jitterMs: number;
  maxRetriesOnThrottle: number;
  baseBackoffMs: number;
  maxTotalRequests: number;
  blockPrivateMetadata: boolean;
  allowLocalhost?: boolean;
}

export const DEFAULT_EGRESS_POLICY: EgressPolicy = {
  maxRequestsPerHostPerMin: 30,
  minDelayMs: 50,
  jitterMs: 25,
  maxRetriesOnThrottle: 2,
  baseBackoffMs: 200,
  maxTotalRequests: 100,
  blockPrivateMetadata: true,
  allowLocalhost: false,
};

export interface RecordedHttpTransaction {
  id: string;
  timestamp: string;
  method: string;
  url: string;
  host: string;
  status: number;
  durationMs: number;
  requestHeaders: Record<string, string>;
  responseHeaders: Record<string, string>;
  bodyPreview: string;
  evidenceSha256: string;
  throttledRetries: number;
  taskId?: string;
  stepId?: string;
}

export interface EgressGovernorStats {
  totalRequests: number;
  blockedRequests: number;
  throttledRetries: number;
  hostsTouched: string[];
  budgetRemaining: number;
}

const SENSITIVE_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
]);

const SENSITIVE_QUERY_PARAM_RE = /token|key|secret|password|passwd|auth|apikey|jwt/i;

function defaultSleep(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isLoopbackHost(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return clean === "localhost" || clean === "127.0.0.1" || clean === "::1";
}

function parseRetryAfterMs(retryAfterHeader: string | null, fallbackMs: number): number {
  if (!retryAfterHeader) return fallbackMs;
  const seconds = Number(retryAfterHeader.trim());
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(2000, Math.round(seconds * 1000));
  }
  const dateMs = Date.parse(retryAfterHeader);
  if (Number.isFinite(dateMs)) {
    return Math.min(2000, Math.max(0, dateMs - Date.now()));
  }
  return fallbackMs;
}

/**
 * Redacts sensitive HTTP headers (auth tokens, cookies, API keys) before persistence.
 */
export function redactSensitiveHeaders(
  headers: HeadersInit | Headers | undefined
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;

  const setEntry = (rawKey: string, rawVal: string) => {
    const key = rawKey.trim().toLowerCase();
    if (!key) return;
    out[key] = SENSITIVE_HEADER_NAMES.has(key) ? "[REDACTED]" : String(rawVal);
  };

  if (typeof (headers as Headers).forEach === "function") {
    (headers as Headers).forEach((val, key) => setEntry(key, val));
    return out;
  }

  if (Array.isArray(headers)) {
    for (const pair of headers) {
      if (Array.isArray(pair) && pair.length >= 2) {
        setEntry(String(pair[0]), String(pair[1]));
      }
    }
    return out;
  }

  for (const [k, v] of Object.entries(headers as Record<string, string>)) {
    if (v !== undefined) setEntry(k, String(v));
  }
  return out;
}

/**
 * Redacts sensitive query parameter values in URLs before logging or hashing.
 */
export function redactSensitiveUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_QUERY_PARAM_RE.test(key)) {
        parsed.searchParams.set(key, "[REDACTED]");
      }
    }
    return parsed.toString();
  } catch {
    return rawUrl;
  }
}

/**
 * Deterministic Egress Noise Governor & Sanitized HTTP Evidence Recorder.
 * Enforces ScopeGuard, SSRF/metadata protection, per-host pacing, retry backoff,
 * and SHA-256 evidence hashing without external dependencies.
 */
export class EgressGovernor {
  private readonly policy: EgressPolicy;
  private readonly config: ObsidianConfig;
  private readonly fetchImpl: typeof fetch;
  private readonly sleepImpl: (ms: number) => Promise<void>;
  private readonly maxRecords: number;

  private totalRequests = 0;
  private blockedRequests = 0;
  private throttledRetries = 0;
  private readonly hostTimestamps = new Map<string, number[]>();
  private readonly hostLastRequestAt = new Map<string, number>();
  private readonly trafficLog: RecordedHttpTransaction[] = [];

  constructor(options?: {
    policy?: Partial<EgressPolicy>;
    config?: ObsidianConfig;
    fetchImpl?: typeof fetch;
    sleepImpl?: (ms: number) => Promise<void>;
    maxRecords?: number;
  }) {
    this.policy = { ...DEFAULT_EGRESS_POLICY, ...(options?.policy ?? {}) };
    this.config = options?.config ?? DEFAULT_OBSIDIAN_CONFIG;
    this.fetchImpl = options?.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.sleepImpl = options?.sleepImpl ?? defaultSleep;
    this.maxRecords = options?.maxRecords ?? 250;
  }

  public async fetch(
    input: string | URL,
    init?: RequestInit,
    meta?: { taskId?: string; stepId?: string }
  ): Promise<Response> {
    const rawUrl = typeof input === "string" ? input : input.toString();
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      this.blockedRequests++;
      throw new Error(`[INVALID_TARGET] URL inválida: ${rawUrl}`);
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      this.blockedRequests++;
      throw new Error(`[INVALID_TARGET] Protocolo não permitido: ${parsed.protocol}`);
    }

    const urlStr = parsed.toString();
    const host = parsed.hostname.toLowerCase();

    // 1. ScopeGuard validation before any outbound request
    const scope = validateTargetScope(urlStr, this.config);
    if (!scope.allowed) {
      this.blockedRequests++;
      throw new Error(`[SCOPE_BLOCKED] ${scope.reason ?? "Alvo bloqueado pelo ScopeGuard."}`);
    }

    // 2. SSRF / Private & Cloud Metadata IP protection
    if (this.policy.blockPrivateMetadata) {
      const loopback = isLoopbackHost(host);
      if (loopback && !this.policy.allowLocalhost) {
        this.blockedRequests++;
        throw new Error(`[SSRF_BLOCKED] Host loopback '${host}' bloqueado pela política de egresso.`);
      }
      if (!loopback && isPrivateOrMetadataIp(host)) {
        this.blockedRequests++;
        throw new Error(`[SSRF_BLOCKED] IP privado ou de metadados bloqueado: '${host}'.`);
      }
    }

    // 3. Total egress budget guard
    if (this.totalRequests >= this.policy.maxTotalRequests) {
      this.blockedRequests++;
      throw new Error(
        `[EGRESS_BUDGET_EXCEEDED] Limite total de ${this.policy.maxTotalRequests} requisições atingido.`
      );
    }

    // 4. Per-host sliding window & minimum pacing + deterministic bounded jitter
    await this.enforceHostPacing(host);

    const method = (init?.method ?? "GET").toUpperCase();
    const redactedReqHeaders = redactSensitiveHeaders(init?.headers);
    const redactedUrl = redactSensitiveUrl(urlStr);

    const startedAt = Date.now();
    let attempt = 0;
    let retriesForCall = 0;
    let response!: Response;

    while (true) {
      this.totalRequests++;
      this.recordHostTimestamp(host);
      response = await this.fetchImpl(urlStr, init);

      if (
        (response.status === 429 || response.status === 503) &&
        attempt < this.policy.maxRetriesOnThrottle &&
        this.totalRequests < this.policy.maxTotalRequests
      ) {
        const retryHeader = response.headers?.get?.("retry-after") ?? null;
        const expBackoff = Math.min(2000, this.policy.baseBackoffMs * Math.pow(2, attempt));
        const waitMs = parseRetryAfterMs(retryHeader, expBackoff);
        attempt++;
        retriesForCall++;
        this.throttledRetries++;
        await this.sleepImpl(waitMs);
        continue;
      }
      break;
    }

    const durationMs = Math.max(0, Date.now() - startedAt);
    const redactedResHeaders = redactSensitiveHeaders(response.headers);

    let bodyPreview = "";
    try {
      if (typeof response.clone === "function") {
        const cloned = response.clone();
        const text = await cloned.text();
        bodyPreview = scrubPiiFromText(text.slice(0, 512)).sanitizedText;
      }
    } catch {
      bodyPreview = "";
    }

    const evidencePayload = JSON.stringify({
      method,
      url: redactedUrl,
      status: response.status,
      responseHeaders: redactedResHeaders,
      bodyPreview,
    });
    const evidenceSha256 = createHash("sha256").update(evidencePayload, "utf8").digest("hex");

    const record: RecordedHttpTransaction = {
      id: `tx-${randomUUID().slice(0, 8)}`,
      timestamp: new Date().toISOString(),
      method,
      url: redactedUrl,
      host,
      status: response.status,
      durationMs,
      requestHeaders: redactedReqHeaders,
      responseHeaders: redactedResHeaders,
      bodyPreview,
      evidenceSha256,
      throttledRetries: retriesForCall,
      ...(meta?.taskId ? { taskId: meta.taskId } : {}),
      ...(meta?.stepId ? { stepId: meta.stepId } : {}),
    };

    this.trafficLog.push(record);
    if (this.trafficLog.length > this.maxRecords) {
      this.trafficLog.shift();
    }

    return response;
  }

  private async enforceHostPacing(host: string): Promise<void> {
    const now = Date.now();
    const recent = (this.hostTimestamps.get(host) ?? []).filter((t) => now - t < 60_000);
    this.hostTimestamps.set(host, recent);

    if (recent.length >= this.policy.maxRequestsPerHostPerMin) {
      const oldest = recent[0];
      const waitWindowMs = Math.max(50, Math.min(2000, 60_000 - (now - oldest)));
      await this.sleepImpl(waitWindowMs);
    }

    const lastAt = this.hostLastRequestAt.get(host);
    const jitter =
      this.policy.jitterMs > 0 ? this.totalRequests % (this.policy.jitterMs + 1) : 0;
    const minSpacing = this.policy.minDelayMs + jitter;

    if (lastAt !== undefined) {
      const elapsed = Date.now() - lastAt;
      if (elapsed < minSpacing) {
        await this.sleepImpl(minSpacing - elapsed);
      }
    } else if (minSpacing > 0 && this.totalRequests > 0) {
      await this.sleepImpl(minSpacing);
    }
  }

  private recordHostTimestamp(host: string): void {
    const now = Date.now();
    const recent = (this.hostTimestamps.get(host) ?? []).filter((t) => now - t < 60_000);
    recent.push(now);
    this.hostTimestamps.set(host, recent);
    this.hostLastRequestAt.set(host, now);
  }

  public getTrafficLog(): RecordedHttpTransaction[] {
    return [...this.trafficLog];
  }

  public getStats(): EgressGovernorStats {
    return {
      totalRequests: this.totalRequests,
      blockedRequests: this.blockedRequests,
      throttledRetries: this.throttledRetries,
      hostsTouched: Array.from(this.hostTimestamps.keys()),
      budgetRemaining: Math.max(0, this.policy.maxTotalRequests - this.totalRequests),
    };
  }
}
