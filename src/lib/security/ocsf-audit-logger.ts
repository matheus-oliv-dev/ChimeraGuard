import { createHash, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export type OcsfSeverityId = 1 | 2 | 3 | 4 | 5;
export type OcsfStatusId = 1 | 2 | 99;

export interface OcsfEventInput {
  activity_id: number;
  activity_name: string;
  class_uid: number;
  class_name: string;
  category_uid?: number;
  category_name?: string;
  severity_id: OcsfSeverityId;
  severity?: string;
  status_id: OcsfStatusId;
  status?: string;
  message: string;
  actor?: {
    app_name?: string;
    process?: { name: string; pid?: number };
    user?: { name?: string };
  };
  resources?: Array<{ name: string; type: string; uid?: string }>;
  findings?: Array<{ title: string; severity: string; uid?: string }>;
  metadata?: Record<string, unknown>;
}

export interface OcsfEvent extends OcsfEventInput {
  time: number;
  time_dt: string;
  category_uid: number;
  category_name: string;
  metadata: {
    version: string;
    product: {
      name: string;
      vendor_name: string;
      version: string;
    };
    [key: string]: unknown;
  };
  prev_hash: string;
  entry_hash: string;
}

export interface AuditChainVerificationResult {
  valid: boolean;
  logPath: string;
  totalEntries: number;
  brokenAtLine?: number;
  reason?: string;
  lastHash: string;
}

const GENESIS_HASH = "0".repeat(64);
const DEFAULT_LOG_REL = path.join(".chimeraguard", "audit-log.jsonl");

const SEVERITY_NAMES: Record<OcsfSeverityId, string> = {
  1: "Informational",
  2: "Low",
  3: "Medium",
  4: "High",
  5: "Critical",
};

const STATUS_NAMES: Record<OcsfStatusId, string> = {
  1: "Success",
  2: "Failure",
  99: "Other",
};

export function resolveAuditLogPath(baseDir = process.cwd()): string {
  return path.resolve(baseDir, DEFAULT_LOG_REL);
}

function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`).join(",")}}`;
}

function computeEntryHash(eventWithoutEntryHash: Omit<OcsfEvent, "entry_hash">): string {
  const payload = canonicalStringify(eventWithoutEntryHash);
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

function safeHashEquals(a: string, b: string): boolean {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== 64 || b.length !== 64) return false;
  try {
    const bufA = Buffer.from(a, "hex");
    const bufB = Buffer.from(b, "hex");
    if (bufA.length !== 32 || bufB.length !== 32) return false;
    return timingSafeEqual(bufA, bufB);
  } catch {
    return false;
  }
}

function readLastEntryHash(logPath: string): string {
  if (!fs.existsSync(logPath)) return GENESIS_HASH;
  const raw = fs.readFileSync(logPath, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length === 0) return GENESIS_HASH;
  try {
    const last = JSON.parse(lines[lines.length - 1]) as Partial<OcsfEvent>;
    if (typeof last.entry_hash === "string" && /^[a-f0-9]{64}$/i.test(last.entry_hash)) {
      return last.entry_hash.toLowerCase();
    }
  } catch {
    // Corrupted tail still chains deterministically from genesis marker if unparseable
  }
  return GENESIS_HASH;
}

export function appendOcsfAuditEvent(
  input: OcsfEventInput,
  options?: { baseDir?: string; logPath?: string; productVersion?: string }
): OcsfEvent {
  const logPath = options?.logPath ? path.resolve(options.logPath) : resolveAuditLogPath(options?.baseDir);
  fs.mkdirSync(path.dirname(logPath), { recursive: true });

  const now = Date.now();
  const prev_hash = readLastEntryHash(logPath);
  const productVersion = options?.productVersion ?? "2.0.0";

  const eventCore: Omit<OcsfEvent, "entry_hash"> = {
    time: now,
    time_dt: new Date(now).toISOString(),
    activity_id: input.activity_id,
    activity_name: input.activity_name,
    class_uid: input.class_uid,
    class_name: input.class_name,
    category_uid: input.category_uid ?? 6,
    category_name: input.category_name ?? "Application Activity",
    severity_id: input.severity_id,
    severity: input.severity ?? SEVERITY_NAMES[input.severity_id],
    status_id: input.status_id,
    status: input.status ?? STATUS_NAMES[input.status_id],
    message: input.message,
    ...(input.actor ? { actor: input.actor } : {}),
    ...(input.resources ? { resources: input.resources } : {}),
    ...(input.findings ? { findings: input.findings } : {}),
    metadata: {
      ...(input.metadata ?? {}),
      version: "1.3.0",
      product: {
        name: "ChimeraGuard",
        vendor_name: "ChimeraGuard",
        version: productVersion,
      },
    },
    prev_hash,
  };

  const entry_hash = computeEntryHash(eventCore);
  const fullEvent: OcsfEvent = {
    ...eventCore,
    entry_hash,
  };

  fs.appendFileSync(logPath, `${JSON.stringify(fullEvent)}\n`, "utf8");
  return fullEvent;
}

export function readOcsfAuditEvents(options?: {
  baseDir?: string;
  logPath?: string;
  limit?: number;
  classUid?: number;
  minSeverityId?: OcsfSeverityId;
}): OcsfEvent[] {
  const logPath = options?.logPath ? path.resolve(options.logPath) : resolveAuditLogPath(options?.baseDir);
  if (!fs.existsSync(logPath)) return [];

  const raw = fs.readFileSync(logPath, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const events: OcsfEvent[] = [];

  for (const line of lines) {
    try {
      const parsed = JSON.parse(line) as OcsfEvent;
      if (options?.classUid !== undefined && parsed.class_uid !== options.classUid) continue;
      if (options?.minSeverityId !== undefined && parsed.severity_id < options.minSeverityId) continue;
      events.push(parsed);
    } catch {
      // Skip malformed line when reading; verifyAuditLogChain will flag it
    }
  }

  if (options?.limit !== undefined && options.limit > 0 && events.length > options.limit) {
    return events.slice(events.length - options.limit);
  }
  return events;
}

export function verifyAuditLogChain(options?: {
  baseDir?: string;
  logPath?: string;
}): AuditChainVerificationResult {
  const logPath = options?.logPath ? path.resolve(options.logPath) : resolveAuditLogPath(options?.baseDir);
  if (!fs.existsSync(logPath)) {
    return {
      valid: true,
      logPath,
      totalEntries: 0,
      lastHash: GENESIS_HASH,
    };
  }

  const raw = fs.readFileSync(logPath, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);

  let expectedPrevHash = GENESIS_HASH;
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    let parsed: OcsfEvent;
    try {
      parsed = JSON.parse(lines[i]) as OcsfEvent;
    } catch {
      return {
        valid: false,
        logPath,
        totalEntries: lines.length,
        brokenAtLine: lineNum,
        reason: `Malformed JSON at line ${lineNum}`,
        lastHash: expectedPrevHash,
      };
    }

    if (!safeHashEquals(parsed.prev_hash ?? "", expectedPrevHash)) {
      return {
        valid: false,
        logPath,
        totalEntries: lines.length,
        brokenAtLine: lineNum,
        reason: `prev_hash mismatch at line ${lineNum}`,
        lastHash: expectedPrevHash,
      };
    }

    const { entry_hash, ...core } = parsed;
    const recomputed = computeEntryHash(core);
    if (!safeHashEquals(entry_hash ?? "", recomputed)) {
      return {
        valid: false,
        logPath,
        totalEntries: lines.length,
        brokenAtLine: lineNum,
        reason: `entry_hash tampered or corrupted at line ${lineNum}`,
        lastHash: expectedPrevHash,
      };
    }

    expectedPrevHash = entry_hash.toLowerCase();
  }

  return {
    valid: true,
    logPath,
    totalEntries: lines.length,
    lastHash: expectedPrevHash,
  };
}
