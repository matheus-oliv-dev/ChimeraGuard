import { createHash, randomBytes } from "node:crypto";
import { DEFAULT_OBSIDIAN_CONFIG, type ObsidianConfig } from "../config/obsidian-config.ts";
import { appendOcsfAuditEvent } from "./ocsf-audit-logger.ts";
import { normalizeTargetToHost, validateTargetScope } from "./scope-guard.ts";

export type LgpdLegalBasis =
  | "OWNER_CONSENT"
  | "CONTRACTUAL_PENTEST"
  | "LEGITIMATE_INTEREST_SELF_AUDIT";

export interface AuthorizationAttestation {
  attestationId: string;
  legalBasis: LgpdLegalBasis;
  authorizedTarget: string;
  operatorId?: string;
  nonDestructiveOnly: true;
  dataMinimizationEnabled: true;
  recordedAt: string;
  attestationSha256: string;
  ocsfEntryHash?: string;
}

export interface PiiScrubResult {
  sanitizedText: string;
  redactedCount: number;
  categoriesRedacted: string[];
}

const PII_PATTERNS: Array<{ category: string; regex: RegExp; replacement: string }> = [
  {
    category: "CPF",
    regex: /\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g,
    replacement: "[REDACTED_CPF]",
  },
  {
    category: "CPF_UNFORMATTED",
    regex: /(?<=\bcpf\s*[:=]\s*)\d{11}\b/gi,
    replacement: "[REDACTED_CPF]",
  },
  {
    category: "CNPJ",
    regex: /\b\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}\b/g,
    replacement: "[REDACTED_CNPJ]",
  },
  {
    category: "EMAIL",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: "[REDACTED_EMAIL]",
  },
  {
    category: "PHONE",
    regex: /(?:\+55\s?)?\(?\d{2}\)?\s?(?:9\d{4}|\d{4})-\d{4}\b/g,
    replacement: "[REDACTED_PHONE]",
  },
  {
    category: "CREDIT_CARD",
    regex: /\b(?:\d{4}[-\s]?){3}\d{4}\b/g,
    replacement: "[REDACTED_CARD]",
  },
  {
    category: "BEARER_TOKEN",
    regex: /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/g,
    replacement: "[REDACTED_TOKEN]",
  },
  {
    category: "JWT_TOKEN",
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g,
    replacement: "[REDACTED_TOKEN]",
  },
  {
    category: "SESSION_COOKIE",
    regex: /\b(?:sessionid|connect\.sid|JSESSIONID|PHPSESSID)=[^;\s]+/gi,
    replacement: "[REDACTED_SESSION]",
  },
];

/**
 * Scrubs personal data (CPF, CNPJ, emails, phones, cards, tokens, session cookies)
 * before any evidence or traffic is persisted (LGPD Art. 6 III Data Minimization).
 */
export function scrubPiiFromText(input: string): PiiScrubResult {
  if (!input || typeof input !== "string") {
    return { sanitizedText: "", redactedCount: 0, categoriesRedacted: [] };
  }

  let sanitizedText = input;
  let redactedCount = 0;
  const categories = new Set<string>();

  for (const rule of PII_PATTERNS) {
    const matches = sanitizedText.match(rule.regex);
    if (matches && matches.length > 0) {
      redactedCount += matches.length;
      categories.add(rule.category);
      sanitizedText = sanitizedText.replace(rule.regex, rule.replacement);
    }
  }

  return {
    sanitizedText,
    redactedCount,
    categoriesRedacted: Array.from(categories),
  };
}

/**
 * Returns true if the target resolves to a local loopback development host.
 */
export function isLocalDevTarget(target: string): boolean {
  const host = normalizeTargetToHost(target);
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

/**
 * Validates ScopeGuard and explicit legal authorization before any Red Team probe executes.
 * Records a tamper-evident OCSF attestation event for compliance traceability.
 */
export function assertAuthorizedRedProbe(
  target: string,
  options?: {
    config?: ObsidianConfig;
    legalBasis?: LgpdLegalBasis;
    authorizedConfirmed?: boolean;
    operatorId?: string;
    baseDir?: string;
    enableAuditLog?: boolean;
  }
): AuthorizationAttestation {
  const config = options?.config ?? DEFAULT_OBSIDIAN_CONFIG;
  const scope = validateTargetScope(target, config);
  if (!scope.allowed) {
    throw new Error(`[SCOPE_BLOCKED] ${scope.reason ?? "Alvo bloqueado pelo ScopeGuard."}`);
  }

  const localTarget = isLocalDevTarget(target);
  const confirmed =
    options?.authorizedConfirmed === true ||
    (localTarget && options?.authorizedConfirmed !== false);

  if (!confirmed) {
    throw new Error(
      "[AUTHORIZATION_REQUIRED] Sondagem ativa Red Team requer confirmação explícita de autorização (LGPD Lei 13.709/2018 & Lei 12.737/2012)."
    );
  }

  const legalBasis: LgpdLegalBasis =
    options?.legalBasis ?? (localTarget ? "LEGITIMATE_INTEREST_SELF_AUDIT" : "OWNER_CONSENT");
  const recordedAt = new Date().toISOString();
  const attestationId = `att-${Date.now().toString(36)}-${randomBytes(3).toString("hex")}`;

  const canonical = JSON.stringify({
    attestationId,
    legalBasis,
    authorizedTarget: target,
    operatorId: options?.operatorId ?? "local-operator",
    nonDestructiveOnly: true,
    dataMinimizationEnabled: true,
    recordedAt,
  });
  const attestationSha256 = createHash("sha256").update(canonical, "utf8").digest("hex");

  let ocsfEntryHash: string | undefined;
  if (options?.enableAuditLog !== false) {
    try {
      const ev = appendOcsfAuditEvent(
        {
          activity_id: 1,
          activity_name: "Authorized Red Probe Attestation",
          class_uid: 6003,
          class_name: "API Activity",
          severity_id: 1,
          status_id: 1,
          message: `Autorização registrada (${legalBasis}) para sondagem não-destrutiva em ${target}`,
          actor: {
            app_name: "chimeraguard-lgpd-guard",
            ...(options?.operatorId ? { user: { name: options.operatorId } } : {}),
          },
          resources: [{ name: target, type: "AuthorizedTarget", uid: attestationId }],
          metadata: {
            attestationId,
            attestationSha256,
            legalBasis,
            nonDestructiveOnly: true,
          },
        },
        { baseDir: options?.baseDir }
      );
      ocsfEntryHash = ev.entry_hash;
    } catch {
      // Non-fatal audit log failure
    }
  }

  return {
    attestationId,
    legalBasis,
    authorizedTarget: target,
    ...(options?.operatorId ? { operatorId: options.operatorId } : {}),
    nonDestructiveOnly: true,
    dataMinimizationEnabled: true,
    recordedAt,
    attestationSha256,
    ...(ocsfEntryHash ? { ocsfEntryHash } : {}),
  };
}
