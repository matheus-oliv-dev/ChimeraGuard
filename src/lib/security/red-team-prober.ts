import { createHash, randomBytes } from "node:crypto";
import { DEFAULT_OBSIDIAN_CONFIG, type ObsidianConfig } from "../config/obsidian-config.ts";
import { EgressGovernor } from "./egress-governor.ts";
import {
  assertAuthorizedRedProbe,
  isLocalDevTarget,
  scrubPiiFromText,
  type AuthorizationAttestation,
  type LgpdLegalBasis,
} from "./lgpd-compliance-guard.ts";

export type RedProbeId = "api-probe" | "web-probe" | "rate-probe";
export type PurpleVerdict = "BLOCKED" | "EXPOSED" | "INCONCLUSIVE";

export interface RedProbeFinding {
  id: string;
  probeId: RedProbeId;
  vector: string;
  mitreTechnique: string;
  owaspRef: string;
  cwe: string;
  lgpdArticle: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  purpleVerdict: PurpleVerdict;
  title: string;
  evidence: string;
  remediation: string;
  evidenceSha256: string;
}

export interface RedProbeReport {
  probeId: RedProbeId;
  targetUrl: string;
  attestation: AuthorizationAttestation;
  totalVectorsTested: number;
  blockedCount: number;
  exposedCount: number;
  blueDefenseRatePercent: number;
  piiRedactionsCount: number;
  findings: RedProbeFinding[];
  durationMs: number;
}

export interface RedProbeOptions {
  config?: ObsidianConfig;
  legalBasis?: LgpdLegalBasis;
  authorizedConfirmed?: boolean;
  operatorId?: string;
  baseDir?: string;
  enableAuditLog?: boolean;
  allowLocalhost?: boolean;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
  authTokenA?: string;
  authTokenB?: string;
  testParam?: string;
  burstCount?: number;
}

function makeFinding(
  probeId: RedProbeId,
  vector: string,
  targetUrl: string,
  rawEvidence: string,
  fields: Omit<RedProbeFinding, "id" | "probeId" | "vector" | "evidence" | "evidenceSha256">
): { finding: RedProbeFinding; piiCount: number } {
  const scrubbed = scrubPiiFromText(rawEvidence);
  const id = `red-${createHash("sha256")
    .update(`${probeId}|${vector}|${targetUrl.toLowerCase()}`, "utf8")
    .digest("hex")
    .slice(0, 12)}`;
  const evidenceSha256 = createHash("sha256")
    .update(`${id}|${fields.purpleVerdict}|${scrubbed.sanitizedText}`, "utf8")
    .digest("hex");

  return {
    finding: {
      id,
      probeId,
      vector,
      ...fields,
      evidence: scrubbed.sanitizedText,
      evidenceSha256,
    },
    piiCount: scrubbed.redactedCount,
  };
}

function finalizeProbeReport(
  probeId: RedProbeId,
  targetUrl: string,
  attestation: AuthorizationAttestation,
  items: Array<{ finding: RedProbeFinding; piiCount: number }>,
  startMs: number
): RedProbeReport {
  const findings = items.map((i) => i.finding);
  const piiRedactionsCount = items.reduce((acc, i) => acc + i.piiCount, 0);
  const blockedCount = findings.filter((f) => f.purpleVerdict === "BLOCKED").length;
  const exposedCount = findings.filter((f) => f.purpleVerdict === "EXPOSED").length;
  const totalVectorsTested = findings.length;
  const blueDefenseRatePercent =
    totalVectorsTested === 0 ? 100 : Math.round((blockedCount / totalVectorsTested) * 100);

  return {
    probeId,
    targetUrl,
    attestation,
    totalVectorsTested,
    blockedCount,
    exposedCount,
    blueDefenseRatePercent,
    piiRedactionsCount,
    findings,
    durationMs: Math.max(0, Date.now() - startMs),
  };
}

function createProbeGovernor(
  targetUrl: string,
  maxTotalRequests: number,
  options?: RedProbeOptions,
  egressOverrides?: { minDelayMs?: number; jitterMs?: number; maxRetriesOnThrottle?: number }
): EgressGovernor {
  return new EgressGovernor({
    config: options?.config ?? DEFAULT_OBSIDIAN_CONFIG,
    policy: {
      allowLocalhost: options?.allowLocalhost ?? isLocalDevTarget(targetUrl),
      maxTotalRequests,
      minDelayMs: egressOverrides?.minDelayMs ?? 15,
      jitterMs: egressOverrides?.jitterMs ?? 10,
      maxRetriesOnThrottle: egressOverrides?.maxRetriesOnThrottle ?? 0,
    },
    fetchImpl: options?.fetchImpl,
    sleepImpl: options?.sleepImpl,
  });
}

async function safeReadText(res: Response): Promise<string> {
  try {
    return await res.text();
  } catch {
    return "";
  }
}

/**
 * Red Team API Boundary Prober (OWASP API Top 10, strictly non-destructive).
 * Tests CORS reflection, JWT alg:none acceptance, optional BOLA differential, and schema/introspection exposure.
 */
export async function runApiBoundaryProbe(
  targetUrl: string,
  options?: RedProbeOptions
): Promise<RedProbeReport> {
  const startMs = Date.now();
  const attestation = assertAuthorizedRedProbe(targetUrl, options);
  const governor = createProbeGovernor(targetUrl, 15, options);
  const items: Array<{ finding: RedProbeFinding; piiCount: number }> = [];

  // 1. CORS Origin Reflection
  const canaryOrigin = "https://canary-origin.chimeraguard.invalid";
  try {
    const corsRes = await governor.fetch(targetUrl, {
      method: "GET",
      headers: { Origin: canaryOrigin },
    });
    const acao = corsRes.headers.get("access-control-allow-origin") || "";
    const acac = (corsRes.headers.get("access-control-allow-credentials") || "").toLowerCase();
    const exposed =
      (acao === canaryOrigin || acao === "*") && acac === "true";

    items.push(
      makeFinding(
        "api-probe",
        "CORS_ORIGIN_REFLECTION",
        targetUrl,
        `HTTP ${corsRes.status} | ACAO=${acao || "(none)"} | ACAC=${acac || "(none)"}`,
        {
          mitreTechnique: "T1539",
          owaspRef: "API8:2023",
          cwe: "CWE-942",
          lgpdArticle: "LGPD Art. 46",
          severity: exposed ? "HIGH" : "INFO",
          purpleVerdict: exposed ? "EXPOSED" : "BLOCKED",
          title: exposed
            ? "Reflexão permissiva de Origin CORS com credenciais habilitadas"
            : "CORS protegido contra reflexão arbitrária de Origin",
          remediation:
            "Restringir Access-Control-Allow-Origin a uma allowlist explícita e evitar wildcard com credentials=true.",
        }
      )
    );
  } catch (err) {
    items.push(
      makeFinding(
        "api-probe",
        "CORS_ORIGIN_REFLECTION",
        targetUrl,
        `Erro de sondagem CORS: ${err instanceof Error ? err.message : String(err)}`,
        {
          mitreTechnique: "T1539",
          owaspRef: "API8:2023",
          cwe: "CWE-942",
          lgpdArticle: "LGPD Art. 46",
          severity: "INFO",
          purpleVerdict: "INCONCLUSIVE",
          title: "Sondagem CORS inconclusiva",
          remediation: "Verificar conectividade e cabeçalhos CORS do endpoint.",
        }
      )
    );
  }

  // 2. JWT alg:none acceptance
  try {
    const baselineRes = await governor.fetch(targetUrl, { method: "GET" });
    const fakeHeader = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    const fakePayload = Buffer.from(
      JSON.stringify({ sub: "chimeraguard-canary", role: "user", iat: 1700000000 })
    ).toString("base64url");
    const unsignedJwt = `${fakeHeader}.${fakePayload}.`;

    const jwtRes = await governor.fetch(targetUrl, {
      method: "GET",
      headers: { Authorization: `Bearer ${unsignedJwt}` },
    });

    const baselineProtected = baselineRes.status === 401 || baselineRes.status === 403;
    const exposed = baselineProtected && jwtRes.status >= 200 && jwtRes.status < 300;

    items.push(
      makeFinding(
        "api-probe",
        "JWT_ALG_NONE_ACCEPTANCE",
        targetUrl,
        `Baseline HTTP ${baselineRes.status} | alg:none HTTP ${jwtRes.status}`,
        {
          mitreTechnique: "T1078",
          owaspRef: "API2:2023",
          cwe: "CWE-347",
          lgpdArticle: "LGPD Art. 46",
          severity: exposed ? "CRITICAL" : "INFO",
          purpleVerdict: exposed ? "EXPOSED" : "BLOCKED",
          title: exposed
            ? "Endpoint aceitou token JWT forjado com algoritmo 'none'"
            : "Endpoint rejeitou token JWT com algoritmo 'none'",
          remediation:
            "Exigir algoritmo explícito (HS256/RS256/EdDSA) na verificação JWT e rejeitar tokens sem assinatura.",
        }
      )
    );
  } catch (err) {
    items.push(
      makeFinding(
        "api-probe",
        "JWT_ALG_NONE_ACCEPTANCE",
        targetUrl,
        `Erro na sondagem JWT alg:none: ${err instanceof Error ? err.message : String(err)}`,
        {
          mitreTechnique: "T1078",
          owaspRef: "API2:2023",
          cwe: "CWE-347",
          lgpdArticle: "LGPD Art. 46",
          severity: "INFO",
          purpleVerdict: "INCONCLUSIVE",
          title: "Sondagem JWT alg:none inconclusiva",
          remediation: "Validar manualmente a política de assinatura JWT.",
        }
      )
    );
  }

  // 3. Optional BOLA / IDOR Differential Check
  if (options?.authTokenA && options?.authTokenB) {
    try {
      const resA = await governor.fetch(targetUrl, {
        method: "GET",
        headers: { Authorization: `Bearer ${options.authTokenA}` },
      });
      const bodyA = await safeReadText(resA);
      const hashA = createHash("sha256").update(bodyA, "utf8").digest("hex");

      const resB = await governor.fetch(targetUrl, {
        method: "GET",
        headers: { Authorization: `Bearer ${options.authTokenB}` },
      });
      const bodyB = await safeReadText(resB);
      const hashB = createHash("sha256").update(bodyB, "utf8").digest("hex");

      const exposed = resA.status === 200 && resB.status === 200 && bodyA.length > 0 && hashA === hashB;
      const blocked = resB.status === 401 || resB.status === 403 || resB.status === 404;

      items.push(
        makeFinding(
          "api-probe",
          "BOLA_DIFFERENTIAL_CHECK",
          targetUrl,
          `TokenA HTTP ${resA.status} (sha256:${hashA.slice(0, 12)}) | TokenB HTTP ${resB.status} (sha256:${hashB.slice(0, 12)})`,
          {
            mitreTechnique: "T1078",
            owaspRef: "API1:2023",
            cwe: "CWE-639",
            lgpdArticle: "LGPD Art. 46 & Art. 6º III",
            severity: exposed ? "HIGH" : "INFO",
            purpleVerdict: exposed ? "EXPOSED" : blocked ? "BLOCKED" : "INCONCLUSIVE",
            title: exposed
              ? "Possível BOLA/IDOR: Token B acessou o mesmo recurso do Token A"
              : "Isolamento de autorização entre Token A e Token B validado",
            remediation:
              "Validar propriedade/tenant do objeto em toda rota autenticada antes de retornar dados.",
          }
        )
      );
    } catch (err) {
      items.push(
        makeFinding(
          "api-probe",
          "BOLA_DIFFERENTIAL_CHECK",
          targetUrl,
          `Erro na sondagem BOLA: ${err instanceof Error ? err.message : String(err)}`,
          {
            mitreTechnique: "T1078",
            owaspRef: "API1:2023",
            cwe: "CWE-639",
            lgpdArticle: "LGPD Art. 46 & Art. 6º III",
            severity: "INFO",
            purpleVerdict: "INCONCLUSIVE",
            title: "Sondagem BOLA inconclusiva",
            remediation: "Verificar tokens de teste configurados para o check diferencial.",
          }
        )
      );
    }
  }

  // 4. API Schema / GraphQL Introspection Exposure
  try {
    const base = new URL(targetUrl);
    const originBase = `${base.protocol}//${base.host}`;
    let exposedDetail = "";

    for (const schemaPath of ["/openapi.json", "/swagger.json"]) {
      const schemaRes = await governor.fetch(`${originBase}${schemaPath}`, { method: "GET" });
      if (schemaRes.status === 200) {
        const body = await safeReadText(schemaRes);
        if (/"openapi"\s*:|"swagger"\s*:/i.test(body)) {
          exposedDetail = `${schemaPath} retornou especificação OpenAPI/Swagger pública (HTTP 200).`;
          break;
        }
      }
    }

    if (!exposedDetail) {
      const gqlRes = await governor.fetch(`${originBase}/graphql`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query: "{__schema{types{name}}}" }),
      });
      if (gqlRes.status === 200) {
        const gqlBody = await safeReadText(gqlRes);
        if (/"__schema"/i.test(gqlBody)) {
          exposedDetail = "/graphql respondeu à introspecção __schema publicamente (HTTP 200).";
        }
      }
    }

    const exposed = exposedDetail.length > 0;
    items.push(
      makeFinding(
        "api-probe",
        "API_SCHEMA_EXPOSURE",
        targetUrl,
        exposed
          ? exposedDetail
          : "Nenhum OpenAPI/Swagger público ou introspecção GraphQL habilitada detectado.",
        {
          mitreTechnique: "T1592",
          owaspRef: "API9:2023",
          cwe: "CWE-200",
          lgpdArticle: "LGPD Art. 6º III",
          severity: exposed ? "MEDIUM" : "INFO",
          purpleVerdict: exposed ? "EXPOSED" : "BLOCKED",
          title: exposed
            ? "Documentação interna de API / Introspecção GraphQL exposta"
            : "Esquemas internos de API e introspecção protegidos",
          remediation:
            "Desabilitar introspecção GraphQL em produção e proteger /openapi.json ou /swagger.json atrás de autenticação.",
        }
      )
    );
  } catch (err) {
    items.push(
      makeFinding(
        "api-probe",
        "API_SCHEMA_EXPOSURE",
        targetUrl,
        `Erro na sondagem de schema: ${err instanceof Error ? err.message : String(err)}`,
        {
          mitreTechnique: "T1592",
          owaspRef: "API9:2023",
          cwe: "CWE-200",
          lgpdArticle: "LGPD Art. 6º III",
          severity: "INFO",
          purpleVerdict: "INCONCLUSIVE",
          title: "Sondagem de schema API inconclusiva",
          remediation: "Verificar exposição de OpenAPI/GraphQL manualmente.",
        }
      )
    );
  }

  return finalizeProbeReport("api-probe", targetUrl, attestation, items, startMs);
}

/**
 * Red Team Web Canary Prober (non-destructive XSS reflection, SSTI math, CRLF, Host header canaries).
 */
export async function runWebCanaryProbe(
  targetUrl: string,
  options?: RedProbeOptions
): Promise<RedProbeReport> {
  const startMs = Date.now();
  const attestation = assertAuthorizedRedProbe(targetUrl, options);
  const governor = createProbeGovernor(targetUrl, 12, options);
  const items: Array<{ finding: RedProbeFinding; piiCount: number }> = [];
  const paramName = options?.testParam?.trim() || "q";

  // 1. Harmless XSS reflection canary
  try {
    const marker = `cg_canary_${randomBytes(3).toString("hex")}<"'>`;
    const probeUrl = new URL(targetUrl);
    probeUrl.searchParams.set(paramName, marker);
    const res = await governor.fetch(probeUrl.toString(), { method: "GET" });
    const contentType = (res.headers.get("content-type") || "").toLowerCase();
    const body = await safeReadText(res);
    const exposed = contentType.includes("text/html") && body.includes(marker);

    items.push(
      makeFinding(
        "web-probe",
        "XSS_REFLECTION_CANARY",
        targetUrl,
        `HTTP ${res.status} (${contentType || "unknown"}) | Reflected raw=${exposed}`,
        {
          mitreTechnique: "T1189",
          owaspRef: "A03:2021",
          cwe: "CWE-79",
          lgpdArticle: "LGPD Art. 46",
          severity: exposed ? "HIGH" : "INFO",
          purpleVerdict: exposed ? "EXPOSED" : "BLOCKED",
          title: exposed
            ? `Reflexão HTML sem escaping no parâmetro '${paramName}' (Canário XSS)`
            : `Parâmetro '${paramName}' protegido contra reflexão HTML sem escaping`,
          remediation:
            "Aplicar context-aware output encoding e Content-Security-Policy (CSP) restritiva.",
        }
      )
    );
  } catch (err) {
    items.push(
      makeFinding(
        "web-probe",
        "XSS_REFLECTION_CANARY",
        targetUrl,
        `Erro na sondagem XSS canary: ${err instanceof Error ? err.message : String(err)}`,
        {
          mitreTechnique: "T1189",
          owaspRef: "A03:2021",
          cwe: "CWE-79",
          lgpdArticle: "LGPD Art. 46",
          severity: "INFO",
          purpleVerdict: "INCONCLUSIVE",
          title: "Sondagem XSS canary inconclusiva",
          remediation: "Verificar escaping de entrada manualmente.",
        }
      )
    );
  }

  // 2. Harmless SSTI math canary ({{19*19}} -> 361)
  try {
    const sstiPayload = "cg_{{19*19}}_end";
    const probeUrl = new URL(targetUrl);
    probeUrl.searchParams.set(paramName, sstiPayload);
    const res = await governor.fetch(probeUrl.toString(), { method: "GET" });
    const body = await safeReadText(res);
    const exposed = body.includes("cg_361_end") && !body.includes("{{19*19}}");

    items.push(
      makeFinding(
        "web-probe",
        "SSTI_MATH_CANARY",
        targetUrl,
        `HTTP ${res.status} | Evaluated 'cg_361_end'=${exposed}`,
        {
          mitreTechnique: "T1190",
          owaspRef: "A03:2021",
          cwe: "CWE-1336",
          lgpdArticle: "LGPD Art. 46",
          severity: exposed ? "CRITICAL" : "INFO",
          purpleVerdict: exposed ? "EXPOSED" : "BLOCKED",
          title: exposed
            ? "Server-Side Template Injection (SSTI) detectada via canário aritmético"
            : "Nenhuma avaliação de template server-side detectada",
          remediation:
            "Nunca interpolar entrada do usuário diretamente em templates; usar passagem segura de variáveis.",
        }
      )
    );
  } catch (err) {
    items.push(
      makeFinding(
        "web-probe",
        "SSTI_MATH_CANARY",
        targetUrl,
        `Erro na sondagem SSTI: ${err instanceof Error ? err.message : String(err)}`,
        {
          mitreTechnique: "T1190",
          owaspRef: "A03:2021",
          cwe: "CWE-1336",
          lgpdArticle: "LGPD Art. 46",
          severity: "INFO",
          purpleVerdict: "INCONCLUSIVE",
          title: "Sondagem SSTI inconclusiva",
          remediation: "Verificar sanitização de templates server-side.",
        }
      )
    );
  }

  // 3. Harmless CRLF header injection canary
  try {
    const base = new URL(targetUrl);
    const sep = base.search ? "&" : "?";
    const crlfUrl = `${base.origin}${base.pathname}${base.search}${sep}${encodeURIComponent(paramName)}=ok%0d%0aX-Chimera-Canary:1`;
    const res = await governor.fetch(crlfUrl, { method: "GET", redirect: "manual" });
    const injected = res.headers.get("x-chimera-canary") !== null;

    items.push(
      makeFinding(
        "web-probe",
        "CRLF_HEADER_CANARY",
        targetUrl,
        `HTTP ${res.status} | Injected header x-chimera-canary=${injected}`,
        {
          mitreTechnique: "T1190",
          owaspRef: "A03:2021",
          cwe: "CWE-113",
          lgpdArticle: "LGPD Art. 46",
          severity: injected ? "HIGH" : "INFO",
          purpleVerdict: injected ? "EXPOSED" : "BLOCKED",
          title: injected
            ? "CRLF / HTTP Response Splitting detectado"
            : "Cabeçalhos protegidos contra injeção CRLF",
          remediation: "Rejeitar ou remover caracteres CR/LF (\\r\\n) antes de compor cabeçalhos HTTP.",
        }
      )
    );
  } catch (err) {
    items.push(
      makeFinding(
        "web-probe",
        "CRLF_HEADER_CANARY",
        targetUrl,
        `Erro na sondagem CRLF: ${err instanceof Error ? err.message : String(err)}`,
        {
          mitreTechnique: "T1190",
          owaspRef: "A03:2021",
          cwe: "CWE-113",
          lgpdArticle: "LGPD Art. 46",
          severity: "INFO",
          purpleVerdict: "INCONCLUSIVE",
          title: "Sondagem CRLF inconclusiva",
          remediation: "Verificar sanitização de cabeçalhos HTTP.",
        }
      )
    );
  }

  // 4. Host Header Injection Canary
  try {
    const canaryHost = "canary-host.chimeraguard.invalid";
    const res = await governor.fetch(targetUrl, {
      method: "GET",
      redirect: "manual",
      headers: { "X-Forwarded-Host": canaryHost },
    });
    const location = res.headers.get("location") || "";
    const body = await safeReadText(res);
    const reflectedInLocation = location.includes(canaryHost);
    const reflectedInMeta =
      new RegExp(`<(?:link[^>]+rel=["']canonical["']|base)[^>]+${canaryHost}`, "i").test(body);
    const exposed = reflectedInLocation || reflectedInMeta;

    items.push(
      makeFinding(
        "web-probe",
        "HOST_HEADER_INJECTION_CANARY",
        targetUrl,
        `HTTP ${res.status} | Location=${location || "(none)"} | Reflected=${exposed}`,
        {
          mitreTechnique: "T1190",
          owaspRef: "A05:2021",
          cwe: "CWE-644",
          lgpdArticle: "LGPD Art. 46",
          severity: exposed ? "MEDIUM" : "INFO",
          purpleVerdict: exposed ? "EXPOSED" : "BLOCKED",
          title: exposed
            ? "X-Forwarded-Host refletido em redirecionamento ou tag canonical/base"
            : "Servidor ignora X-Forwarded-Host não confiável",
          remediation:
            "Configurar virtual host explícito e ignorar X-Forwarded-Host fora de proxies confiáveis.",
        }
      )
    );
  } catch (err) {
    items.push(
      makeFinding(
        "web-probe",
        "HOST_HEADER_INJECTION_CANARY",
        targetUrl,
        `Erro na sondagem Host Header: ${err instanceof Error ? err.message : String(err)}`,
        {
          mitreTechnique: "T1190",
          owaspRef: "A05:2021",
          cwe: "CWE-644",
          lgpdArticle: "LGPD Art. 46",
          severity: "INFO",
          purpleVerdict: "INCONCLUSIVE",
          title: "Sondagem Host Header inconclusiva",
          remediation: "Validar cabeçalhos Host / X-Forwarded-Host no proxy reverso.",
        }
      )
    );
  }

  return finalizeProbeReport("web-probe", targetUrl, attestation, items, startMs);
}

/**
 * Red Team Rate-Limit Resilience Prober (capped strictly at <= 12 requests, non-DoS).
 */
export async function runRateLimitResilienceProbe(
  targetUrl: string,
  options?: RedProbeOptions
): Promise<RedProbeReport> {
  const startMs = Date.now();
  const attestation = assertAuthorizedRedProbe(targetUrl, options);
  const burstCount = Math.min(12, Math.max(3, options?.burstCount ?? 8));
  const governor = createProbeGovernor(targetUrl, 12, options, {
    minDelayMs: 10,
    jitterMs: 5,
    maxRetriesOnThrottle: 0,
  });

  const items: Array<{ finding: RedProbeFinding; piiCount: number }> = [];
  let saw429 = false;
  let sawRateHeaders = false;
  let lastStatus = 0;

  try {
    for (let i = 0; i < burstCount; i++) {
      const res = await governor.fetch(targetUrl, { method: "GET" });
      lastStatus = res.status;
      if (res.status === 429) saw429 = true;
      if (
        res.headers.get("x-ratelimit-limit") ||
        res.headers.get("ratelimit-limit") ||
        res.headers.get("retry-after")
      ) {
        sawRateHeaders = true;
      }
      if (saw429) break;
    }

    const defended = saw429 || sawRateHeaders;
    items.push(
      makeFinding(
        "rate-probe",
        "RATE_LIMIT_ENFORCEMENT",
        targetUrl,
        `Burst=${burstCount} reqs | HTTP 429=${saw429} | RateHeaders=${sawRateHeaders} | LastStatus=${lastStatus}`,
        {
          mitreTechnique: "T1499",
          owaspRef: "API4:2023",
          cwe: "CWE-770",
          lgpdArticle: "LGPD Art. 46",
          severity: defended ? "INFO" : "MEDIUM",
          purpleVerdict: defended ? "BLOCKED" : "EXPOSED",
          title: defended
            ? "Controle de Rate-Limit / Anti-Brute-Force ativo no alvo"
            : "Nenhum sinal de Rate-Limit detectado na rajada controlada",
          remediation:
            "Aplicar rate limiting (Sliding Window / Token Bucket) retornando HTTP 429 e Retry-After.",
        }
      )
    );
  } catch (err) {
    items.push(
      makeFinding(
        "rate-probe",
        "RATE_LIMIT_ENFORCEMENT",
        targetUrl,
        `Erro na sondagem rate-limit: ${err instanceof Error ? err.message : String(err)}`,
        {
          mitreTechnique: "T1499",
          owaspRef: "API4:2023",
          cwe: "CWE-770",
          lgpdArticle: "LGPD Art. 46",
          severity: "INFO",
          purpleVerdict: "INCONCLUSIVE",
          title: "Sondagem de Rate-Limit inconclusiva",
          remediation: "Verificar configuração de rate limiting no gateway/API.",
        }
      )
    );
  }

  return finalizeProbeReport("rate-probe", targetUrl, attestation, items, startMs);
}
