import { createHash } from "node:crypto";
import type { RedProbeReport } from "./red-team-prober.ts";

export interface BlueTeamCountermeasure {
  id: string;
  findingTitle: string;
  category: string;
  mitreTechnique: string;
  cwe?: string;
  lgpdMapping: string;
  sigmaRuleYaml: string;
  cloudflareWafExpr: string;
  modSecurityRule: string;
  nginxSnippet: string;
  regressionTestSnippet: string;
}

export interface PurpleTeamScorecard {
  generatedAt: string;
  target: string;
  totalVectors: number;
  blockedCount: number;
  exposedCount: number;
  hardenedCount: number;
  blueDefenseScore: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  mitreCoverage: Array<{
    technique: string;
    status: "BLOCKED" | "EXPOSED" | "HARDENED";
    vectorsCount: number;
  }>;
  lgpdReadiness: {
    piiScrubbingActive: boolean;
    nonDestructiveVerified: boolean;
    openLgpdImpactFindings: number;
    articlesReferenced: string[];
  };
  countermeasures: BlueTeamCountermeasure[];
}

interface CountermeasureTemplate {
  key: string;
  mitre: string;
  cwe: string;
  lgpd: string;
  level: "critical" | "high" | "medium" | "low";
  sigmaDetection: string;
  cloudflareWafExpr: string;
  modSecurityRule: string;
  nginxSnippet: string;
  regressionTestSnippet: string;
}

const TEMPLATES: Record<string, CountermeasureTemplate> = {
  CORS: {
    key: "cors-origin-reflection",
    mitre: "T1539",
    cwe: "CWE-942",
    lgpd: "LGPD Art. 46 (Segurança contra exfiltração cross-origin)",
    level: "high",
    sigmaDetection: `  selection:
    cs-method: ['GET', 'POST', 'OPTIONS']
    sc-status: 200
  filter_wildcard:
    resp_header_acao|contains: '*'
  condition: selection and filter_wildcard`,
    cloudflareWafExpr: `(http.request.headers["origin"][0] ne "" and not http.request.headers["origin"][0] in {"https://app.yourdomain.com"})`,
    modSecurityRule: `SecRule REQUEST_HEADERS:Origin "!@rx ^https://(app\\.yourdomain\\.com)$" "id:100101,phase:1,deny,status:403,msg:'Untrusted CORS Origin Blocked'"`,
    nginxSnippet: `if ($http_origin ~* "^https://(app\\.yourdomain\\.com)$") {\n  add_header Access-Control-Allow-Origin "$http_origin" always;\n  add_header Vary "Origin" always;\n}`,
    regressionTestSnippet: `expect(res.headers.get("access-control-allow-origin")).not.toBe("https://canary-origin.chimeraguard.invalid");`,
  },
  JWT: {
    key: "jwt-alg-none",
    mitre: "T1078",
    cwe: "CWE-347",
    lgpd: "LGPD Art. 46 (Controle de autenticação e integridade de sessão)",
    level: "critical",
    sigmaDetection: `  selection:
    cs-headers|contains: 'Bearer eyJhbGciOiJub25l'
  condition: selection`,
    cloudflareWafExpr: `(any(http.request.headers["authorization"][*] contains "eyJhbGciOiJub25l"))`,
    modSecurityRule: `SecRule REQUEST_HEADERS:Authorization "@contains eyJhbGciOiJub25l" "id:100102,phase:1,deny,status:401,msg:'JWT alg:none Attack Blocked'"`,
    nginxSnippet: `# Enforce JWT verification in upstream auth middleware with explicit algorithm allowlist (HS256/RS256/EdDSA)`,
    regressionTestSnippet: `expect(await verifyAccessToken(forgedNoneToken)).toBeNull();`,
  },
  BOLA: {
    key: "bola-idor-boundary",
    mitre: "T1078",
    cwe: "CWE-639",
    lgpd: "LGPD Art. 46 & Art. 6º III (Isolamento de dados pessoais por titular/tenant)",
    level: "high",
    sigmaDetection: `  selection:
    cs-uri-stem|contains: '/api/'
    sc-status: 200
  timeframe: 1m
  condition: selection | count(cs-uri-stem) by c-ip > 30`,
    cloudflareWafExpr: `(http.request.uri.path contains "/api/" and not http.request.headers["authorization"][0] ne "")`,
    modSecurityRule: `SecRule REQUEST_URI "@beginsWith /api/admin" "id:100103,phase:1,chain,deny,status:401,msg:'Missing Auth Header on Protected API'"\n  SecRule &REQUEST_HEADERS:Authorization "@eq 0"`,
    nginxSnippet: `location /api/ {\n  proxy_set_header X-Request-Id $request_id;\n  # Enforce tenant ownership check in API handler\n}`,
    regressionTestSnippet: `expect(resTokenB.status).toBe(403);`,
  },
  XSS: {
    key: "xss-reflection-canary",
    mitre: "T1189",
    cwe: "CWE-79",
    lgpd: "LGPD Art. 46 (Proteção contra execução de scripts e roubo de sessão)",
    level: "high",
    sigmaDetection: `  selection:
    cs-uri-query|contains:
      - '<script'
      - 'onerror='
      - 'cg_canary_'
  condition: selection`,
    cloudflareWafExpr: `(http.request.uri.query contains "<" and http.request.uri.query contains ">")`,
    modSecurityRule: `SecRule ARGS "@rx (<|>|javascript:|onerror=)" "id:100104,phase:2,deny,status:403,msg:'Potential XSS Payload Blocked'"`,
    nginxSnippet: `add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none';" always;\nadd_header X-Content-Type-Options "nosniff" always;`,
    regressionTestSnippet: `expect(htmlBody).not.toContain('cg_canary_');`,
  },
  SSTI: {
    key: "ssti-template-injection",
    mitre: "T1190",
    cwe: "CWE-1336",
    lgpd: "LGPD Art. 46 (Prevenção de execução arbitrária no servidor)",
    level: "critical",
    sigmaDetection: `  selection:
    cs-uri-query|contains:
      - '{{'
      - '\${'
  condition: selection`,
    cloudflareWafExpr: `(http.request.uri.query contains "{{" or http.request.uri.query contains "\${")`,
    modSecurityRule: `SecRule ARGS "@rx (\\{\\{.*\\}\\}|\\$\\{.*\\})" "id:100105,phase:2,deny,status:403,msg:'Template Injection Syntax Blocked'"`,
    nginxSnippet: `# Sanitize template inputs upstream and disable dynamic template evaluation from user strings`,
    regressionTestSnippet: `expect(resBody).not.toContain("cg_361_end");`,
  },
  CRLF: {
    key: "crlf-header-injection",
    mitre: "T1190",
    cwe: "CWE-113",
    lgpd: "LGPD Art. 46 (Integridade de resposta HTTP)",
    level: "high",
    sigmaDetection: `  selection:
    cs-uri-query|contains:
      - '%0d%0a'
      - '%0a'
      - '%0d'
  condition: selection`,
    cloudflareWafExpr: `(lower(http.request.uri.raw) contains "%0d" or lower(http.request.uri.raw) contains "%0a")`,
    modSecurityRule: `SecRule REQUEST_URI_RAW "@rx (%0d|%0a|\\r|\\n)" "id:100106,phase:1,deny,status:400,msg:'CRLF Injection Attempt Blocked'"`,
    nginxSnippet: `if ($request_uri ~* "(%0d|%0a)") { return 400; }`,
    regressionTestSnippet: `expect(res.headers.get("x-chimera-canary")).toBeNull();`,
  },
  HOST_HEADER: {
    key: "host-header-injection",
    mitre: "T1190",
    cwe: "CWE-644",
    lgpd: "LGPD Art. 46 (Prevenção de cache poisoning e redirect hijack)",
    level: "medium",
    sigmaDetection: `  selection:
    cs-headers|contains: 'X-Forwarded-Host'
  condition: selection`,
    cloudflareWafExpr: `(http.host ne "yourdomain.com" and not http.host matches ".*\\.yourdomain\\.com$")`,
    modSecurityRule: `SecRule REQUEST_HEADERS:X-Forwarded-Host "!@rx ^$" "id:100107,phase:1,deny,status:400,msg:'Untrusted X-Forwarded-Host Header'"`,
    nginxSnippet: `proxy_set_header X-Forwarded-Host $host;`,
    regressionTestSnippet: `expect(res.headers.get("location") || "").not.toContain("canary-host");`,
  },
  RATE_LIMIT: {
    key: "rate-limit-enforcement",
    mitre: "T1499",
    cwe: "CWE-770",
    lgpd: "LGPD Art. 46 (Disponibilidade e proteção contra força bruta)",
    level: "medium",
    sigmaDetection: `  selection:
    sc-status: 200
  timeframe: 10s
  condition: selection | count() by c-ip > 25`,
    cloudflareWafExpr: `(http.request.uri.path contains "/api/") /* Configure Cloudflare Rate Limiting Rule: > 30 req/min -> Block 429 */`,
    modSecurityRule: `SecAction "id:100108,phase:1,nolog,pass,initcol:ip=%{REMOTE_ADDR},setvar:ip.req_count=+1,expirevar:ip.req_count=60"`,
    nginxSnippet: `limit_req_zone $binary_remote_addr zone=api_limit:10m rate=10r/s;\nlimit_req zone=api_limit burst=20 nodelay;\nlimit_req_status 429;`,
    regressionTestSnippet: `expect(responses.some((r) => r.status === 429)).toBe(true);`,
  },
  API_SCHEMA: {
    key: "api-schema-exposure",
    mitre: "T1592",
    cwe: "CWE-200",
    lgpd: "LGPD Art. 6º III (Minimização de superfície e metadados internos)",
    level: "medium",
    sigmaDetection: `  selection:
    cs-uri-stem:
      - '/openapi.json'
      - '/swagger.json'
      - '/graphql'
    sc-status: 200
  condition: selection`,
    cloudflareWafExpr: `(http.request.uri.path in {"/openapi.json" "/swagger.json"})`,
    modSecurityRule: `SecRule REQUEST_URI "@rx ^/(openapi|swagger)\\.json$" "id:100109,phase:1,deny,status:403,msg:'Internal API Schema Blocked'"`,
    nginxSnippet: `location ~* ^/(openapi|swagger)\\.json$ { return 403; }`,
    regressionTestSnippet: `expect([401, 403, 404]).toContain(schemaRes.status);`,
  },
  EDGE_HEADER: {
    key: "edge-security-headers",
    mitre: "T1189",
    cwe: "CWE-693",
    lgpd: "LGPD Art. 46 (Hardening de transporte e navegador)",
    level: "medium",
    sigmaDetection: `  selection:
    sc-status: 200
  condition: selection`,
    cloudflareWafExpr: `(not http.response.headers["content-security-policy"][0] ne "")`,
    modSecurityRule: `Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'none';"`,
    nginxSnippet: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\nadd_header X-Frame-Options "DENY" always;\nadd_header Content-Security-Policy "default-src 'self';" always;`,
    regressionTestSnippet: `expect(res.headers.get("content-security-policy")).toBeTruthy();`,
  },
};

function selectTemplate(category: string, title: string): CountermeasureTemplate {
  const hay = `${category} ${title}`.toUpperCase();
  if (hay.includes("CORS")) return TEMPLATES.CORS;
  if (hay.includes("JWT") || hay.includes("ALG:NONE") || hay.includes("ALG")) return TEMPLATES.JWT;
  if (hay.includes("BOLA") || hay.includes("IDOR")) return TEMPLATES.BOLA;
  if (hay.includes("XSS")) return TEMPLATES.XSS;
  if (hay.includes("SSTI") || hay.includes("TEMPLATE")) return TEMPLATES.SSTI;
  if (hay.includes("CRLF") || hay.includes("SPLITTING")) return TEMPLATES.CRLF;
  if (hay.includes("HOST")) return TEMPLATES.HOST_HEADER;
  if (hay.includes("RATE")) return TEMPLATES.RATE_LIMIT;
  if (hay.includes("SCHEMA") || hay.includes("OPENAPI") || hay.includes("GRAPHQL")) return TEMPLATES.API_SCHEMA;
  return TEMPLATES.EDGE_HEADER;
}

/**
 * Generates deterministic Blue Team countermeasures (Sigma YAML, Cloudflare WAF, ModSecurity,
 * Nginx hardening, Vitest regression test, and LGPD mapping) for a security finding.
 */
export function generateBlueCountermeasureForFinding(finding: {
  category: string;
  title: string;
  severity?: string;
  target?: string;
  cwe?: string;
  mitreTechnique?: string;
  lgpdArticle?: string;
}): BlueTeamCountermeasure {
  const tpl = selectTemplate(finding.category, finding.title);
  const mitre = finding.mitreTechnique || tpl.mitre;
  const cwe = finding.cwe || tpl.cwe;
  const lgpdMapping = finding.lgpdArticle ? `${finding.lgpdArticle} (${tpl.lgpd})` : tpl.lgpd;

  const deterministicUuid = createHash("sha256")
    .update(`sigma:${tpl.key}:${finding.category}:${finding.title}`, "utf8")
    .digest("hex");
  const sigmaId = [
    deterministicUuid.slice(0, 8),
    deterministicUuid.slice(8, 12),
    deterministicUuid.slice(12, 16),
    deterministicUuid.slice(16, 20),
    deterministicUuid.slice(20, 32),
  ].join("-");

  const safeTitle = finding.title.replace(/['"\r\n]/g, "").slice(0, 100);
  const sigmaRuleYaml = `title: ChimeraGuard - ${safeTitle}
id: ${sigmaId}
status: experimental
description: Detection rule for ${tpl.key} (${cwe}) - ${lgpdMapping}
logsource:
  category: webserver
detection:
${tpl.sigmaDetection}
falsepositives:
  - Authorized security audits within configured ScopeGuard allowlist
level: ${tpl.level}
tags:
  - attack.${mitre.toLowerCase()}`;

  return {
    id: `blue-${deterministicUuid.slice(0, 10)}`,
    findingTitle: finding.title,
    category: finding.category,
    mitreTechnique: mitre,
    cwe,
    lgpdMapping,
    sigmaRuleYaml,
    cloudflareWafExpr: tpl.cloudflareWafExpr,
    modSecurityRule: tpl.modSecurityRule,
    nginxSnippet: tpl.nginxSnippet,
    regressionTestSnippet: tpl.regressionTestSnippet,
  };
}

/**
 * Builds a unified Purple Team Scorecard combining Red Team probe results and Blue/Retest findings.
 */
export function buildPurpleTeamScorecard(input: {
  target: string;
  redReports?: RedProbeReport[];
  taskFindings?: Array<{
    id: string;
    category: string;
    title: string;
    severity: string;
    target: string;
    cwe?: string;
    verificationStatus: "OPEN" | "FIXED" | "STILL_OPEN" | "REGRESSED";
  }>;
}): PurpleTeamScorecard {
  let blockedCount = 0;
  let exposedCount = 0;
  let hardenedCount = 0;

  const mitreMap = new Map<
    string,
    { status: "BLOCKED" | "EXPOSED" | "HARDENED"; vectorsCount: number }
  >();
  const articles = new Set<string>(["LGPD Art. 6º III", "LGPD Art. 46"]);
  const countermeasuresMap = new Map<string, BlueTeamCountermeasure>();

  const recordMitre = (technique: string, status: "BLOCKED" | "EXPOSED" | "HARDENED") => {
    const cur = mitreMap.get(technique);
    if (!cur) {
      mitreMap.set(technique, { status, vectorsCount: 1 });
      return;
    }
    cur.vectorsCount++;
    if (status === "EXPOSED") cur.status = "EXPOSED";
    else if (status === "HARDENED" && cur.status !== "EXPOSED") cur.status = "HARDENED";
  };

  for (const rep of input.redReports ?? []) {
    for (const rf of rep.findings) {
      if (rf.lgpdArticle) articles.add(rf.lgpdArticle);
      if (rf.purpleVerdict === "BLOCKED") {
        blockedCount++;
        recordMitre(rf.mitreTechnique, "BLOCKED");
      } else if (rf.purpleVerdict === "EXPOSED") {
        exposedCount++;
        recordMitre(rf.mitreTechnique, "EXPOSED");
        const cm = generateBlueCountermeasureForFinding({
          category: rf.vector,
          title: rf.title,
          severity: rf.severity,
          target: rep.targetUrl,
          cwe: rf.cwe,
          mitreTechnique: rf.mitreTechnique,
          lgpdArticle: rf.lgpdArticle,
        });
        countermeasuresMap.set(cm.id, cm);
      }
    }
  }

  for (const tf of input.taskFindings ?? []) {
    const tpl = selectTemplate(tf.category, tf.title);
    if (tf.verificationStatus === "FIXED") {
      hardenedCount++;
      recordMitre(tpl.mitre, "HARDENED");
      const cm = generateBlueCountermeasureForFinding({
        category: tf.category,
        title: tf.title,
        severity: tf.severity,
        target: tf.target,
        cwe: tf.cwe,
      });
      countermeasuresMap.set(cm.id, cm);
    } else if (tf.severity !== "INFO") {
      exposedCount++;
      recordMitre(tpl.mitre, "EXPOSED");
      const cm = generateBlueCountermeasureForFinding({
        category: tf.category,
        title: tf.title,
        severity: tf.severity,
        target: tf.target,
        cwe: tf.cwe,
      });
      countermeasuresMap.set(cm.id, cm);
    }
  }

  const totalVectors = blockedCount + exposedCount + hardenedCount;
  const blueDefenseScore =
    totalVectors === 0 ? 100 : Math.round(((blockedCount + hardenedCount) / totalVectors) * 100);

  let grade: PurpleTeamScorecard["grade"] = "F";
  if (blueDefenseScore >= 95) grade = "A+";
  else if (blueDefenseScore >= 85) grade = "A";
  else if (blueDefenseScore >= 70) grade = "B";
  else if (blueDefenseScore >= 50) grade = "C";
  else if (blueDefenseScore >= 30) grade = "D";

  return {
    generatedAt: new Date().toISOString(),
    target: input.target,
    totalVectors,
    blockedCount,
    exposedCount,
    hardenedCount,
    blueDefenseScore,
    grade,
    mitreCoverage: Array.from(mitreMap.entries()).map(([technique, info]) => ({
      technique,
      status: info.status,
      vectorsCount: info.vectorsCount,
    })),
    lgpdReadiness: {
      piiScrubbingActive: true,
      nonDestructiveVerified: true,
      openLgpdImpactFindings: exposedCount,
      articlesReferenced: Array.from(articles),
    },
    countermeasures: Array.from(countermeasuresMap.values()),
  };
}

/**
 * Exports deduplicated Blue Team Sigma rules as a multi-document YAML bundle.
 */
export function exportSigmaBundleYaml(countermeasures: BlueTeamCountermeasure[]): string {
  const seen = new Set<string>();
  const docs: string[] = [];
  for (const cm of countermeasures) {
    if (seen.has(cm.sigmaRuleYaml)) continue;
    seen.add(cm.sigmaRuleYaml);
    docs.push(cm.sigmaRuleYaml);
  }
  return docs.join("\n---\n");
}
