import type { VercelRequest, VercelResponse } from "../src/types/index.ts";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

// ============================================================================
// TARGET GUARD — política de alvos da versão hospedada (Vercel)
// Mantido inline de propósito: as funções da Vercel são autocontidas (commits
// 072ef5a e fee1ea5). Este bloco existe idêntico em api/audit.ts e api/badge.ts;
// tests/security/api_target_guard.test.ts garante que as cópias não divergem.
// ============================================================================
const HOSTED_SCOPE_BLOCKLIST = ["gov.br", "mil.br", "jus.br"];
const HOSTED_ALLOWED_PORTS = new Set(["", "80", "443", "8080", "8443"]);
const INTERNAL_HOSTNAME = /^(localhost|metadata\.google\.internal|instance-data)$|\.(localhost|local|internal|lan|home\.arpa)$/i;

type HostResolver = (host: string, opts: { all: true }) => Promise<Array<{ address: string }>>;

export type HostedTargetVerdict =
  | { ok: true; url: URL }
  | { ok: false; status: 400 | 403; reason: string };

/** true para loopback, redes privadas, link-local, CGNAT, reservados, multicast e formas IPv6 equivalentes. */
export function isBlockedIp(ip: string): boolean {
  const addr = ip.toLowerCase().replace(/^\[|\]$/g, "");
  if (isIP(addr) === 4) {
    const [a, b, c] = addr.split(".").map(Number);
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) ||
      (a === 198 && (b === 18 || b === 19))
    );
  }
  if (isIP(addr) === 6) {
    return (
      addr.startsWith("::") ||       // ::, ::1, ::ffff:x (IPv4 mapeado) e IPv4-compatível
      /^f[cd]/.test(addr) ||         // fc00::/7 (ULA)
      /^fe[89ab]/.test(addr) ||      // fe80::/10 (link-local)
      addr.startsWith("ff") ||       // multicast
      addr.startsWith("64:ff9b:") || // NAT64
      addr.startsWith("2002:")       // 6to4 (pode embutir IPv4 privado)
    );
  }
  return true; // não é um IP válido: trata como bloqueado
}

/** Valida um alvo antes de qualquer requisição: protocolo, porta, escopo e IPs resolvidos (SSRF Shield). */
export async function checkHostedTarget(
  raw: string,
  resolve: HostResolver = lookup as unknown as HostResolver
): Promise<HostedTargetVerdict> {
  const input = String(raw || "").trim();
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(input) ? input : `https://${input}`);
  } catch {
    return { ok: false, status: 400, reason: "URL inválida." };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, status: 400, reason: "Protocolo não suportado. Use HTTP ou HTTPS." };
  }
  if (url.username || url.password) {
    return { ok: false, status: 400, reason: "URLs com credenciais embutidas não são aceitas." };
  }
  if (!HOSTED_ALLOWED_PORTS.has(url.port)) {
    return {
      ok: false,
      status: 403,
      reason: `Porta ${url.port} não permitida na versão hospedada. Use 80, 443, 8080 ou 8443, ou rode a CLI localmente.`,
    };
  }

  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (HOSTED_SCOPE_BLOCKLIST.some((d) => host === d || host.endsWith(`.${d}`))) {
    return {
      ok: false,
      status: 403,
      reason: `Alvo '${host}' bloqueado pela política de escopo (domínios governamentais, militares e do judiciário).`,
    };
  }
  if (INTERNAL_HOSTNAME.test(host)) {
    return { ok: false, status: 403, reason: "SSRF Shield: nomes de rede interna não são permitidos." };
  }

  let addresses: string[];
  if (isIP(host)) {
    addresses = [host];
  } else {
    try {
      addresses = (await resolve(host, { all: true })).map((r) => r.address);
    } catch {
      return { ok: false, status: 400, reason: `Não foi possível resolver o domínio '${host}'.` };
    }
  }
  if (addresses.length === 0 || addresses.some(isBlockedIp)) {
    return {
      ok: false,
      status: 403,
      reason: "SSRF Shield: o alvo aponta para rede interna, loopback ou endereço reservado.",
    };
  }
  return { ok: true, url };
}

/** fetch que revalida o alvo em cada redirecionamento (redirect manual, no máximo `maxRedirects`). */
export async function guardedFetch(target: string, init: RequestInit = {}, maxRedirects = 5): Promise<Response> {
  let current = target;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const verdict = await checkHostedTarget(current);
    if (!verdict.ok) throw new Error(verdict.reason);
    const res = await fetch(verdict.url, { ...init, redirect: "manual" });
    const location = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && location) {
      await res.body?.cancel().catch(() => {});
      current = new URL(location, verdict.url).toString();
      continue;
    }
    return res;
  }
  throw new Error(`Mais de ${maxRedirects} redirecionamentos; requisição interrompida.`);
}

export const config = {
  maxDuration: 10,
};

function generateSvgBadge(label: string, value: string, colorHex: string): string {
  const labelWidth = Math.max(80, label.length * 7.5 + 20);
  const valueWidth = Math.max(50, value.length * 8 + 20);
  const totalWidth = labelWidth + valueWidth;

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="24" viewBox="0 0 ${totalWidth} 24" role="img" aria-label="${label}: ${value}">
  <title>${label}: ${value}</title>
  <clipPath id="r">
    <rect width="${totalWidth}" height="24" rx="0" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="${labelWidth}" height="24" fill="#000000" stroke="#333333" stroke-width="1"/>
    <rect x="${labelWidth}" width="${valueWidth}" height="24" fill="${colorHex}" stroke="#222222" stroke-width="1"/>
  </g>
  <g fill="#ffffff" text-anchor="middle" font-family="'JetBrains Mono', 'Chakra Petch', 'Segoe UI', monospace" font-size="11" font-weight="700">
    <text x="${labelWidth / 2}" y="16" fill="#e5e5e5" letter-spacing="0.5">${label}</text>
    <text x="${labelWidth + valueWidth / 2}" y="16" fill="#000000" font-weight="900" letter-spacing="0.5">${value}</text>
  </g>
</svg>`;
}

export default async function handler(req: VercelRequest, res: VercelResponse) {
  res.setHeader("Content-Type", "image/svg+xml; charset=utf-8");
  res.setHeader("Cache-Control", "public, s-maxage=300, stale-while-revalidate=600");
  res.setHeader("X-Content-Type-Options", "nosniff");

  const query = req.query || {};
  let gradeParam = String(query.grade || "").toUpperCase();
  let scoreParam = String(query.score || "");
  const urlParam = String(query.url || "").trim();

  // Se o usuário passou url diretamente na query e não passou grade fixa
  if (urlParam && !gradeParam) {
    let target = urlParam;
    if (!target.startsWith("http://") && !target.startsWith("https://")) {
      target = `https://${target}`;
    }

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 4000);
      const probeRes = await guardedFetch(target, {
        method: "GET",
        signal: controller.signal,
        headers: { "User-Agent": "ChimeraGuard-Badge-Bot/1.0" },
      });
      clearTimeout(timeout);

      const h = probeRes.headers;
      const csp = !!(h.get("content-security-policy") || h.get("content-security-policy-report-only"));
      const xfo = !!h.get("x-frame-options");
      const nosniff = !!h.get("x-content-type-options");
      const perm = !!h.get("permissions-policy");
      const hsts = !!h.get("strict-transport-security");

      let calcScore = 0;
      if (csp) calcScore += 30;
      if (xfo) calcScore += 20;
      if (hsts) calcScore += 20;
      if (nosniff) calcScore += 15;
      if (perm) calcScore += 15;

      scoreParam = String(calcScore);
      if (calcScore >= 85) gradeParam = "A+";
      else if (calcScore >= 70) gradeParam = "A";
      else if (calcScore >= 50) gradeParam = "B";
      else if (calcScore >= 30) gradeParam = "C";
      else gradeParam = "F";
    } catch {
      gradeParam = "ERR";
      scoreParam = "0";
    }
  }

  if (!gradeParam) gradeParam = "A+";
  const displayScore = scoreParam ? `GRADE ${gradeParam} (${scoreParam}/100)` : `GRADE ${gradeParam}`;

  let colorHex = "#10b981"; // Verde neon padrão
  if (gradeParam === "A+" || gradeParam === "A") colorHex = "#10b981";
  else if (gradeParam === "B") colorHex = "#eab308";
  else if (gradeParam === "C") colorHex = "#f97316";
  else if (gradeParam === "ERR") colorHex = "#737373";
  else colorHex = "#ef4444";

  const svg = generateSvgBadge("CHIMERAGUARD", displayScore, colorHex);
  res.status(200).send(svg);
}