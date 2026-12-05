import { type ObsidianConfig, DEFAULT_OBSIDIAN_CONFIG } from "../config/obsidian-config.ts";

// --- Aviso de autorizacao (uso etico) ---------------------------------------
// ChimeraGuard executa varredura ATIVA. Quando um alvo externo e permitido
// apenas pelo modo permissivo (sem allowlist e sem strictMode), emitimos um
// aviso unico por processo lembrando que o uso exige autorizacao do alvo.
let authorizationWarned = false;
function isLocalOrPrivateHost(host: string): boolean {
  if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "0.0.0.0") return true;
  if (/^10\./.test(host)) return true;
  if (/^192\.168\./.test(host)) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(host)) return true;
  if (host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".test")) return true;
  return false;
}

export interface ScopeValidationResult {
  allowed: boolean;
  target: string;
  normalizedHost: string;
  matchedRule?: string;
  reason?: string;
  errorCode?: "SCOPE_BLOCKED" | "SCOPE_NOT_IN_ALLOWLIST" | "INVALID_TARGET";
}

/**
 * Normaliza o alvo para extrair o hostname ou domínio base para validação
 */
export function normalizeTargetToHost(target: string): string {
  if (!target || typeof target !== "string") return "";
  let clean = target.trim().toLowerCase();

  // Remove protocolo
  if (clean.startsWith("http://")) clean = clean.slice(7);
  if (clean.startsWith("https://")) clean = clean.slice(8);

  // Remove caminhos, query strings e fragmentos
  clean = clean.split("/")[0].split("?")[0].split("#")[0];

  // Remove porta (ex: localhost:3000 -> localhost)
  clean = clean.split(":")[0];

  return clean;
}

/**
 * Verifica se um host corresponde a um padrão glob simples (ex: *.empresa.com)
 */
export function matchesHostPattern(host: string, pattern: string): boolean {
  if (!host || !pattern) return false;
  const h = host.toLowerCase().trim();
  const p = pattern.toLowerCase().trim();

  // Match exato
  if (h === p) return true;

  // Wildcard de prefixo (ex: *.empresa.com ou *.gov.br)
  if (p.startsWith("*.")) {
    const baseDomain = p.slice(2);
    return h === baseDomain || h.endsWith("." + baseDomain);
  }

  // Wildcard de sufixo ou genérico
  if (p.includes("*")) {
    const regex = new RegExp("^" + p.replace(/\./g, "\\.").replace(/\*/g, ".*") + "$");
    return regex.test(h);
  }

  return false;
}

/**
 * Validador de Perímetro e Escopo Autorizado (Scope Guard)
 * Garante que nenhuma auditoria seja disparada acidentalmente contra alvos proibidos
 * ou fora do perímetro configurado no projeto.
 */
export function validateTargetScope(
  target: string,
  config: ObsidianConfig = DEFAULT_OBSIDIAN_CONFIG
): ScopeValidationResult {
  const host = normalizeTargetToHost(target);

  if (!host) {
    return {
      allowed: false,
      target,
      normalizedHost: "",
      errorCode: "INVALID_TARGET",
      reason: "Alvo inválido ou não foi possível extrair o hostname.",
    };
  }

  // 1. Checa Blocklist (Prioridade Máxima de Segurança)
  const blocklist = config.scope.blocklist || [];
  for (const blockPattern of blocklist) {
    if (matchesHostPattern(host, blockPattern)) {
      return {
        allowed: false,
        target,
        normalizedHost: host,
        matchedRule: blockPattern,
        errorCode: "SCOPE_BLOCKED",
        reason: `Alvo '${host}' bloqueado pela regra de exclusão: '${blockPattern}'.`,
      };
    }
  }

  // 2. Checa Allowlist se o Strict Mode estiver ativo ou se a allowlist não estiver vazia
  const allowlist = config.scope.allowlist || [];
  const strictMode = config.scope.strictMode;

  if (strictMode || allowlist.length > 0) {
    let matchedAllowRule: string | undefined;

    for (const allowPattern of allowlist) {
      if (matchesHostPattern(host, allowPattern)) {
        matchedAllowRule = allowPattern;
        break;
      }
    }

    if (!matchedAllowRule) {
      return {
        allowed: false,
        target,
        normalizedHost: host,
        errorCode: "SCOPE_NOT_IN_ALLOWLIST",
        reason: `Alvo '${host}' não consta na lista de escopos autorizados (allowlist) em obsidiansec.config.json.`,
      };
    }

    return {
      allowed: true,
      target,
      normalizedHost: host,
      matchedRule: matchedAllowRule,
      reason: `Alvo autorizado pela regra de escopo: '${matchedAllowRule}'.`,
    };
  }

  // Se não houver allowlist e strictMode estiver desativado, o alvo é permitido desde que não bloqueado.
  // AVISO: varredura ativa exige autorização do responsável pelo alvo.
  if (!authorizationWarned && !isLocalOrPrivateHost(host)) {
    authorizationWarned = true;
    try {
      console.error(
        "\x1b[33m[AVISO DE AUTORIZAÇÃO]\x1b[0m ChimeraGuard fará varredura ATIVA em \x1b[1m" + host + "\x1b[0m.\n" +
        "  Execute apenas contra alvos que você possui ou tem autorização por escrito para testar.\n" +
        "  Restrinja o perímetro em chimeraguard.config.json (scope.allowlist / strictMode). Veja SECURITY.md.\n"
      );
    } catch { /* ambiente sem stderr */ }
  }
  return {
    allowed: true,
    target,
    normalizedHost: host,
    reason: "Alvo dentro do escopo geral (permissivo por padrão).",
  };
}
