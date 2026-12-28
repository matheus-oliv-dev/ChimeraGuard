import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { auditUniversalEndpoint } from "../scanner/universal-web-scanner.ts";
import { analyzeCspPolicy } from "../lib/security/csp-analyzer.ts";
import { GeminiProvider, BuiltinCognitiveSimulator, OpenAIProvider, OllamaLocalProvider } from "../agents/ai/llm-provider.ts";
import { CYBERBRAIN_SYSTEM_PROMPT } from "../agents/ai/prompts.ts";
import { KNOWLEDGE_BASE } from "../data/knowledge.ts";
import { validateTargetScope } from "../lib/security/scope-guard.ts";
import { loadObsidianConfig, type ObsidianConfig } from "../lib/config/obsidian-config.ts";
import {
  filterThreatFeed,
  loadThreatFeed,
  syncThreatFeed,
} from "../lib/security/threat-feed-aggregator.ts";
import {
  archiveTask,
  approveTaskSteps,
  createTask,
  getTask,
  getTaskPurpleScorecard,
  getWorkspaceOverview,
  listTasks,
  pauseTask,
  retestTask,
  runTask,
  type TaskCategory,
  type TaskEngineExecutorMap,
  type TaskEngineId,
  type TaskProgressEvent,
} from "../lib/security/task-engine.ts";
import {
  buildPurpleTeamScorecard,
  exportSigmaBundleYaml,
  generateBlueCountermeasureForFinding,
} from "../lib/security/blue-team-rules.ts";
import {
  buildRiskGraphFromWorkspace,
  computeBlastRadius,
  computeChokepoints,
  computeShortestAttackPaths,
  simulateWhatIf,
} from "../lib/security/graph-risk-engine.ts";
import { readOcsfAuditEvents, verifyAuditLogChain } from "../lib/security/ocsf-audit-logger.ts";
import {
  runApiBoundaryProbe,
  runRateLimitResilienceProbe,
  runWebCanaryProbe,
  type RedProbeReport,
} from "../lib/security/red-team-prober.ts";
import { createControlledLabServer, type ControlledLabServer } from "../lib/security/controlled-lab.ts";
import type { LgpdLegalBasis } from "../lib/security/lgpd-compliance-guard.ts";
import {
  computeCoverageMatrix,
  listExplorationGraphs,
  loadAssetGraph,
  loadExplorationGraph,
} from "../lib/security/dual-graph-engine.ts";

// Proteção global contra encerramento inesperado do processo por sockets remotos
process.on("uncaughtException", (err) => {
  console.warn("⚠️ [SHIELD] Exceção não tratada interceptada com segurança:", err?.message || err);
});
process.on("unhandledRejection", (reason) => {
  console.warn("⚠️ [SHIELD] Rejeição de Promise interceptada com segurança:", reason);
});

// Carregamento automático de .env nativo no Node.js
if (fs.existsSync(".env")) {
  try {
    if (typeof (process as any).loadEnvFile === "function") {
      (process as any).loadEnvFile(".env");
    } else {
      const envContent = fs.readFileSync(".env", "utf-8");
      for (const line of envContent.split(/\r?\n/)) {
        const match = line.match(/^\s*([\w_]+)\s*=\s*(.*)?\s*$/);
        if (match && !match[1].startsWith("#")) {
          const key = match[1];
          const val = (match[2] || "").trim().replace(/^['"]|['"]$/g, "");
          if (!process.env[key]) process.env[key] = val;
        }
      }
    }
  } catch (e) {
    console.warn("Aviso ao carregar .env:", e);
  }
}

const PORT = process.env.PORT || 3333;
const PUBLIC_DIR = path.resolve(process.cwd(), "public");

// ====================================================================
// SLIDING WINDOW RATE LIMITER & ANTI-BOT SHIELD POR IP
// ====================================================================
interface ClientRequestLog {
  timestamps: number[];
  blockedUntil?: number;
}

const rateLimitStore = new Map<string, ClientRequestLog>();

// Limpeza automática de IPs inativos a cada 5 minutos para evitar vazamento de memória
setInterval(() => {
  const now = Date.now();
  for (const [ip, log] of rateLimitStore.entries()) {
    log.timestamps = log.timestamps.filter((t) => now - t < 60000);
    if (log.timestamps.length === 0 && (!log.blockedUntil || log.blockedUntil < now)) {
      rateLimitStore.delete(ip);
    }
  }
}, 300000);

/**
 * Valida o limite de requisições por IP (Sliding Window Algorithm)
 */
function checkRateLimit(ip: string, maxRequests = 10, windowMs = 60000): { allowed: boolean; remaining: number; resetTime: number; retryAfterSeconds?: number } {
  const now = Date.now();
  let log = rateLimitStore.get(ip);

  if (!log) {
    log = { timestamps: [] };
    rateLimitStore.set(ip, log);
  }

  // Se o IP estiver em cooldown de bloqueio
  if (log.blockedUntil && log.blockedUntil > now) {
    const retryAfterSeconds = Math.ceil((log.blockedUntil - now) / 1000);
    return { allowed: false, remaining: 0, resetTime: log.blockedUntil, retryAfterSeconds };
  }

  // Filtrar apenas timestamps dentro da janela deslizante (últimos 60s)
  log.timestamps = log.timestamps.filter((t) => now - t < windowMs);

  if (log.timestamps.length >= maxRequests) {
    // Bloqueia o IP por 30 segundos por excesso de requisições
    log.blockedUntil = now + 30000;
    const retryAfterSeconds = 30;
    return { allowed: false, remaining: 0, resetTime: log.blockedUntil, retryAfterSeconds };
  }

  log.timestamps.push(now);
  const remaining = Math.max(0, maxRequests - log.timestamps.length);
  const resetTime = log.timestamps[0] + windowMs;

  return { allowed: true, remaining, resetTime };
}

/**
 * Lê o corpo JSON de uma requisição HTTP com limite de tamanho anti-OOM.
 */
function readJsonBody(req: http.IncomingMessage, maxBytes = 65536): Promise<Record<string, any>> {
  return new Promise((resolve, reject) => {
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
      if (body.length > maxBytes) {
        req.destroy();
        reject(new Error("Payload excedeu o limite permitido."));
      }
    });
    req.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch {
        reject(new Error("JSON inválido no corpo da requisição."));
      }
    });
    req.on("error", reject);
  });
}

function getEmbeddedSeaHtml(): string | null {
  try {
    const proc = process as unknown as {
      getBuiltinModule?: (id: string) => {
        isSea?: () => boolean;
        getAsset?: (key: string, encoding: string) => string;
      };
    };
    const sea = proc.getBuiltinModule?.("node:sea");
    if (sea?.isSea?.() && typeof sea.getAsset === "function") {
      return sea.getAsset("index.html", "utf8");
    }
  } catch {
    // Not running inside a Node.js SEA or asset unavailable
  }
  return null;
}

/**
 * Servidor Web Nativo ChimeraGuard Dashboard (Resiliente, Rate-Limited e Blindado)
 */
export function createWebServer(options?: {
  baseDir?: string;
  engineExecutors?: TaskEngineExecutorMap;
  config?: ObsidianConfig;
  embeddedIndexHtml?: string;
  publicDir?: string;
  fetchImpl?: typeof fetch;
}) {
  const baseDir = options?.baseDir ?? process.cwd();
  const publicDir = options?.publicDir ? path.resolve(options.publicDir) : PUBLIC_DIR;
  const embeddedHtml = options?.embeddedIndexHtml ?? getEmbeddedSeaHtml();
  const taskSubscribers = new Map<string, Set<http.ServerResponse>>();
  let activeLab: { instance: ControlledLabServer; port: number; url: string } | null = null;

  const publishTaskEvent = (event: TaskProgressEvent) => {
    const subs = taskSubscribers.get(event.taskId);
    if (!subs || subs.size === 0) return;
    const payload = `event: progress\ndata: ${JSON.stringify(event)}\n\n`;
    for (const subRes of subs) {
      try {
        subRes.write(payload);
      } catch {
        subs.delete(subRes);
      }
    }
  };

  const server = http.createServer(async (req, res) => {
    try {
      const parsedUrl = new URL(req.url || "/", `http://${req.headers.host}`);
      const pathname = parsedUrl.pathname;
      const clientIp = (req.headers["x-forwarded-for"] as string)?.split(",")[0]?.trim() || req.socket.remoteAddress || "127.0.0.1";

      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("X-Frame-Options", "DENY");
      res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
      res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
      res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()");
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com; font-src 'self' https://fonts.gstatic.com https://cdnjs.cloudflare.com; connect-src 'self' https://generativelanguage.googleapis.com; img-src 'self' data:; frame-ancestors 'none';",
      );

      // ==========================================
      // API: /api/knowledge (Enciclopédia & Wiki de Segurança)
      // ==========================================
      if (pathname === "/api/knowledge" && req.method === "GET") {
        const rateCheck = checkRateLimit(clientIp, 60, 60000); // 60 req/min para leitura
        res.setHeader("X-RateLimit-Limit", "60");
        res.setHeader("X-RateLimit-Remaining", String(rateCheck.remaining));
        res.setHeader("X-RateLimit-Reset", String(Math.floor(rateCheck.resetTime / 1000)));

        if (!rateCheck.allowed) {
          res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds || 30));
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido. Aguarde antes de tentar novamente." }));
          return;
        }

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ total: KNOWLEDGE_BASE.length, items: KNOWLEDGE_BASE }));
        return;
      }

      // ==========================================
      // API: /api/feed (Feed de Vulnerabilidades Recentes & Validadas)
      // ==========================================
      if (pathname === "/api/feed" && req.method === "GET") {
        const rateCheck = checkRateLimit(clientIp, 30, 60000);
        res.setHeader("X-RateLimit-Limit", "30");
        res.setHeader("X-RateLimit-Remaining", String(rateCheck.remaining));
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }

        let loaded = loadThreatFeed();
        if (parsedUrl.searchParams.get("sync") === "1") {
          const syncRes = await syncThreatFeed();
          if (syncRes.success) loaded = loadThreatFeed();
        }

        const daysRaw = parsedUrl.searchParams.get("days");
        const limitRaw = parsedUrl.searchParams.get("limit");
        const minSevRaw = (parsedUrl.searchParams.get("minSeverity") || "").toUpperCase();
        const items = filterThreatFeed(loaded.cache.items, {
          sinceDays: daysRaw ? parseInt(daysRaw, 10) || undefined : undefined,
          validatedOnly: parsedUrl.searchParams.get("validated") === "1",
          exploitedOnly: parsedUrl.searchParams.get("exploited") === "1",
          minSeverity:
            minSevRaw === "CRITICAL" || minSevRaw === "HIGH" || minSevRaw === "MEDIUM" || minSevRaw === "LOW"
              ? minSevRaw
              : undefined,
          ecosystem: parsedUrl.searchParams.get("ecosystem") || undefined,
          query: parsedUrl.searchParams.get("query") || undefined,
          limit: limitRaw ? parseInt(limitRaw, 10) || 25 : 25,
        });

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            source: loaded.source,
            updatedAt: loaded.cache.updatedAt,
            sourcesHealth: loaded.cache.sourcesHealth,
            total: items.length,
            items,
          })
        );
        return;
      }

      // ==========================================
      // API: /api/audit (Auditoria de Borda - Limite Rígido Anti-Bot)
      // ==========================================
      if (pathname === "/api/audit" && req.method === "POST") {
        // Limite de 10 auditorias por minuto por IP para evitar spam de bots e exaustão
        const rateCheck = checkRateLimit(clientIp, 10, 60000);
        res.setHeader("X-RateLimit-Limit", "10");
        res.setHeader("X-RateLimit-Remaining", String(rateCheck.remaining));
        res.setHeader("X-RateLimit-Reset", String(Math.floor(rateCheck.resetTime / 1000)));

        if (!rateCheck.allowed) {
          res.setHeader("Retry-After", String(rateCheck.retryAfterSeconds || 30));
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: `🛡️ Limite de requisições excedido (${rateCheck.retryAfterSeconds}s de cooldown). Para mitigar ataques de bots e abusos, aguarde alguns segundos antes de disparar outra auditoria.`,
            }),
          );
          return;
        }

        let body = "";
        req.on("data", (chunk) => {
          body += chunk;
          if (body.length > 50000) req.destroy();
        });

        req.on("end", async () => {
          try {
            const { url, acceptedTerms, apiKey, aiProvider } = JSON.parse(body || "{}");

            if (!acceptedTerms) {
              res.writeHead(403, { "Content-Type": "application/json" });
              res.end(
                JSON.stringify({
                  error: "É obrigatório aceitar os Termos de Uso e Isenção de Responsabilidade para prosseguir.",
                }),
              );
              return;
            }

            let targetUrl = typeof url === "string" ? url.trim() : "";
            if (!targetUrl) {
              res.writeHead(400, { "Content-Type": "application/json" });
              res.end(
                JSON.stringify({
                  error: "URL inválida. Informe um domínio ou endereço web para a sondagem.",
                }),
              );
              return;
            }

            if (!targetUrl.startsWith("http://") && !targetUrl.startsWith("https://")) {
              targetUrl = `https://${targetUrl}`;
            }

            // 0. Escopo autorizado (chimeraguard.config.json: allowlist, blocklist, strictMode)
            const scope = validateTargetScope(targetUrl, loadObsidianConfig());
            if (!scope.allowed) {
              res.writeHead(403, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }));
              return;
            }

            // 1. Auditoria Universal de Protocolos e Cabeçalhos com Proteção de Socket
            let auditReport;
            try {
              auditReport = await auditUniversalEndpoint(targetUrl);
            } catch (scanErr: any) {
              res.writeHead(502, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: `Não foi possível conectar ao alvo: ${scanErr?.message || "Conexão recusada ou timeout."}` }));
              return;
            }

            // 2. Análise detalhada do CSP se presente
            let cspAnalysis = null;
            if (auditReport.securityHeaders.csp.value) {
              try {
                cspAnalysis = analyzeCspPolicy(auditReport.securityHeaders.csp.value);
              } catch (e) {
                console.warn("Aviso na análise de CSP:", e);
              }
            }

            // 3. Cálculo Detalhado e Pedagógico da Pontuação
            const earnedItems: Array<{ control: string; points: number; explanation: string; lesson: string }> = [];
            const missedItems: Array<{ control: string; lostPoints: number; risk: string; lesson: string }> = [];

            let score = 0;

            // HSTS
            if (auditReport.securityHeaders.hsts.present) {
              score += 20;
              earnedItems.push({
                control: "Strict-Transport-Security (HSTS)",
                points: 20,
                explanation: "Força conexões criptografadas via HTTPS e impede downgrade para HTTP inseguro.",
                lesson: "Garante que dados em trânsito e cookies de sessão não sejam interceptados em redes Wi-Fi públicas.",
              });
            } else {
              missedItems.push({
                control: "Strict-Transport-Security (HSTS)",
                lostPoints: 20,
                risk: "Ataques de Man-in-the-Middle (MitM) e SSL Stripping.",
                lesson: "Adicione 'Strict-Transport-Security: max-age=31536000; includeSubDomains' no seu servidor.",
              });
            }

            // X-Frame-Options
            if (auditReport.securityHeaders.xFrameOptions.present) {
              score += 20;
              earnedItems.push({
                control: "X-Frame-Options",
                points: 20,
                explanation: "Impede que o site seja renderizado dentro de <iframe> não autorizados.",
                lesson: "Elimina ataques de Clickjacking onde o usuário clica em botões invisíveis.",
              });
            } else {
              missedItems.push({
                control: "X-Frame-Options",
                lostPoints: 20,
                risk: "Clickjacking e sequestro de cliques de usuários autenticados.",
                lesson: "Configure 'X-Frame-Options: DENY' ou a diretiva CSP 'frame-ancestors 'none''.",
              });
            }

            // Content-Security-Policy
            if (auditReport.securityHeaders.csp.present) {
              const pts = auditReport.securityHeaders.csp.isReportOnly ? 15 : 25;
              score += pts;
              earnedItems.push({
                control: auditReport.securityHeaders.csp.isReportOnly ? "Content-Security-Policy (Report-Only)" : "Content-Security-Policy (Bloqueante)",
                points: pts,
                explanation: auditReport.securityHeaders.csp.isReportOnly
                  ? "CSP ativo em modo de telemetria e observação."
                  : "CSP ativo bloqueando ativamente carregamento de scripts não autorizados.",
                lesson: "É a barreira mais importante contra injeção de scripts (XSS) e vazamento de dados.",
              });
            } else {
              missedItems.push({
                control: "Content-Security-Policy (CSP)",
                lostPoints: 25,
                risk: "Cross-Site Scripting (XSS) e execução de scripts de terceiros maliciosos.",
                lesson: "Defina um CSP restringindo 'script-src' e 'default-src' para origens confiáveis.",
              });
            }

            // X-Content-Type-Options
            if (auditReport.securityHeaders.xContentTypeOptions.present) {
              score += 15;
              earnedItems.push({
                control: "X-Content-Type-Options: nosniff",
                points: 15,
                explanation: "Obriga o navegador a respeitar o MIME Type enviado pelo servidor.",
                lesson: "Impede que arquivos de imagem ou texto sejam executados como código JavaScript.",
              });
            } else {
              missedItems.push({
                control: "X-Content-Type-Options",
                lostPoints: 15,
                risk: "MIME-type Confusion e execução de arquivos não executáveis.",
                lesson: "Adicione 'X-Content-Type-Options: nosniff' nas respostas do servidor.",
              });
            }

            // Permissions-Policy
            if (auditReport.securityHeaders.permissionsPolicy.present) {
              score += 10;
              earnedItems.push({
                control: "Permissions-Policy",
                points: 10,
                explanation: "Restringe explicitamente recursos de hardware (câmera, microfone, GPS).",
                lesson: "Garante privacidade e impede que scripts de terceiros acessem hardware sem permissão.",
              });
            } else {
              missedItems.push({
                control: "Permissions-Policy",
                lostPoints: 10,
                risk: "Acesso inadvertido a hardware e APIs do navegador por scripts de anúncios/terceiros.",
                lesson: "Configure 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.",
              });
            }

            // Referrer-Policy
            if (auditReport.securityHeaders.referrerPolicy.present) {
              score += 5;
              earnedItems.push({
                control: "Referrer-Policy",
                points: 5,
                explanation: "Controla quanto da URL atual é vazada ao clicar em links externos.",
                lesson: "Evita o vazamento de tokens de sessão ou dados sensíveis presentes na URL.",
              });
            }

            // COOP
            if (auditReport.securityHeaders.coop.present) {
              score += 5;
              earnedItems.push({
                control: "Cross-Origin-Opener-Policy (COOP)",
                points: 5,
                explanation: "Isola o contexto de navegação e memória contra ataques Spectre e XS-Leaks.",
                lesson: "Garante que outras abas não possam interagir com o DOM da sua aplicação.",
              });
            }

            score = Math.min(100, score);

            let grade = "F";
            let gradeVerdict = "Crítico: Múltiplas vulnerabilidades de borda abertas. Requer atenção imediata.";
            if (score >= 85) {
              grade = "A+";
              gradeVerdict = "Excelente: Configuração de segurança de nível corporativo e DevSecOps moderno.";
            } else if (score >= 70) {
              grade = "A";
              gradeVerdict = "Bom: A maioria das defesas está ativa, restando apenas ajustes finos.";
            } else if (score >= 50) {
              grade = "B";
              gradeVerdict = "Médio / Regular: Protegido na camada de rede (HTTPS), mas vulnerável no navegador.";
            } else if (score >= 30) {
              grade = "C";
              gradeVerdict = "Fraco: Faltam cabeçalhos essenciais contra XSS e Clickjacking.";
            }

            // 4. Execução do CyberBrain com IA Selecionada pelo Usuário ou Fallback Cognitivo Seguro
            let aiProviderName = "Google Gemini 3 Flash";
            let customAiText: string | null = null;
            const effectiveGeminiKey = apiKey || process.env.GEMINI_API_KEY;

            try {
              if ((aiProvider === "gemini" || (!aiProvider && process.env.GEMINI_API_KEY)) && effectiveGeminiKey) {
                aiProviderName = "Google Gemini 3 Flash";
                const gemini = new GeminiProvider(effectiveGeminiKey);
                const aiPrompt = `Analise a segurança de ${url}. Score: ${score}/100 (${grade}). Controles Ausentes: ${missedItems.map((m) => m.control).join(", ")}. Controles Ativos: ${earnedItems.map((e) => e.control).join(", ")}. Forneça um parecer didático em 3 parágrafos curtos explicando o que o desenvolvedor deve aprender e como corrigir.`;
                customAiText = await gemini.generateResponse([
                  { role: "system", content: CYBERBRAIN_SYSTEM_PROMPT },
                  { role: "user", content: aiPrompt },
                ]);
              } else if (aiProvider === "ollama") {
                aiProviderName = "Ollama Local (DeepSeek/Llama)";
                const ollama = new OllamaLocalProvider();
                customAiText = await ollama.generateResponse([
                  { role: "system", content: CYBERBRAIN_SYSTEM_PROMPT },
                  { role: "user", content: `Analise a segurança de ${url}. Score: ${score}/100.` },
                ]);
              }
            } catch (aiErr: any) {
              console.warn("⚠️ [CYBERBRAIN]: IA externa indisponível ou com pico de demanda. Ativando Motor Cognitivo Embutido...");
              aiProviderName = "Motor Cognitivo Embutido (Fallback Seguro)";
              const simulator = new BuiltinCognitiveSimulator();
              const simResponse = await simulator.generateResponse([
                { role: "user", content: `Auditoria de ${url}` },
              ]);
              try {
                const parsed = JSON.parse(simResponse);
                customAiText = `📌 Diagnóstico Cognitivo: ${parsed.cognitiveDiagnosis.threatAssessment}\n\n💡 Análise Técnica: ${parsed.cognitiveDiagnosis.deepAnalysis}`;
              } catch {
                customAiText = null;
              }
            }

            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                url: auditReport.targetUrl,
                httpStatus: auditReport.httpStatus,
                serverDetected: auditReport.serverDetected,
                frameworkDetected: auditReport.frameworkDetected,
                score,
                grade,
                gradeVerdict,
                scoreBreakdown: {
                  earnedItems,
                  missedItems,
                  totalEarned: score,
                },
                securityHeaders: auditReport.securityHeaders,
                burpInspection: auditReport.burpInspection,
                attackChain: auditReport.attackChain,
                cspAnalysis,
                aiAnalysis: {
                  providerUsed: aiProviderName,
                  customAnalysis: customAiText,
                },
                remediationSnippets: auditReport.remediationSnippets,
                timestamp: new Date().toISOString(),
              }),
            );
          } catch (err: any) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: err?.message || "Erro interno ao processar a auditoria." }));
          }
        });
        return;
      }

      // ==========================================
      // API: /api/workspace (Visão Geral Ops & Tasks)
      // ==========================================
      if (pathname === "/api/workspace" && req.method === "GET") {
        const rateCheck = checkRateLimit(clientIp, 60, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        const overview = getWorkspaceOverview({ baseDir, config: options?.config });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(overview));
        return;
      }

      // ==========================================
      // API: /api/assets (Asset Graph + Coverage Matrix)
      // ==========================================
      if (pathname === "/api/assets" && req.method === "GET") {
        const rateCheck = checkRateLimit(clientIp, 60, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        const assetGraph = loadAssetGraph(baseDir);
        const expGraphs = listExplorationGraphs(baseDir);
        const coverage = computeCoverageMatrix(assetGraph, expGraphs);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ assetGraph, coverage }));
        return;
      }

      // ==========================================
      // API: /api/tasks (Listar & Criar Tarefas)
      // ==========================================
      if (pathname === "/api/tasks" && req.method === "GET") {
        const rateCheck = checkRateLimit(clientIp, 60, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        const includeArchived = parsedUrl.searchParams.get("archived") === "1";
        const tasks = listTasks({ baseDir, includeArchived });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ total: tasks.length, tasks }));
        return;
      }

      if (pathname === "/api/tasks" && req.method === "POST") {
        const rateCheck = checkRateLimit(clientIp, 20, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        try {
          const payload = await readJsonBody(req);
          const category = (typeof payload.category === "string" ? payload.category : "web-edge") as TaskCategory;
          const target = typeof payload.target === "string" ? payload.target.trim() : "";
          const secondaryUrl = typeof payload.secondaryUrl === "string" ? payload.secondaryUrl.trim() : undefined;
          const isExternalTarget =
            category === "recon" ||
            category === "web-edge" ||
            category === "api-hardening" ||
            category === "red-team" ||
            category === "purple-exercise" ||
            category === "custom" ||
            Boolean(secondaryUrl);

          if (isExternalTarget && payload.acceptedTerms !== true) {
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                error: "É obrigatório aceitar os Termos de Uso e Escopo Autorizado para alvos externos.",
              })
            );
            return;
          }

          const config = options?.config ?? loadObsidianConfig();
          if (isExternalTarget && target) {
            const scope = validateTargetScope(target, config);
            if (!scope.allowed) {
              res.writeHead(403, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }));
              return;
            }
          }

          const engines = Array.isArray(payload.engines)
            ? (payload.engines.filter((e: unknown): e is string => typeof e === "string") as TaskEngineId[])
            : undefined;

          let task = createTask(
            {
              category,
              target,
              name: typeof payload.name === "string" ? payload.name : undefined,
              goal: typeof payload.goal === "string" ? payload.goal : undefined,
              engines,
              secondaryUrl,
              autoExpand: typeof payload.autoExpand === "boolean" ? payload.autoExpand : true,
              requireApprovalForActive:
                typeof payload.requireApprovalForActive === "boolean"
                  ? payload.requireApprovalForActive
                  : true,
            },
            { baseDir, config }
          );

          if (payload.runImmediately === true) {
            task = await runTask(task.id, {
              baseDir,
              config,
              autoApproveActive: payload.autoApproveActive === true,
              engineExecutors: options?.engineExecutors,
              onEvent: publishTaskEvent,
            });
          }

          const explorationGraph = loadExplorationGraph(task.id, baseDir);
          res.writeHead(201, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ task, explorationGraph }));
        } catch (err: any) {
          const msg = err?.message || "Erro ao criar tarefa.";
          const status = /Scope|bloqueado|allowlist/i.test(msg) ? 403 : 400;
          res.writeHead(status, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: msg }));
        }
        return;
      }

      // ==========================================
      // API: /api/graph/* (Dijkstra, Chokepoints, What-If, Blast Radius)
      // ==========================================
      if (pathname === "/api/graph/analysis" && req.method === "GET") {
        const rateCheck = checkRateLimit(clientIp, 60, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        const taskIdFilter = parsedUrl.searchParams.get("taskId") || undefined;
        const assetGraph = loadAssetGraph(baseDir);
        const tasks = listTasks({ baseDir, includeArchived: false });
        const model = buildRiskGraphFromWorkspace({ assetGraph, tasks, taskIdFilter });
        const attackPaths = computeShortestAttackPaths(model, 5);
        const chokepoints = computeChokepoints(model, attackPaths);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ model, attackPaths, chokepoints }));
        return;
      }

      if (pathname === "/api/graph/what-if" && req.method === "POST") {
        const rateCheck = checkRateLimit(clientIp, 60, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        try {
          const payload = await readJsonBody(req);
          const taskIdFilter = typeof payload.taskId === "string" ? payload.taskId : undefined;
          const mitigateNodeIds = Array.isArray(payload.mitigateNodeIds)
            ? payload.mitigateNodeIds.filter((x: unknown): x is string => typeof x === "string")
            : [];
          const model = buildRiskGraphFromWorkspace({
            assetGraph: loadAssetGraph(baseDir),
            tasks: listTasks({ baseDir, includeArchived: false }),
            taskIdFilter,
          });
          const simulation = simulateWhatIf(model, mitigateNodeIds);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ simulation }));
        } catch (err: any) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: err?.message || "Erro na simulação What-If." }));
        }
        return;
      }

      if (pathname === "/api/graph/blast-radius" && req.method === "POST") {
        const rateCheck = checkRateLimit(clientIp, 60, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        try {
          const payload = await readJsonBody(req);
          const taskIdFilter = typeof payload.taskId === "string" ? payload.taskId : undefined;
          const nodeId = typeof payload.nodeId === "string" ? payload.nodeId : "internet";
          const model = buildRiskGraphFromWorkspace({
            assetGraph: loadAssetGraph(baseDir),
            tasks: listTasks({ baseDir, includeArchived: false }),
            taskIdFilter,
          });
          const blastRadius = computeBlastRadius(model, nodeId);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ blastRadius }));
        } catch (err: any) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: err?.message || "Erro ao calcular Blast Radius." }));
        }
        return;
      }

      // ==========================================
      // API: /api/logs (Trilha OCSF SHA-256)
      // ==========================================
      if (pathname === "/api/logs" && req.method === "GET") {
        const rateCheck = checkRateLimit(clientIp, 60, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        const limitRaw = parsedUrl.searchParams.get("limit");
        const limit = limitRaw ? Math.min(200, Math.max(1, parseInt(limitRaw, 10) || 40)) : 40;
        const verification = verifyAuditLogChain({ baseDir });
        const events = readOcsfAuditEvents({ baseDir, limit });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ verification, total: events.length, events }));
        return;
      }

      // ==========================================
      // API: /api/red-probe (Sondagem Red Team Direta LGPD-Safe)
      // ==========================================
      if (pathname === "/api/red-probe" && req.method === "POST") {
        const rateCheck = checkRateLimit(clientIp, 15, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        try {
          const payload = await readJsonBody(req);
          if (payload.acceptedTerms !== true) {
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                error: "Confirmação explícita de autorização (acceptedTerms) obrigatória pela LGPD & Lei 12.737/2012.",
              })
            );
            return;
          }
          let targetUrl = typeof payload.url === "string" ? payload.url.trim() : "";
          if (!targetUrl) {
            res.writeHead(400, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Informe uma URL alvo válida." }));
            return;
          }
          if (!targetUrl.startsWith("http://") && !targetUrl.startsWith("https://")) {
            targetUrl = `https://${targetUrl}`;
          }

          const config = options?.config ?? loadObsidianConfig();
          const scope = validateTargetScope(targetUrl, config);
          if (!scope.allowed) {
            res.writeHead(403, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }));
            return;
          }

          const probes = Array.isArray(payload.probes)
            ? payload.probes.filter((p: unknown): p is string => typeof p === "string")
            : ["api", "web", "rate"];
          const probeOpts = {
            config,
            authorizedConfirmed: true,
            legalBasis: (typeof payload.legalBasis === "string"
              ? payload.legalBasis
              : "OWNER_CONSENT") as LgpdLegalBasis,
            baseDir,
            fetchImpl: options?.fetchImpl,
            authTokenA: typeof payload.authTokenA === "string" ? payload.authTokenA : undefined,
            authTokenB: typeof payload.authTokenB === "string" ? payload.authTokenB : undefined,
            burstCount: typeof payload.burstCount === "number" ? payload.burstCount : undefined,
          };

          const reports: RedProbeReport[] = [];
          if (probes.includes("api") || probes.includes("api-probe")) {
            reports.push(await runApiBoundaryProbe(targetUrl, probeOpts));
          }
          if (probes.includes("web") || probes.includes("web-probe")) {
            reports.push(await runWebCanaryProbe(targetUrl, probeOpts));
          }
          if (probes.includes("rate") || probes.includes("rate-probe")) {
            reports.push(await runRateLimitResilienceProbe(targetUrl, probeOpts));
          }

          const scorecard = buildPurpleTeamScorecard({ target: targetUrl, redReports: reports });
          const sigmaBundleYaml = exportSigmaBundleYaml(scorecard.countermeasures);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ reports, scorecard, sigmaBundleYaml }));
        } catch (err: any) {
          const msg = err?.message || "Erro na sondagem Red Team.";
          const status = /SCOPE|AUTHORIZATION/i.test(msg) ? 403 : 400;
          res.writeHead(status, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: msg }));
        }
        return;
      }

      // ==========================================
      // API: /api/lab/* (Cyber-Lab Local 127.0.0.1 Controlado)
      // ==========================================
      if (pathname === "/api/lab/status" && req.method === "GET") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            running: Boolean(activeLab),
            url: activeLab?.url ?? null,
            port: activeLab?.port ?? null,
            hardened: activeLab?.instance.isHardened() ?? false,
          })
        );
        return;
      }

      if (pathname === "/api/lab/start" && req.method === "POST") {
        try {
          const payload = await readJsonBody(req);
          if (activeLab) {
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                running: true,
                url: activeLab.url,
                port: activeLab.port,
                hardened: activeLab.instance.isHardened(),
              })
            );
            return;
          }

          const instance = createControlledLabServer({ hardened: payload.hardened === true });
          const desiredPort = payload.ephemeral === true ? 0 : Number(payload.port || 4040);

          const listenLab = (portToTry: number): Promise<number> =>
            new Promise((resolve, reject) => {
              const onErr = (err: NodeJS.ErrnoException) => {
                if (err.code === "EADDRINUSE" && portToTry !== 0) {
                  resolve(listenLab(0));
                } else {
                  reject(err);
                }
              };
              instance.server.once("error", onErr);
              instance.server.listen(portToTry, "127.0.0.1", () => {
                instance.server.removeListener("error", onErr);
                const addr = instance.server.address() as { port: number };
                resolve(addr.port);
              });
            });

          const boundPort = await listenLab(desiredPort);
          const url = `http://127.0.0.1:${boundPort}`;
          activeLab = { instance, port: boundPort, url };
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              running: true,
              url,
              port: boundPort,
              hardened: instance.isHardened(),
            })
          );
        } catch (err: any) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: err?.message || "Falha ao iniciar Cyber-Lab local." }));
        }
        return;
      }

      if (pathname === "/api/lab/mode" && req.method === "POST") {
        if (!activeLab) {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Cyber-Lab local não está em execução." }));
          return;
        }
        const payload = await readJsonBody(req);
        activeLab.instance.setHardened(Boolean(payload.hardened));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            running: true,
            url: activeLab.url,
            port: activeLab.port,
            hardened: activeLab.instance.isHardened(),
          })
        );
        return;
      }

      if (pathname === "/api/lab/stop" && req.method === "POST") {
        if (activeLab) {
          const toClose = activeLab.instance.server;
          activeLab = null;
          await new Promise<void>((resolve) => toClose.close(() => resolve()));
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ running: false, url: null, port: null, hardened: false }));
        return;
      }

      // ==========================================
      // API: /api/blue-rules (Gerador de Regras Blue Team)
      // ==========================================
      if (pathname === "/api/blue-rules" && req.method === "POST") {
        const rateCheck = checkRateLimit(clientIp, 30, 60000);
        if (!rateCheck.allowed) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
          return;
        }
        try {
          const payload = await readJsonBody(req);
          const taskId = typeof payload.taskId === "string" ? payload.taskId : undefined;
          const rawFindings = taskId
            ? getTask(taskId, { baseDir })?.findings ?? []
            : Array.isArray(payload.findings)
              ? payload.findings
              : [];
          const countermeasures = rawFindings.map((f: any) =>
            generateBlueCountermeasureForFinding({
              category: String(f.category || "EDGE_HEADER"),
              title: String(f.title || "Security Finding"),
              severity: f.severity,
              cwe: f.cwe,
            })
          );
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              total: countermeasures.length,
              countermeasures,
              sigmaBundleYaml: exportSigmaBundleYaml(countermeasures),
            })
          );
        } catch (err: any) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: err?.message || "Erro ao gerar regras Blue Team." }));
        }
        return;
      }

      // ==========================================
      // API: /api/tasks/:id/* (Detalhes, Run, Approve, Retest, Pause, Archive, Purple, SSE)
      // ==========================================
      const taskRouteMatch = pathname.match(/^\/api\/tasks\/([a-zA-Z0-9_-]+)(?:\/(run|approve|retest|pause|archive|purple|stream))?$/);
      if (taskRouteMatch) {
        const taskId = taskRouteMatch[1];
        const action = taskRouteMatch[2];
        const config = options?.config ?? loadObsidianConfig();

        if (action === "purple" && req.method === "GET") {
          try {
            const scorecard = getTaskPurpleScorecard(taskId, { baseDir });
            res.writeHead(200, { "Content-Type": "application/json" });
            res.end(
              JSON.stringify({
                scorecard,
                sigmaBundleYaml: exportSigmaBundleYaml(scorecard.countermeasures),
              })
            );
          } catch (err: any) {
            res.writeHead(404, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: err?.message || "Tarefa não encontrada." }));
          }
          return;
        }

        if (!action && req.method === "GET") {
          const task = getTask(taskId, { baseDir });
          if (!task) {
            res.writeHead(404, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: `Tarefa não encontrada: ${taskId}` }));
            return;
          }
          const explorationGraph = loadExplorationGraph(taskId, baseDir);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ task, explorationGraph }));
          return;
        }

        if (action === "stream" && req.method === "GET") {
          const task = getTask(taskId, { baseDir });
          if (!task) {
            res.writeHead(404, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: `Tarefa não encontrada: ${taskId}` }));
            return;
          }
          res.writeHead(200, {
            "Content-Type": "text/event-stream",
            "Cache-Control": "no-cache",
            Connection: "keep-alive",
          });
          res.write(`event: snapshot\ndata: ${JSON.stringify(task)}\n\n`);
          let subs = taskSubscribers.get(taskId);
          if (!subs) {
            subs = new Set();
            taskSubscribers.set(taskId, subs);
          }
          subs.add(res);
          req.on("close", () => {
            subs?.delete(res);
            if (subs && subs.size === 0) taskSubscribers.delete(taskId);
          });
          return;
        }

        if (req.method === "POST") {
          const rateCheck = checkRateLimit(clientIp, 30, 60000);
          if (!rateCheck.allowed) {
            res.writeHead(429, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Limite de requisições excedido." }));
            return;
          }
          try {
            const payload = await readJsonBody(req);
            if (action === "run") {
              const task = await runTask(taskId, {
                baseDir,
                config,
                autoApproveActive: payload.autoApproveActive === true,
                offline: payload.offline === true,
                engineExecutors: options?.engineExecutors,
                onEvent: publishTaskEvent,
              });
              const explorationGraph = loadExplorationGraph(taskId, baseDir);
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ task, explorationGraph }));
              return;
            }
            if (action === "approve") {
              const stepIds = Array.isArray(payload.stepIds) ? payload.stepIds : "all";
              let task = approveTaskSteps(taskId, stepIds, { baseDir });
              if (payload.runAfter === true) {
                task = await runTask(taskId, {
                  baseDir,
                  config,
                  engineExecutors: options?.engineExecutors,
                  onEvent: publishTaskEvent,
                });
              }
              const explorationGraph = loadExplorationGraph(taskId, baseDir);
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ task, explorationGraph }));
              return;
            }
            if (action === "retest") {
              const findingIds = Array.isArray(payload.findingIds) ? payload.findingIds : undefined;
              const result = await retestTask(taskId, {
                baseDir,
                config,
                findingIds,
                offline: payload.offline === true,
                engineExecutors: options?.engineExecutors,
                onEvent: publishTaskEvent,
              });
              const explorationGraph = loadExplorationGraph(taskId, baseDir);
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ ...result, explorationGraph }));
              return;
            }
            if (action === "pause") {
              const task = pauseTask(taskId, { baseDir });
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ task }));
              return;
            }
            if (action === "archive") {
              const task = archiveTask(taskId, { baseDir });
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ task }));
              return;
            }
          } catch (err: any) {
            const msg = err?.message || "Erro ao executar ação na tarefa.";
            const status = /não encontrada/i.test(msg) ? 404 : 400;
            res.writeHead(status, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: msg }));
            return;
          }
        }
      }

      // ==========================================
      // Servir Arquivos Estáticos da Pasta /public (ou HTML embutido via SEA)
      // ==========================================
      let filePath = path.join(publicDir, pathname === "/" ? "index.html" : pathname);

      if (!filePath.startsWith(publicDir)) {
        res.writeHead(403);
        res.end("Acesso proibido.");
        return;
      }

      if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        filePath = path.join(publicDir, "index.html");
      }

      if (!fs.existsSync(filePath) && embeddedHtml) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(embeddedHtml);
        return;
      }

      const ext = path.extname(filePath).toLowerCase();
      const mimeTypes: Record<string, string> = {
        ".html": "text/html; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8",
        ".json": "application/json",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".svg": "image/svg+xml",
      };

      const contentType = mimeTypes[ext] || "application/octet-stream";
      fs.readFile(filePath, (err, content) => {
        if (err) {
          if (embeddedHtml) {
            res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
            res.end(embeddedHtml);
          } else {
            res.writeHead(404);
            res.end("Arquivo não encontrado.");
          }
        } else {
          res.writeHead(200, { "Content-Type": contentType });
          res.end(content);
        }
      });
    } catch (criticalErr: any) {
      console.warn("⚠️ [CRITICAL SERVER SHIELD]:", criticalErr);
      try {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Erro interno no servidor." }));
      } catch {}
    }
  });

  server.on("close", () => {
    if (activeLab) {
      try {
        activeLab.instance.server.close();
      } catch {}
      activeLab = null;
    }
  });

  return { server, port: PORT };
}

function openUrlInDefaultBrowser(url: string): void {
  try {
    if (process.platform === "win32") {
      spawn("cmd", ["/c", "start", "", url], { detached: true, stdio: "ignore" }).unref();
    } else if (process.platform === "darwin") {
      spawn("open", [url], { detached: true, stdio: "ignore" }).unref();
    } else {
      spawn("xdg-open", [url], { detached: true, stdio: "ignore" }).unref();
    }
  } catch {
    // Non-fatal if headless environment
  }
}

/**
 * Starts the ChimeraGuard local dashboard server (with automatic port fallback and optional browser launch).
 */
export async function startDashboardServer(options?: {
  port?: number;
  host?: string;
  baseDir?: string;
  openBrowser?: boolean;
  embeddedIndexHtml?: string;
}): Promise<{ server: http.Server; port: number; url: string }> {
  const host = options?.host ?? "127.0.0.1";
  const initialPort = options?.port ?? (Number(process.env.PORT) || 3333);

  const tryListen = (port: number, attempt: number): Promise<{ server: http.Server; port: number; url: string }> =>
    new Promise((resolve, reject) => {
      const { server } = createWebServer({
        baseDir: options?.baseDir,
        embeddedIndexHtml: options?.embeddedIndexHtml,
      });

      const onError = (err: NodeJS.ErrnoException) => {
        if (err.code === "EADDRINUSE" && attempt < 20) {
          resolve(tryListen(port + 1, attempt + 1));
        } else {
          reject(err);
        }
      };

      server.once("error", onError);
      server.listen(port, host, () => {
        server.removeListener("error", onError);
        const url = `http://${host}:${port}`;
        console.log("\n╔══════════════════════════════════════════════════════════════════════╗");
        console.log("║    🛡️  CHIMERAGUARD // STANDALONE RED/BLUE OPS CONSOLE ONLINE!        ║");
        console.log("╠══════════════════════════════════════════════════════════════════════╣");
        console.log(`║    👉 Console URL: ${url.padEnd(48)}║`);
        console.log("║    ⚖️  LGPD Privacy-by-Design & ScopeGuard Active                    ║");
        console.log("║    🎯 Tabs: Scanner | Ops & Tasks | Purple Scorecard | CLI | Wiki    ║");
        console.log("╚══════════════════════════════════════════════════════════════════════╝\n");
        if (options?.openBrowser) {
          openUrlInDefaultBrowser(url);
        }
        resolve({ server, port, url });
      });
    });

  return tryListen(initialPort, 0);
}
