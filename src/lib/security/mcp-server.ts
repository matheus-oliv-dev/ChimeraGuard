/**
 * ChimeraGuard Native MCP Server (`chimeraguard mcp`)
 * Implementação zero-dependência do Model Context Protocol (JSON-RPC 2.0 sobre stdio)
 * para permitir que agentes de IA consultem ferramentas confiáveis de cibersegurança.
 */

import readline from "node:readline";
import { runPolyglotAudit } from "../../agents/polyglot/engine.ts";
import {
  auditUniversalEndpoint,
  type UniversalAuditReport,
} from "../../scanner/universal-web-scanner.ts";
import { loadObsidianConfig, type ObsidianConfig } from "../config/obsidian-config.ts";
import { auditProjectDependencies } from "./dependency-supply-chain-analyzer.ts";
import { auditProjectInfra } from "./infra-iac-analyzer.ts";
import { auditDatabaseSecurity } from "./internal-agents-analyzer.ts";
import { auditRepoTrust } from "./repo-trust-analyzer.ts";
import { generateCycloneDxSbom } from "./sbom-generator.ts";
import { validateTargetScope } from "./scope-guard.ts";
import { runUnifiedSquadAudit, type SquadAgentId } from "./squad-orchestrator.ts";
import { syncThreatIntelDb } from "./threat-intel-db.ts";
import { appendOcsfAuditEvent } from "./ocsf-audit-logger.ts";
import {
  filterThreatFeed,
  loadThreatFeed,
  syncThreatFeed,
  type FeedSourceId,
} from "./threat-feed-aggregator.ts";
import {
  approveTaskSteps,
  createTask,
  getTask,
  getTaskPurpleScorecard,
  listTasks,
  retestTask,
  runTask,
  type TaskCategory,
  type TaskEngineExecutorMap,
  type TaskEngineId,
  type TaskStatus,
} from "./task-engine.ts";
import {
  computeCoverageMatrix,
  listExplorationGraphs,
  loadAssetGraph,
  queryAssetContext,
} from "./dual-graph-engine.ts";
import {
  runApiBoundaryProbe,
  runRateLimitResilienceProbe,
  runWebCanaryProbe,
  type RedProbeReport,
} from "./red-team-prober.ts";
import {
  buildPurpleTeamScorecard,
  exportSigmaBundleYaml,
  generateBlueCountermeasureForFinding,
} from "./blue-team-rules.ts";
import type { LgpdLegalBasis } from "./lgpd-compliance-guard.ts";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export const CHIMERA_MCP_TOOLS: McpToolDefinition[] = [
  {
    name: "chimera_trust_check",
    description:
      "Auditoria de quarentena pré-execução: detecta .vscode/tasks.json maliciosas, prompt injection em regras de IA, MCPs suspeitos, Unicode Trojan Source e scripts trojan.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Diretório do repositório a inspecionar" },
        includeTests: { type: "boolean", description: "Incluir arquivos de teste" },
      },
      required: ["directory"],
    },
  },
  {
    name: "chimera_squad_audit",
    description:
      "Executa o Esquadrão Multi-Agente completo (Secrets, Code, Deps, Infra, DB, DOM, AI e opcionalmente Edge) com correlação cruzada de cadeias de ataque.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Diretório do projeto" },
        url: { type: "string", description: "URL opcional para auditoria de borda (Scope Guard)" },
        agents: { type: "array", items: { type: "string" } },
        offline: { type: "boolean" },
        includeDev: { type: "boolean" },
      },
      required: ["directory"],
    },
  },
  {
    name: "chimera_deps_audit",
    description:
      "Audita dependências (npm, pnpm, yarn, PyPI, Packagist, Go) no OSV.dev + CISA KEV e detecta typosquatting e lifecycle scripts maliciosos.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" },
        offline: { type: "boolean" },
        includeDev: { type: "boolean" },
      },
      required: ["directory"],
    },
  },
  {
    name: "chimera_infra_audit",
    description:
      "Audita Dockerfile, docker-compose, GitHub Actions, Kubernetes e Terraform em busca de containers root, script injection e ACLs públicas.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" },
      },
      required: ["directory"],
    },
  },
  {
    name: "chimera_db_audit",
    description:
      "Audita migrações SQL (RLS, GRANT ALL TO anon, SECURITY DEFINER) e chamadas Prisma $queryRawUnsafe.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" },
      },
      required: ["directory"],
    },
  },
  {
    name: "chimera_code_audit",
    description:
      "Executa o motor SAST poliglota (Python, PHP, Java, C#, Go, JS/TS, SQL).",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" },
        includeTests: { type: "boolean" },
      },
      required: ["directory"],
    },
  },
  {
    name: "chimera_sbom_generate",
    description:
      "Gera inventário SBOM padrão CycloneDX v1.5 com PURLs, hashes SHA-512 e vulnerabilidades VEX opcionais.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" },
        includeDev: { type: "boolean" },
        withVulns: { type: "boolean" },
        offline: { type: "boolean" },
      },
      required: ["directory"],
    },
  },
  {
    name: "chimera_edge_audit",
    description:
      "Audita cabeçalhos HTTP, CSP, HSTS, CORS, Cookies e cadeia MITRE ATT&CK de uma URL autorizada pelo Scope Guard.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "URL alvo autorizada" },
      },
      required: ["url"],
    },
  },
  {
    name: "chimera_update_threat_db",
    description:
      "Sincroniza a base viva local de ameaças (CISA KEV + endoflife.date) com verificação SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        customFeedUrl: { type: "string" },
      },
    },
  },
  {
    name: "chimera_threat_feed",
    description:
      "Consulta o feed atualizado de vulnerabilidades recentes (CISA KEV, GHSA, NVD 2.0, CISA RSS) com filtros de data, status de validação e ecossistema.",
    inputSchema: {
      type: "object",
      properties: {
        sync: { type: "boolean", description: "Força sincronização com fontes remotas" },
        offline: { type: "boolean", description: "Usa apenas cache local" },
        days: { type: "number", description: "Filtra últimos N dias" },
        validatedOnly: { type: "boolean", description: "Apenas falhas validadas/revisadas" },
        exploitedOnly: { type: "boolean", description: "Apenas falhas exploradas na natureza (KEV)" },
        minSeverity: { type: "string", enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW"] },
        ecosystem: { type: "string" },
        query: { type: "string" },
        sources: { type: "array", items: { type: "string" } },
        limit: { type: "number" },
      },
    },
  },
  {
    name: "chimera_task_create",
    description:
      "Cria uma tarefa stateful orientada a objetivo (recon, web-edge, api-hardening, code-sast, supply-chain, full-squad, custom) protegida por Scope Guard e opcionalmente já inicia a execução.",
    inputSchema: {
      type: "object",
      properties: {
        category: {
          type: "string",
          enum: ["recon", "web-edge", "api-hardening", "code-sast", "supply-chain", "full-squad", "custom"],
        },
        target: { type: "string", description: "URL, domínio, IP ou diretório alvo" },
        name: { type: "string" },
        goal: { type: "string" },
        engines: { type: "array", items: { type: "string" } },
        secondaryUrl: { type: "string" },
        autoExpand: { type: "boolean" },
        requireApprovalForActive: { type: "boolean" },
        autoRun: { type: "boolean" },
        autoApproveActive: { type: "boolean" },
        offline: { type: "boolean" },
      },
      required: ["category", "target"],
    },
  },
  {
    name: "chimera_task_list",
    description:
      "Lista tarefas de segurança persistidas no workspace com status, progresso, grade e quantidade de achados.",
    inputSchema: {
      type: "object",
      properties: {
        status: {
          type: "string",
          enum: ["queued", "running", "paused", "waiting_approval", "completed", "failed", "archived"],
        },
        includeArchived: { type: "boolean" },
      },
    },
  },
  {
    name: "chimera_task_run",
    description:
      "Executa ou retoma uma tarefa stateful (aprovando etapas ativas pendentes quando approveActiveSteps=true).",
    inputSchema: {
      type: "object",
      properties: {
        taskId: { type: "string" },
        approveActiveSteps: { type: "boolean" },
        offline: { type: "boolean" },
      },
      required: ["taskId"],
    },
  },
  {
    name: "chimera_task_retest",
    description:
      "Reexecuta apenas os engines ligados a achados em aberto para verificar correção (FIXED, STILL_OPEN, REGRESSED).",
    inputSchema: {
      type: "object",
      properties: {
        taskId: { type: "string" },
        findingIds: { type: "array", items: { type: "string" } },
        offline: { type: "boolean" },
      },
      required: ["taskId"],
    },
  },
  {
    name: "chimera_workspace_graph",
    description:
      "Consulta o Grafo Duplo (Asset Graph + Exploration Graph + Matriz de Cobertura + Próximos Checks Recomendados) ou o contexto bidirecional de um ativo específico.",
    inputSchema: {
      type: "object",
      properties: {
        assetId: { type: "string", description: "ID opcional do ativo para consulta bidirecional" },
      },
    },
  },
  {
    name: "chimera_red_probe",
    description:
      "Executa sondagem Red Team não-destrutiva (api-probe, web-probe, rate-probe) com ScopeGuard, atestado LGPD e sanitização obrigatória de PII.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "URL alvo autorizada" },
        probes: { type: "array", items: { type: "string" } },
        authorizedConfirmed: { type: "boolean", description: "Confirmação explícita de autorização" },
        legalBasis: {
          type: "string",
          enum: ["OWNER_CONSENT", "CONTRACTUAL_PENTEST", "LEGITIMATE_INTEREST_SELF_AUDIT"],
        },
        burstCount: { type: "number" },
      },
      required: ["url", "authorizedConfirmed"],
    },
  },
  {
    name: "chimera_blue_rules",
    description:
      "Gera contramedidas Blue Team determinísticas (Sigma YAML, Cloudflare WAF, ModSecurity, Nginx e teste de regressão) para uma tarefa ou lista de achados.",
    inputSchema: {
      type: "object",
      properties: {
        taskId: { type: "string" },
        findings: {
          type: "array",
          items: {
            type: "object",
            properties: {
              category: { type: "string" },
              title: { type: "string" },
              severity: { type: "string" },
              cwe: { type: "string" },
            },
          },
        },
      },
    },
  },
  {
    name: "chimera_purple_scorecard",
    description:
      "Retorna o Purple Team Scorecard (taxa de defesa Red vs Blue, cobertura MITRE ATT&CK, prontidão LGPD e bundle Sigma YAML) de uma tarefa.",
    inputSchema: {
      type: "object",
      properties: {
        taskId: { type: "string" },
      },
      required: ["taskId"],
    },
  },
];

function toolSuccess(data: unknown): { content: Array<{ type: "text"; text: string }> } {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
  };
}

function toolError(data: unknown): {
  isError: true;
  content: Array<{ type: "text"; text: string }>;
} {
  return {
    isError: true,
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
  };
}

/**
 * Processa uma mensagem JSON-RPC 2.0 do protocolo MCP.
 * Retorna `null` para notificações sem `id`.
 */
export async function handleMcpMessage(
  msg: JsonRpcRequest,
  options?: {
    config?: ObsidianConfig;
    version?: string;
    edgeAuditImpl?: (url: string) => Promise<UniversalAuditReport>;
    fetchImpl?: typeof fetch;
    enableAuditLog?: boolean;
    auditLogDir?: string;
    workspaceDir?: string;
    taskEngineExecutors?: TaskEngineExecutorMap;
  }
): Promise<JsonRpcResponse | null> {
  const id = msg.id ?? null;
  const version = options?.version ?? "2.0.0";
  const config = options?.config ?? loadObsidianConfig();

  if (msg.method === "notifications/initialized" || msg.id === undefined) {
    return null;
  }

  if (msg.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: {
          tools: {},
        },
        serverInfo: {
          name: "chimeraguard",
          version,
        },
      },
    };
  }

  if (msg.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (msg.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: CHIMERA_MCP_TOOLS,
      },
    };
  }

  if (msg.method === "tools/call") {
    const params = msg.params || {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const args = (params.arguments as Record<string, unknown> | undefined) || {};

    const emitMcpAudit = (statusId: 1 | 2, severityId: 1 | 3 | 4, message: string) => {
      if (options?.enableAuditLog !== true) return;
      try {
        appendOcsfAuditEvent(
          {
            activity_id: 1,
            activity_name: "MCP Tool Call",
            class_uid: 6003,
            class_name: "API Activity",
            severity_id: severityId,
            status_id: statusId,
            message,
            actor: {
              app_name: "chimeraguard-mcp",
              process: { name: "node", pid: process.pid },
            },
            resources: [
              {
                name: toolName,
                type: "MCPTool",
                uid: typeof args.directory === "string" ? args.directory : typeof args.url === "string" ? args.url : undefined,
              },
            ],
            metadata: { toolName },
          },
          { baseDir: options?.auditLogDir, productVersion: version }
        );
      } catch {
        // Non-fatal audit log failure
      }
    };

    try {
      const response = await (async (): Promise<JsonRpcResponse> => {
        switch (toolName) {
        case "chimera_trust_check": {
          const dir = typeof args.directory === "string" ? args.directory : ".";
          const includeTests = args.includeTests === true;
          return {
            jsonrpc: "2.0",
            id,
            result: toolSuccess(auditRepoTrust(dir, { excludeTests: !includeTests })),
          };
        }

        case "chimera_squad_audit": {
          const dir = typeof args.directory === "string" ? args.directory : ".";
          const url = typeof args.url === "string" ? args.url : undefined;
          if (url) {
            const scope = validateTargetScope(url, config);
            if (!scope.allowed) {
              return {
                jsonrpc: "2.0",
                id,
                result: toolError({ errorCode: scope.errorCode, reason: scope.reason }),
              };
            }
          }
          const agents = Array.isArray(args.agents)
            ? (args.agents.filter((a): a is string => typeof a === "string") as SquadAgentId[])
            : undefined;
          const report = await runUnifiedSquadAudit({
            targetDir: dir,
            targetUrl: url,
            agents,
            offline: args.offline === true,
            includeDev: args.includeDev !== false,
            config,
            fetchImpl: options?.fetchImpl,
            edgeAuditImpl: options?.edgeAuditImpl,
          });
          return { jsonrpc: "2.0", id, result: toolSuccess(report) };
        }

        case "chimera_deps_audit": {
          const dir = typeof args.directory === "string" ? args.directory : ".";
          const report = await auditProjectDependencies(dir, {
            offline: args.offline === true,
            includeDev: args.includeDev !== false,
            fetchImpl: options?.fetchImpl,
          });
          return { jsonrpc: "2.0", id, result: toolSuccess(report) };
        }

        case "chimera_infra_audit": {
          const dir = typeof args.directory === "string" ? args.directory : ".";
          return { jsonrpc: "2.0", id, result: toolSuccess(auditProjectInfra(dir)) };
        }

        case "chimera_db_audit": {
          const dir = typeof args.directory === "string" ? args.directory : ".";
          return { jsonrpc: "2.0", id, result: toolSuccess(auditDatabaseSecurity(dir)) };
        }

        case "chimera_code_audit": {
          const dir = typeof args.directory === "string" ? args.directory : ".";
          const includeTests = args.includeTests === true;
          return {
            jsonrpc: "2.0",
            id,
            result: toolSuccess(runPolyglotAudit(dir, { excludeTests: !includeTests })),
          };
        }

        case "chimera_sbom_generate": {
          const dir = typeof args.directory === "string" ? args.directory : ".";
          const includeDev = args.includeDev !== false;
          const withVulns = args.withVulns === true;
          const auditReport = withVulns
            ? await auditProjectDependencies(dir, {
                offline: args.offline === true,
                includeDev,
                fetchImpl: options?.fetchImpl,
              })
            : undefined;
          const bom = generateCycloneDxSbom(dir, {
            includeDev,
            toolVersion: version,
            auditReport,
          });
          return { jsonrpc: "2.0", id, result: toolSuccess(bom) };
        }

        case "chimera_edge_audit": {
          const url = typeof args.url === "string" ? args.url : "";
          if (!url) {
            return {
              jsonrpc: "2.0",
              id,
              result: toolError({ errorCode: "MISSING_URL", reason: "Parâmetro 'url' obrigatório." }),
            };
          }
          const scope = validateTargetScope(url, config);
          if (!scope.allowed) {
            return {
              jsonrpc: "2.0",
              id,
              result: toolError({ errorCode: scope.errorCode, reason: scope.reason }),
            };
          }
          const edgeFn = options?.edgeAuditImpl ?? auditUniversalEndpoint;
          const report = await edgeFn(url);
          return { jsonrpc: "2.0", id, result: toolSuccess(report) };
        }

        case "chimera_update_threat_db": {
          const customFeedUrl =
            typeof args.customFeedUrl === "string" ? args.customFeedUrl : undefined;
          const syncRes = await syncThreatIntelDb({
            customFeedUrl,
            fetchImpl: options?.fetchImpl,
          });
          return { jsonrpc: "2.0", id, result: toolSuccess(syncRes) };
        }

        case "chimera_threat_feed": {
          const shouldSync = args.sync === true;
          const offline = args.offline === true;
          let loaded = loadThreatFeed();
          let syncWarnings: string[] = [];
          if ((shouldSync || loaded.isStale) && !offline) {
            const syncRes = await syncThreatFeed({ fetchImpl: options?.fetchImpl });
            syncWarnings = syncRes.warnings;
            if (syncRes.success) {
              loaded = loadThreatFeed();
            }
          }
          const minSevRaw =
            typeof args.minSeverity === "string" ? args.minSeverity.toUpperCase() : undefined;
          const minSeverity =
            minSevRaw === "CRITICAL" ||
            minSevRaw === "HIGH" ||
            minSevRaw === "MEDIUM" ||
            minSevRaw === "LOW"
              ? minSevRaw
              : undefined;
          const sources = Array.isArray(args.sources)
            ? (args.sources.filter((s): s is string => typeof s === "string") as FeedSourceId[])
            : undefined;
          const items = filterThreatFeed(loaded.cache.items, {
            sinceDays: typeof args.days === "number" ? args.days : undefined,
            validatedOnly: args.validatedOnly === true,
            exploitedOnly: args.exploitedOnly === true,
            minSeverity,
            ecosystem: typeof args.ecosystem === "string" ? args.ecosystem : undefined,
            query: typeof args.query === "string" ? args.query : undefined,
            sources,
            limit: typeof args.limit === "number" ? args.limit : 15,
          });
          return {
            jsonrpc: "2.0",
            id,
            result: toolSuccess({
              source: loaded.source,
              updatedAt: loaded.cache.updatedAt,
              sourcesHealth: loaded.cache.sourcesHealth,
              totalMatched: items.length,
              warnings: syncWarnings,
              items,
            }),
          };
        }

        case "chimera_task_create": {
          const baseDir = options?.workspaceDir ?? options?.auditLogDir;
          const category = (typeof args.category === "string" ? args.category : "web-edge") as TaskCategory;
          const target = typeof args.target === "string" ? args.target : "";
          const engines = Array.isArray(args.engines)
            ? (args.engines.filter((e): e is string => typeof e === "string") as TaskEngineId[])
            : undefined;
          let task = createTask(
            {
              category,
              target,
              name: typeof args.name === "string" ? args.name : undefined,
              goal: typeof args.goal === "string" ? args.goal : undefined,
              engines,
              secondaryUrl: typeof args.secondaryUrl === "string" ? args.secondaryUrl : undefined,
              autoExpand: typeof args.autoExpand === "boolean" ? args.autoExpand : undefined,
              requireApprovalForActive:
                typeof args.requireApprovalForActive === "boolean"
                  ? args.requireApprovalForActive
                  : undefined,
            },
            { baseDir, config }
          );
          if (args.autoRun === true) {
            task = await runTask(task.id, {
              baseDir,
              config,
              offline: args.offline === true,
              autoApproveActive: args.autoApproveActive === true,
              enableAuditLog: options?.enableAuditLog,
              engineExecutors: options?.taskEngineExecutors,
            });
          }
          return { jsonrpc: "2.0", id, result: toolSuccess(task) };
        }

        case "chimera_task_list": {
          const baseDir = options?.workspaceDir ?? options?.auditLogDir;
          const status = typeof args.status === "string" ? (args.status as TaskStatus) : undefined;
          const tasks = listTasks({
            baseDir,
            status,
            includeArchived: args.includeArchived === true,
          });
          return { jsonrpc: "2.0", id, result: toolSuccess({ total: tasks.length, tasks }) };
        }

        case "chimera_task_run": {
          const baseDir = options?.workspaceDir ?? options?.auditLogDir;
          const taskId = typeof args.taskId === "string" ? args.taskId : "";
          if (!taskId) {
            return {
              jsonrpc: "2.0",
              id,
              result: toolError({ errorCode: "MISSING_TASK_ID", reason: "Parâmetro 'taskId' obrigatório." }),
            };
          }
          if (args.approveActiveSteps === true) {
            approveTaskSteps(taskId, "all", { baseDir });
          }
          const task = await runTask(taskId, {
            baseDir,
            config,
            offline: args.offline === true,
            autoApproveActive: args.approveActiveSteps === true,
            enableAuditLog: options?.enableAuditLog,
            engineExecutors: options?.taskEngineExecutors,
          });
          return { jsonrpc: "2.0", id, result: toolSuccess(task) };
        }

        case "chimera_task_retest": {
          const baseDir = options?.workspaceDir ?? options?.auditLogDir;
          const taskId = typeof args.taskId === "string" ? args.taskId : "";
          if (!taskId) {
            return {
              jsonrpc: "2.0",
              id,
              result: toolError({ errorCode: "MISSING_TASK_ID", reason: "Parâmetro 'taskId' obrigatório." }),
            };
          }
          const findingIds = Array.isArray(args.findingIds)
            ? args.findingIds.filter((f): f is string => typeof f === "string")
            : undefined;
          const result = await retestTask(taskId, {
            baseDir,
            config,
            findingIds,
            offline: args.offline === true,
            enableAuditLog: options?.enableAuditLog,
            engineExecutors: options?.taskEngineExecutors,
          });
          return { jsonrpc: "2.0", id, result: toolSuccess(result) };
        }

        case "chimera_workspace_graph": {
          const baseDir = options?.workspaceDir ?? options?.auditLogDir;
          const assetGraph = loadAssetGraph(baseDir);
          const expGraphs = listExplorationGraphs(baseDir);
          if (typeof args.assetId === "string" && args.assetId.trim()) {
            const ctx = queryAssetContext(assetGraph, expGraphs, args.assetId.trim());
            return { jsonrpc: "2.0", id, result: toolSuccess(ctx) };
          }
          const coverage = computeCoverageMatrix(assetGraph, expGraphs);
          return {
            jsonrpc: "2.0",
            id,
            result: toolSuccess({
              assetGraph,
              explorationGraphsCount: expGraphs.length,
              coverage,
            }),
          };
        }

        case "chimera_red_probe": {
          const url = typeof args.url === "string" ? args.url : "";
          const authorizedConfirmed = args.authorizedConfirmed === true;
          const legalBasis = typeof args.legalBasis === "string" ? (args.legalBasis as LgpdLegalBasis) : undefined;
          const probes = Array.isArray(args.probes)
            ? args.probes.filter((p): p is string => typeof p === "string")
            : ["api", "web", "rate"];
          const reports: RedProbeReport[] = [];
          const probeOpts = {
            config,
            authorizedConfirmed,
            legalBasis,
            baseDir: options?.workspaceDir ?? options?.auditLogDir,
            enableAuditLog: options?.enableAuditLog,
            fetchImpl: options?.fetchImpl,
            sleepImpl: async () => {},
            burstCount: typeof args.burstCount === "number" ? args.burstCount : undefined,
          };
          if (probes.includes("api") || probes.includes("api-probe")) {
            reports.push(await runApiBoundaryProbe(url, probeOpts));
          }
          if (probes.includes("web") || probes.includes("web-probe")) {
            reports.push(await runWebCanaryProbe(url, probeOpts));
          }
          if (probes.includes("rate") || probes.includes("rate-probe")) {
            reports.push(await runRateLimitResilienceProbe(url, probeOpts));
          }
          const scorecard = buildPurpleTeamScorecard({ target: url, redReports: reports });
          return { jsonrpc: "2.0", id, result: toolSuccess({ reports, scorecard }) };
        }

        case "chimera_blue_rules": {
          const baseDir = options?.workspaceDir ?? options?.auditLogDir;
          const taskId = typeof args.taskId === "string" ? args.taskId : undefined;
          const rawFindings = taskId
            ? getTask(taskId, { baseDir })?.findings ?? []
            : Array.isArray(args.findings)
              ? (args.findings as Array<{ category?: string; title?: string; severity?: string; cwe?: string }>)
              : [];
          const countermeasures = rawFindings.map((f) =>
            generateBlueCountermeasureForFinding({
              category: f.category || "EDGE_HEADER",
              title: f.title || "Security Finding",
              severity: f.severity,
              cwe: f.cwe,
            })
          );
          return {
            jsonrpc: "2.0",
            id,
            result: toolSuccess({
              total: countermeasures.length,
              countermeasures,
              sigmaBundleYaml: exportSigmaBundleYaml(countermeasures),
            }),
          };
        }

        case "chimera_purple_scorecard": {
          const baseDir = options?.workspaceDir ?? options?.auditLogDir;
          const taskId = typeof args.taskId === "string" ? args.taskId : "";
          const scorecard = getTaskPurpleScorecard(taskId, { baseDir });
          return {
            jsonrpc: "2.0",
            id,
            result: toolSuccess({
              scorecard,
              sigmaBundleYaml: exportSigmaBundleYaml(scorecard.countermeasures),
            }),
          };
        }

        default:
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32602,
              message: `Unknown tool: ${toolName}`,
            },
          };
      }
      })();
      if (response.error) {
        emitMcpAudit(2, 3, `MCP tool '${toolName}' returned error: ${response.error.message}`);
      } else {
        const resultObj = response.result as { isError?: boolean } | undefined;
        emitMcpAudit(
          resultObj?.isError ? 2 : 1,
          resultObj?.isError ? 3 : 1,
          `MCP tool '${toolName}' executed`
        );
      }
      return response;
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      emitMcpAudit(2, 4, `MCP tool '${toolName}' failed: ${errMsg}`);
      return {
        jsonrpc: "2.0",
        id,
        result: toolError({
          error: errMsg,
        }),
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32601,
      message: `Method not found: ${msg.method}`,
    },
  };
}

/**
 * Inicia o servidor MCP em modo stdio (JSON-RPC 2.0 linha-a-linha).
 * Nunca escreve texto não-JSON em stdout.
 */
export function startMcpStdioServer(options?: {
  version?: string;
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  enableAuditLog?: boolean;
  auditLogDir?: string;
}): void {
  const input = options?.input ?? process.stdin;
  const output = options?.output ?? process.stdout;
  const rl = readline.createInterface({ input, crlfDelay: Infinity });

  let queue = Promise.resolve();

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    queue = queue.then(async () => {
      let parsed: JsonRpcRequest;
      try {
        parsed = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        const parseErr: JsonRpcResponse = {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" },
        };
        output.write(JSON.stringify(parseErr) + "\n");
        return;
      }

      const response = await handleMcpMessage(parsed, {
        version: options?.version,
        enableAuditLog: options?.enableAuditLog ?? true,
        auditLogDir: options?.auditLogDir,
      });
      if (response) {
        output.write(JSON.stringify(response) + "\n");
      }
    });
  });
}
