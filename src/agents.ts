/**
 * ChimeraGuard Agents & Plugin SDK (`chimeraguard/agents`)
 * Expõe o orquestrador multi-agente, auditores individuais e interface para plugins customizados.
 */

export * from "./lib/security/squad-orchestrator.ts";
export * from "./lib/security/infra-iac-analyzer.ts";
export * from "./lib/security/internal-agents-analyzer.ts";
export * from "./lib/security/dependency-supply-chain-analyzer.ts";
export * from "./lib/security/threat-intel-db.ts";
export * from "./lib/security/sbom-generator.ts";
export * from "./lib/security/external-adapters.ts";
export * from "./lib/security/repo-trust-analyzer.ts";
export * from "./lib/security/mcp-server.ts";
export * from "./lib/security/threat-feed-aggregator.ts";
export * from "./lib/security/ocsf-audit-logger.ts";
export * from "./lib/security/epss-vex-analyzer.ts";
export * from "./lib/security/mcp-lock-analyzer.ts";
export * from "./lib/security/git-diff-helper.ts";
export * from "./lib/security/platform-runtime.ts";
export * from "./lib/security/egress-governor.ts";
export * from "./lib/security/dual-graph-engine.ts";
export * from "./lib/security/task-engine.ts";
export * from "./lib/security/lgpd-compliance-guard.ts";
export * from "./lib/security/red-team-prober.ts";
export * from "./lib/security/blue-team-rules.ts";
export * from "./lib/security/controlled-lab.ts";
export * from "./lib/security/graph-risk-engine.ts";
export * from "./agents/polyglot/engine.ts";
export * from "./agents/polyglot/detector.ts";
export * from "./agents/polyglot/rules.ts";
export * from "./agents/types.ts";

import type {
  SquadAgentSummary,
  UnifiedSecurityFinding,
} from "./lib/security/squad-orchestrator.ts";

export interface ChimeraPluginContext {
  targetDir: string;
  targetUrl?: string;
}

export interface ChimeraAgentPlugin {
  id: string;
  name: string;
  scope: "INTERNAL" | "EXTERNAL";
  run(
    ctx: ChimeraPluginContext
  ): Promise<UnifiedSecurityFinding[]> | UnifiedSecurityFinding[];
}

/**
 * Executa plugins de agentes customizados com isolamento de erro por plugin.
 */
export async function runCustomAgentPlugins(
  plugins: ChimeraAgentPlugin[],
  ctx: ChimeraPluginContext
): Promise<{
  summaries: Array<Omit<SquadAgentSummary, "id"> & { id: string }>;
  findings: UnifiedSecurityFinding[];
}> {
  const summaries: Array<Omit<SquadAgentSummary, "id"> & { id: string }> = [];
  const findings: UnifiedSecurityFinding[] = [];

  for (const plugin of plugins) {
    const start = Date.now();
    try {
      const pluginFindings = await plugin.run(ctx);
      const criticalCount = pluginFindings.filter((f) => f.severity === "CRITICAL").length;
      const highCount = pluginFindings.filter((f) => f.severity === "HIGH").length;
      const status: SquadAgentSummary["status"] =
        criticalCount > 0 || highCount > 0
          ? "FAILED"
          : pluginFindings.length > 0
            ? "WARNING"
            : "PASSED";

      findings.push(...pluginFindings);
      summaries.push({
        id: plugin.id,
        name: plugin.name,
        scope: plugin.scope,
        status,
        itemsScanned: 1,
        findingsCount: pluginFindings.length,
        criticalCount,
        highCount,
        durationMs: Date.now() - start,
        summary: `Plugin '${plugin.name}' retornou ${pluginFindings.length} achado(s).`,
      });
    } catch (err) {
      summaries.push({
        id: plugin.id,
        name: plugin.name,
        scope: plugin.scope,
        status: "FAILED",
        itemsScanned: 0,
        findingsCount: 0,
        criticalCount: 0,
        highCount: 0,
        durationMs: Date.now() - start,
        summary: `Erro ao executar plugin '${plugin.name}': ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  }

  return { summaries, findings };
}
