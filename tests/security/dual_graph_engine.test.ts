import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  addExplorationEdge,
  addGraphAnchor,
  canonicalAssetId,
  computeCoverageMatrix,
  createEmptyAssetGraph,
  createExplorationGraph,
  listExplorationGraphs,
  loadAssetGraph,
  loadExplorationGraph,
  queryAssetContext,
  saveAssetGraph,
  saveExplorationGraph,
  upsertAssetEdge,
  upsertAssetNode,
  upsertExplorationNode,
} from "../../src/lib/security/dual-graph-engine.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-graph-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("🕸️ Dual Graph Engine (Asset Graph + Exploration Graph + Coverage Matrix)", () => {
  it("deduplica ativos por ID canônico, persiste em disco e mantém arestas", () => {
    const dir = createTempDir();
    const assetGraph = createEmptyAssetGraph();

    const a1 = upsertAssetNode(assetGraph, {
      type: "url",
      value: "https://Example.COM/",
      taskId: "t-1",
      tags: ["web-edge"],
    });
    const a2 = upsertAssetNode(assetGraph, {
      type: "url",
      value: "https://example.com",
      taskId: "t-2",
    });

    expect(a1.id).toBe(a2.id);
    expect(a1.id).toBe(canonicalAssetId("url", "https://example.com"));
    expect(assetGraph.nodes).toHaveLength(1);
    expect(assetGraph.nodes[0].discoveredByTaskIds).toEqual(["t-1", "t-2"]);

    const tech = upsertAssetNode(assetGraph, {
      type: "technology",
      value: "PHP 8.2",
      parentId: a1.id,
      taskId: "t-1",
    });
    upsertAssetEdge(assetGraph, a1.id, tech.id, "runs");

    saveAssetGraph(assetGraph, dir);
    const reloaded = loadAssetGraph(dir);
    expect(reloaded.nodes).toHaveLength(2);
    expect(reloaded.edges).toHaveLength(1);
    expect(reloaded.edges[0].relation).toBe("runs");
  });

  it("calcula Coverage Matrix exata e consulta contexto bidirecional por Âncoras", () => {
    const dir = createTempDir();
    const assetGraph = createEmptyAssetGraph();
    const urlAsset = upsertAssetNode(assetGraph, {
      type: "url",
      value: "https://app.example.com",
      taskId: "t-100",
    });
    const phpTech = upsertAssetNode(assetGraph, {
      type: "technology",
      value: "PHP 8.3",
      parentId: urlAsset.id,
      taskId: "t-100",
    });
    upsertAssetEdge(assetGraph, urlAsset.id, phpTech.id, "runs");
    saveAssetGraph(assetGraph, dir);

    const expGraph = createExplorationGraph("t-100", "Avaliar app.example.com");
    upsertExplorationNode(expGraph, {
      id: "chk-1",
      type: "check",
      label: "Edge Security Audit",
      status: "warning",
      engineId: "audit",
    });
    upsertExplorationNode(expGraph, {
      id: "chk-2",
      type: "check",
      label: "SSL/TLS Inspector",
      status: "passed",
      engineId: "ssl",
    });
    upsertExplorationNode(expGraph, {
      id: "fnd-1",
      type: "finding",
      label: "[HIGH] CSP ausente",
      status: "failed",
      engineId: "audit",
    });
    addExplorationEdge(expGraph, { fromId: "goal-t-100", toId: "chk-1", relation: "executes" });
    addExplorationEdge(expGraph, { fromId: "chk-1", toId: "fnd-1", relation: "proves" });
    addGraphAnchor(expGraph, { explorationNodeId: "chk-1", assetNodeId: urlAsset.id, relation: "targets" });
    addGraphAnchor(expGraph, { explorationNodeId: "chk-2", assetNodeId: urlAsset.id, relation: "targets" });
    addGraphAnchor(expGraph, { explorationNodeId: "fnd-1", assetNodeId: urlAsset.id, relation: "impacts" });

    saveExplorationGraph(expGraph, dir);
    expect(loadExplorationGraph("t-100", dir)?.nodes.length).toBe(4);
    expect(listExplorationGraphs(dir)).toHaveLength(1);

    const coverage = computeCoverageMatrix(loadAssetGraph(dir), listExplorationGraphs(dir));
    expect(coverage.totalAssets).toBe(2);

    const urlRow = coverage.rows.find((r) => r.assetId === urlAsset.id)!;
    expect(urlRow.completedChecks).toEqual(["audit", "ssl"]);
    expect(urlRow.missingChecks).toContain("vulns");
    expect(urlRow.coveragePercent).toBe(Math.round((2 / 7) * 100));
    expect(urlRow.findingsCount).toBe(1);

    const phpRow = coverage.rows.find((r) => r.assetId === phpTech.id)!;
    expect(phpRow.applicableChecks).toEqual(["php"]);
    expect(phpRow.missingChecks).toEqual(["php"]);

    expect(coverage.recommendedNextChecks.some((r) => r.engineId === "php")).toBe(true);

    const ctx = queryAssetContext(loadAssetGraph(dir), listExplorationGraphs(dir), urlAsset.id);
    expect(ctx.asset?.id).toBe(urlAsset.id);
    expect(ctx.outgoingEdges).toHaveLength(1);
    expect(ctx.linkedExplorationNodes).toHaveLength(3);
    expect(ctx.findingsCount).toBe(1);
  });
});
