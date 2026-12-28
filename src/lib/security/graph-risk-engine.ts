import type { AssetGraph } from "./dual-graph-engine.ts";
import type { SecurityTask } from "./task-engine.ts";

export type RiskGraphLayer = 0 | 1 | 2 | 3;
export type RiskNodeStatus =
  | "NEUTRAL"
  | "EXPOSED"
  | "BLOCKED"
  | "HARDENED"
  | "PENDING"
  | "CROWN_JEWEL";

export interface RiskGraphNode {
  id: string;
  label: string;
  layer: RiskGraphLayer;
  kind: "internet" | "asset" | "vector" | "impact";
  status: RiskNodeStatus;
  severity?: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  mitreTechnique?: string;
  cwe?: string;
  assetType?: string;
  criticalityWeight: number;
  confidence: number;
  metadata?: Record<string, unknown>;
}

export interface RiskGraphEdge {
  id: string;
  fromId: string;
  toId: string;
  relation: "REACHES" | "EXPOSES" | "ENABLES" | "IMPACTS" | "BLOCKED_BY";
  baseExploitProb: number;
  blueMitigation: number;
  effectiveProb: number;
  weight: number;
}

export interface RiskGraphModel {
  generatedAt: string;
  nodes: RiskGraphNode[];
  edges: RiskGraphEdge[];
  overallRiskScore: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
}

export interface AttackPathResult {
  rank: number;
  fromId: string;
  toId: string;
  targetLabel: string;
  nodeIds: string[];
  edgeIds: string[];
  compositeProbability: number;
  totalWeight: number;
  hops: number;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
}

export interface ChokepointResult {
  nodeId: string;
  label: string;
  status: RiskNodeStatus;
  mitreTechnique?: string;
  pathsCovered: number;
  betweennessSharePercent: number;
  roiRiskReductionPercent: number;
  recommendedAction: string;
}

export interface WhatIfSimulationResult {
  mitigatedNodeIds: string[];
  beforeRiskScore: number;
  afterRiskScore: number;
  deltaRiskPoints: number;
  beforeGrade: RiskGraphModel["grade"];
  afterGrade: RiskGraphModel["grade"];
  beforePathsCount: number;
  afterPathsCount: number;
  pathsEliminatedCount: number;
  remainingPaths: AttackPathResult[];
}

export interface BlastRadiusResult {
  startNodeId: string;
  startLabel: string;
  reachableNodeIds: string[];
  affectedAssets: string[];
  affectedImpacts: string[];
  maxDepth: number;
  blastScore: number;
}

export interface GraphDiffResult {
  addedAssets: string[];
  removedAssets: string[];
  newExposedVectors: string[];
  hardenedVectors: string[];
  regressedVectors: string[];
  riskScoreDelta: number;
}

/**
 * Computes effective traversal probability and positive Dijkstra weight `-ln(p)`.
 */
export function computeEdgeMetrics(
  baseExploitProb: number,
  blueMitigation: number
): { effectiveProb: number; weight: number } {
  const clampedBase = Math.min(0.99, Math.max(0.01, baseExploitProb));
  const clampedBlue = Math.min(0.99, Math.max(0, blueMitigation));
  const effectiveProb = Number(
    Math.min(0.99, Math.max(0.01, clampedBase * (1 - clampedBlue))).toFixed(4)
  );
  const weight = Number((-Math.log(effectiveProb)).toFixed(6));
  return { effectiveProb, weight };
}

function severityBaseProb(severity: string | undefined): number {
  switch ((severity || "").toUpperCase()) {
    case "CRITICAL":
      return 0.88;
    case "HIGH":
      return 0.74;
    case "MEDIUM":
      return 0.52;
    case "LOW":
      return 0.30;
    default:
      return 0.15;
  }
}

function mapFindingToMitre(category: string, title: string): string {
  const hay = `${category} ${title}`.toUpperCase();
  if (hay.includes("CORS")) return "T1539";
  if (hay.includes("JWT") || hay.includes("BOLA") || hay.includes("IDOR")) return "T1078";
  if (hay.includes("XSS") || hay.includes("CSP")) return "T1189";
  if (hay.includes("SSTI") || hay.includes("CRLF") || hay.includes("HOST") || hay.includes("PHP")) return "T1190";
  if (hay.includes("RATE")) return "T1499";
  if (hay.includes("PORT") || hay.includes("ORIGIN") || hay.includes("SCHEMA")) return "T1592";
  return "T1190";
}

function mapFindingToImpactIds(category: string, title: string): string[] {
  const hay = `${category} ${title}`.toUpperCase();
  const targets = new Set<string>();
  if (hay.includes("BOLA") || hay.includes("IDOR") || hay.includes("DB") || hay.includes("ORIGIN") || hay.includes("SCHEMA")) {
    targets.add("impact-lgpd-data");
  }
  if (hay.includes("CORS") || hay.includes("JWT") || hay.includes("XSS") || hay.includes("CSP") || hay.includes("COOKIE")) {
    targets.add("impact-session-auth");
  }
  if (hay.includes("RATE")) {
    targets.add("impact-service-avail");
  }
  if (hay.includes("SSTI") || hay.includes("PHP") || hay.includes("CRLF") || hay.includes("CODE") || hay.includes("PORT")) {
    targets.add("impact-code-exec");
  }
  if (targets.size === 0) {
    targets.add("impact-lgpd-data");
  }
  return Array.from(targets);
}

function computeModelScoreAndGrade(
  nodes: RiskGraphNode[],
  edges: RiskGraphEdge[]
): { overallRiskScore: number; grade: RiskGraphModel["grade"] } {
  const tempModel: RiskGraphModel = {
    generatedAt: "",
    nodes,
    edges,
    overallRiskScore: 0,
    grade: "A+",
  };
  const paths = computeShortestAttackPaths(tempModel, 10);
  const exposedVectors = nodes.filter((n) => n.kind === "vector" && n.status === "EXPOSED");
  const maxPathProb = paths.length > 0 ? paths[0].compositeProbability : 0;

  let raw = Math.round(maxPathProb * 65 + Math.min(35, exposedVectors.length * 8));
  if (exposedVectors.length === 0) raw = 0;
  const overallRiskScore = Math.min(100, Math.max(0, raw));

  let grade: RiskGraphModel["grade"] = "A+";
  if (overallRiskScore >= 80) grade = "F";
  else if (overallRiskScore >= 60) grade = "D";
  else if (overallRiskScore >= 40) grade = "C";
  else if (overallRiskScore >= 20) grade = "B";
  else if (overallRiskScore > 0) grade = "A";

  return { overallRiskScore, grade };
}

/**
 * Builds a 4-layer deterministic 5D Risk Graph from the Shared Asset Graph and Tasks.
 */
export function buildRiskGraphFromWorkspace(input: {
  assetGraph: AssetGraph;
  tasks: SecurityTask[];
  taskIdFilter?: string;
}): RiskGraphModel {
  const nodes: RiskGraphNode[] = [];
  const edges: RiskGraphEdge[] = [];
  const nodeMap = new Map<string, RiskGraphNode>();

  const addNode = (node: RiskGraphNode) => {
    if (!nodeMap.has(node.id)) {
      nodeMap.set(node.id, node);
      nodes.push(node);
    }
  };

  const addEdge = (
    id: string,
    fromId: string,
    toId: string,
    relation: RiskGraphEdge["relation"],
    baseExploitProb: number,
    blueMitigation: number
  ) => {
    if (!nodeMap.has(fromId) || !nodeMap.has(toId)) return;
    if (edges.some((e) => e.id === id)) return;
    const { effectiveProb, weight } = computeEdgeMetrics(baseExploitProb, blueMitigation);
    edges.push({
      id,
      fromId,
      toId,
      relation,
      baseExploitProb,
      blueMitigation,
      effectiveProb,
      weight,
    });
  };

  addNode({
    id: "internet",
    label: "Internet / External",
    layer: 0,
    kind: "internet",
    status: "NEUTRAL",
    criticalityWeight: 1,
    confidence: 1,
  });

  const filteredTasks = input.taskIdFilter
    ? input.tasks.filter((t) => t.id === input.taskIdFilter)
    : input.tasks;

  // Layer 1: Assets
  for (const asset of input.assetGraph.nodes) {
    addNode({
      id: asset.id,
      label: asset.label,
      layer: 1,
      kind: "asset",
      status: "NEUTRAL",
      assetType: asset.type,
      criticalityWeight: asset.type === "database_schema" ? 2.5 : 1.5,
      confidence: 1,
    });
    addEdge(`edge-inet-${asset.id}`, "internet", asset.id, "REACHES", 0.92, 0.05);
  }

  for (const task of filteredTasks) {
    const assetMatch = input.assetGraph.nodes.find(
      (a) =>
        a.value.toLowerCase() === task.target.trim().toLowerCase() ||
        a.discoveredByTaskIds.includes(task.id)
    );
    const fallbackAssetId = assetMatch?.id ?? `asset-task-${task.target.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 24)}`;
    if (!nodeMap.has(fallbackAssetId)) {
      addNode({
        id: fallbackAssetId,
        label: task.target,
        layer: 1,
        kind: "asset",
        status: "NEUTRAL",
        assetType: "url",
        criticalityWeight: 1.5,
        confidence: 1,
      });
      addEdge(`edge-inet-${fallbackAssetId}`, "internet", fallbackAssetId, "REACHES", 0.92, 0.05);
    }

    // Layer 3 Crown Jewels (added lazily when referenced)
    const ensureImpact = (impactId: string) => {
      const defs: Record<string, { label: string; weight: number }> = {
        "impact-lgpd-data": { label: "Personal Data (LGPD Art. 46)", weight: 3.0 },
        "impact-session-auth": { label: "Session & Auth Takeover", weight: 2.5 },
        "impact-service-avail": { label: "Service Availability / DoS", weight: 2.0 },
        "impact-code-exec": { label: "Server / Code Compromise", weight: 3.0 },
      };
      const def = defs[impactId] ?? { label: impactId, weight: 2.0 };
      addNode({
        id: impactId,
        label: def.label,
        layer: 3,
        kind: "impact",
        status: "CROWN_JEWEL",
        criticalityWeight: def.weight,
        confidence: 1,
      });
    };

    // Layer 2: Findings (EXPOSED / HARDENED)
    for (const f of task.findings) {
      const isFixed = f.verificationStatus === "FIXED";
      const mitre = mapFindingToMitre(f.category, f.title);
      const vectorId = `vec-${f.id}`;
      addNode({
        id: vectorId,
        label: f.title,
        layer: 2,
        kind: "vector",
        status: isFixed ? "HARDENED" : "EXPOSED",
        severity: f.severity,
        mitreTechnique: mitre,
        cwe: f.cwe,
        criticalityWeight: f.severity === "CRITICAL" ? 3.0 : f.severity === "HIGH" ? 2.2 : 1.4,
        confidence: f.engineId.endsWith("-probe") ? 1.0 : 0.8,
        metadata: { engineId: f.engineId, category: f.category, taskId: task.id },
      });

      const baseP = severityBaseProb(f.severity);
      const blueMit = isFixed ? 0.92 : 0.05;
      addEdge(
        `edge-${fallbackAssetId}-${vectorId}`,
        fallbackAssetId,
        vectorId,
        isFixed ? "BLOCKED_BY" : "EXPOSES",
        baseP,
        blueMit
      );

      for (const impId of mapFindingToImpactIds(f.category, f.title)) {
        ensureImpact(impId);
        addEdge(
          `edge-${vectorId}-${impId}`,
          vectorId,
          impId,
          "IMPACTS",
          isFixed ? 0.12 : Math.min(0.95, baseP + 0.1),
          blueMit
        );
      }
    }

    // Layer 2: Clean completed checks (BLOCKED)
    for (const step of task.steps) {
      if (step.status === "completed" && step.findingsCount === 0) {
        const cleanId = `vec-clean-${step.id}`;
        addNode({
          id: cleanId,
          label: `${step.engineId} (Defended)`,
          layer: 2,
          kind: "vector",
          status: "BLOCKED",
          severity: "INFO",
          criticalityWeight: 1.0,
          confidence: 0.9,
          metadata: { engineId: step.engineId, taskId: task.id },
        });
        addEdge(`edge-${fallbackAssetId}-${cleanId}`, fallbackAssetId, cleanId, "BLOCKED_BY", 0.3, 0.9);
      }
    }
  }

  const { overallRiskScore, grade } = computeModelScoreAndGrade(nodes, edges);
  return {
    generatedAt: new Date().toISOString(),
    nodes,
    edges,
    overallRiskScore,
    grade,
  };
}

function runDijkstra(
  model: RiskGraphModel,
  startId: string,
  targetId: string,
  penalizedEdgeIds: Set<string>
): { nodeIds: string[]; edgeIds: string[]; totalWeight: number } | null {
  const dist = new Map<string, number>();
  const prevNode = new Map<string, string>();
  const prevEdge = new Map<string, string>();
  const visited = new Set<string>();

  for (const n of model.nodes) dist.set(n.id, Infinity);
  dist.set(startId, 0);

  const adj = new Map<string, RiskGraphEdge[]>();
  for (const e of model.edges) {
    const list = adj.get(e.fromId) ?? [];
    list.push(e);
    adj.set(e.fromId, list);
  }

  while (true) {
    let u: string | null = null;
    let best = Infinity;
    for (const [id, d] of dist.entries()) {
      if (!visited.has(id) && d < best) {
        best = d;
        u = id;
      }
    }
    if (u === null || u === targetId || best === Infinity) break;
    visited.add(u);

    for (const edge of adj.get(u) ?? []) {
      const penalty = penalizedEdgeIds.has(edge.id) ? 1.75 : 0;
      const alt = best + edge.weight + penalty;
      if (alt < (dist.get(edge.toId) ?? Infinity)) {
        dist.set(edge.toId, alt);
        prevNode.set(edge.toId, u);
        prevEdge.set(edge.toId, edge.id);
      }
    }
  }

  const finalWeight = dist.get(targetId);
  if (finalWeight === undefined || finalWeight === Infinity) return null;

  const nodeIds: string[] = [];
  const edgeIds: string[] = [];
  let curr: string | undefined = targetId;
  while (curr) {
    nodeIds.unshift(curr);
    const eId = prevEdge.get(curr);
    if (eId) edgeIds.unshift(eId);
    curr = prevNode.get(curr);
  }
  if (nodeIds[0] !== startId) return null;

  const edgeWeightSum = edgeIds.reduce((acc, eid) => {
    const edge = model.edges.find((e) => e.id === eid);
    return acc + (edge?.weight ?? 0);
  }, 0);

  return { nodeIds, edgeIds, totalWeight: Number(edgeWeightSum.toFixed(6)) };
}

/**
 * Computes top-K most probable attack paths from Internet to Crown Jewel impact nodes using Dijkstra.
 */
export function computeShortestAttackPaths(
  model: RiskGraphModel,
  maxPaths = 5
): AttackPathResult[] {
  const impacts = model.nodes.filter((n) => n.kind === "impact");
  const candidates: AttackPathResult[] = [];
  const seenSignatures = new Set<string>();

  for (const impact of impacts) {
    const penalized = new Set<string>();
    for (let attempt = 0; attempt < 3; attempt++) {
      const res = runDijkstra(model, "internet", impact.id, penalized);
      if (!res) break;

      const sig = res.nodeIds.join("->");
      if (!seenSignatures.has(sig)) {
        seenSignatures.add(sig);
        const compositeProbability = Number(Math.exp(-res.totalWeight).toFixed(4));
        if (compositeProbability >= 0.08) {
          const severity: AttackPathResult["severity"] =
            compositeProbability >= 0.5
              ? "CRITICAL"
              : compositeProbability >= 0.3
                ? "HIGH"
                : compositeProbability >= 0.15
                  ? "MEDIUM"
                  : "LOW";
          candidates.push({
            rank: 0,
            fromId: "internet",
            toId: impact.id,
            targetLabel: impact.label,
            nodeIds: res.nodeIds,
            edgeIds: res.edgeIds,
            compositeProbability,
            totalWeight: res.totalWeight,
            hops: Math.max(0, res.nodeIds.length - 1),
            severity,
          });
        }
      }

      const middleEdge = res.edgeIds[Math.floor(res.edgeIds.length / 2)];
      if (middleEdge) penalized.add(middleEdge);
      else break;
    }
  }

  candidates.sort((a, b) => b.compositeProbability - a.compositeProbability);
  return candidates.slice(0, maxPaths).map((c, idx) => ({ ...c, rank: idx + 1 }));
}

/**
 * Simulates mitigating one or more vector nodes in RAM without mutating the original model.
 */
export function simulateWhatIf(
  model: RiskGraphModel,
  mitigateNodeIds: string[]
): WhatIfSimulationResult {
  const targetSet = new Set(mitigateNodeIds);
  const beforePaths = computeShortestAttackPaths(model, 10);

  const clonedNodes: RiskGraphNode[] = model.nodes.map((n) =>
    targetSet.has(n.id) && n.kind === "vector" ? { ...n, status: "HARDENED" } : { ...n }
  );
  const clonedEdges: RiskGraphEdge[] = model.edges.map((e) => {
    if (targetSet.has(e.fromId) || targetSet.has(e.toId)) {
      const { effectiveProb, weight } = computeEdgeMetrics(e.baseExploitProb, 0.95);
      return { ...e, blueMitigation: 0.95, effectiveProb, weight };
    }
    return { ...e };
  });

  const { overallRiskScore: afterRiskScore, grade: afterGrade } = computeModelScoreAndGrade(
    clonedNodes,
    clonedEdges
  );
  const afterModel: RiskGraphModel = {
    generatedAt: new Date().toISOString(),
    nodes: clonedNodes,
    edges: clonedEdges,
    overallRiskScore: afterRiskScore,
    grade: afterGrade,
  };
  const afterPaths = computeShortestAttackPaths(afterModel, 10);

  return {
    mitigatedNodeIds: mitigateNodeIds,
    beforeRiskScore: model.overallRiskScore,
    afterRiskScore,
    deltaRiskPoints: Math.max(0, model.overallRiskScore - afterRiskScore),
    beforeGrade: model.grade,
    afterGrade,
    beforePathsCount: beforePaths.length,
    afterPathsCount: afterPaths.length,
    pathsEliminatedCount: Math.max(0, beforePaths.length - afterPaths.length),
    remainingPaths: afterPaths,
  };
}

/**
 * Identifies highest-ROI remediation chokepoints via path betweenness and What-If delta.
 */
export function computeChokepoints(
  model: RiskGraphModel,
  attackPaths?: AttackPathResult[]
): ChokepointResult[] {
  const paths = attackPaths ?? computeShortestAttackPaths(model, 10);
  const exposedVectors = model.nodes.filter((n) => n.kind === "vector" && n.status === "EXPOSED");
  const totalPaths = Math.max(1, paths.length);

  const results: ChokepointResult[] = exposedVectors.map((vec) => {
    const pathsCovered = paths.filter((p) => p.nodeIds.includes(vec.id)).length;
    const betweennessSharePercent = Math.round((pathsCovered / totalPaths) * 100);
    const sim = simulateWhatIf(model, [vec.id]);
    const roiRiskReductionPercent =
      model.overallRiskScore === 0
        ? 0
        : Math.round((sim.deltaRiskPoints / model.overallRiskScore) * 100);

    return {
      nodeId: vec.id,
      label: vec.label,
      status: vec.status,
      mitreTechnique: vec.mitreTechnique,
      pathsCovered,
      betweennessSharePercent,
      roiRiskReductionPercent,
      recommendedAction: `Mitigar '${vec.label}' (corta ${pathsCovered} caminho(s), -${sim.deltaRiskPoints} pts de risco).`,
    };
  });

  return results.sort(
    (a, b) =>
      b.roiRiskReductionPercent - a.roiRiskReductionPercent ||
      b.pathsCovered - a.pathsCovered
  );
}

/**
 * Computes downstream Blast Radius from any node via BFS over active edges (`effectiveProb >= 0.15`).
 */
export function computeBlastRadius(
  model: RiskGraphModel,
  startNodeId: string
): BlastRadiusResult {
  const startNode = model.nodes.find((n) => n.id === startNodeId);
  if (!startNode) {
    return {
      startNodeId,
      startLabel: startNodeId,
      reachableNodeIds: [],
      affectedAssets: [],
      affectedImpacts: [],
      maxDepth: 0,
      blastScore: 0,
    };
  }

  const visited = new Set<string>([startNodeId]);
  const queue: Array<{ id: string; depth: number }> = [{ id: startNodeId, depth: 0 }];
  let maxDepth = 0;

  while (queue.length > 0) {
    const curr = queue.shift()!;
    maxDepth = Math.max(maxDepth, curr.depth);

    for (const edge of model.edges) {
      if (edge.fromId === curr.id && edge.effectiveProb >= 0.15 && !visited.has(edge.toId)) {
        visited.add(edge.toId);
        queue.push({ id: edge.toId, depth: curr.depth + 1 });
      }
    }
  }

  const reachableNodeIds = Array.from(visited).filter((id) => id !== startNodeId);
  const reachableNodes = reachableNodeIds
    .map((id) => model.nodes.find((n) => n.id === id))
    .filter((n): n is RiskGraphNode => Boolean(n));

  const affectedAssets = reachableNodes.filter((n) => n.kind === "asset").map((n) => n.label);
  const affectedImpacts = reachableNodes.filter((n) => n.kind === "impact").map((n) => n.label);
  const blastScore = Math.min(
    100,
    affectedImpacts.length * 30 + affectedAssets.length * 15 + reachableNodes.length * 5
  );

  return {
    startNodeId,
    startLabel: startNode.label,
    reachableNodeIds,
    affectedAssets,
    affectedImpacts,
    maxDepth,
    blastScore,
  };
}

/**
 * Compares two RiskGraphModel snapshots to detect added/removed assets, hardened and regressed vectors.
 */
export function computeGraphDiff(
  before: RiskGraphModel,
  after: RiskGraphModel
): GraphDiffResult {
  const beforeAssets = new Map(before.nodes.filter((n) => n.kind === "asset").map((n) => [n.id, n.label]));
  const afterAssets = new Map(after.nodes.filter((n) => n.kind === "asset").map((n) => [n.id, n.label]));

  const addedAssets: string[] = [];
  const removedAssets: string[] = [];
  for (const [id, label] of afterAssets.entries()) {
    if (!beforeAssets.has(id)) addedAssets.push(label);
  }
  for (const [id, label] of beforeAssets.entries()) {
    if (!afterAssets.has(id)) removedAssets.push(label);
  }

  const beforeVecs = new Map(before.nodes.filter((n) => n.kind === "vector").map((n) => [n.id, n]));
  const afterVecs = new Map(after.nodes.filter((n) => n.kind === "vector").map((n) => [n.id, n]));

  const newExposedVectors: string[] = [];
  const hardenedVectors: string[] = [];
  const regressedVectors: string[] = [];

  for (const [id, afterNode] of afterVecs.entries()) {
    const prevNode = beforeVecs.get(id);
    if (!prevNode && afterNode.status === "EXPOSED") {
      newExposedVectors.push(afterNode.label);
    } else if (
      prevNode?.status === "EXPOSED" &&
      (afterNode.status === "HARDENED" || afterNode.status === "BLOCKED")
    ) {
      hardenedVectors.push(afterNode.label);
    } else if (
      (prevNode?.status === "HARDENED" || prevNode?.status === "BLOCKED") &&
      afterNode.status === "EXPOSED"
    ) {
      regressedVectors.push(afterNode.label);
    }
  }

  return {
    addedAssets,
    removedAssets,
    newExposedVectors,
    hardenedVectors,
    regressedVectors,
    riskScoreDelta: after.overallRiskScore - before.overallRiskScore,
  };
}
