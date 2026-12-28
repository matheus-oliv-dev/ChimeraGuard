import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export type AssetNodeType =
  | "domain"
  | "subdomain"
  | "ip"
  | "port"
  | "url"
  | "technology"
  | "repository"
  | "package"
  | "iac_file"
  | "database_schema";

export type AssetEdgeRelation =
  | "owns"
  | "resolves_to"
  | "exposes"
  | "runs"
  | "contains"
  | "depends_on";

export interface AssetNode {
  id: string;
  type: AssetNodeType;
  value: string;
  label: string;
  parentId?: string;
  attributes: Record<string, string | number | boolean | string[]>;
  firstSeenAt: string;
  lastSeenAt: string;
  discoveredByTaskIds: string[];
  tags: string[];
}

export interface AssetEdge {
  fromId: string;
  toId: string;
  relation: AssetEdgeRelation;
  createdAt: string;
}

export interface AssetGraph {
  version: "1.0";
  updatedAt: string;
  nodes: AssetNode[];
  edges: AssetEdge[];
}

export type ExplorationNodeType =
  | "goal"
  | "intent"
  | "check"
  | "fact"
  | "finding"
  | "retest";

export type ExplorationEdgeRelation =
  | "spawns"
  | "executes"
  | "derived_from"
  | "yields"
  | "proves"
  | "verifies";

export type ExplorationNodeStatus =
  | "pending"
  | "running"
  | "passed"
  | "warning"
  | "failed"
  | "skipped"
  | "waiting_approval";

export interface ExplorationNode {
  id: string;
  taskId: string;
  type: ExplorationNodeType;
  label: string;
  status: ExplorationNodeStatus;
  engineId?: string;
  createdAt: string;
  updatedAt: string;
  metadata?: Record<string, unknown>;
}

export interface ExplorationEdge {
  fromId: string;
  toId: string;
  relation: ExplorationEdgeRelation;
  createdAt: string;
}

export interface GraphAnchor {
  explorationNodeId: string;
  assetNodeId: string;
  relation: "targets" | "discovers" | "impacts";
  createdAt: string;
}

export interface ExplorationGraph {
  version: "1.0";
  taskId: string;
  updatedAt: string;
  nodes: ExplorationNode[];
  edges: ExplorationEdge[];
  anchors: GraphAnchor[];
}

export interface AssetCoverageRow {
  assetId: string;
  assetType: AssetNodeType;
  label: string;
  value: string;
  applicableChecks: string[];
  completedChecks: string[];
  missingChecks: string[];
  coveragePercent: number;
  findingsCount: number;
}

export interface RecommendedNextCheck {
  assetId: string;
  assetLabel: string;
  target: string;
  engineId: string;
  reason: string;
}

export interface CoverageSummary {
  totalAssets: number;
  coveredAssets: number;
  overallCoveragePercent: number;
  rows: AssetCoverageRow[];
  recommendedNextChecks: RecommendedNextCheck[];
}

export interface AssetContextResult {
  asset: AssetNode | null;
  outgoingEdges: AssetEdge[];
  incomingEdges: AssetEdge[];
  linkedExplorationNodes: ExplorationNode[];
  findingsCount: number;
  coverage: AssetCoverageRow | null;
}

export const APPLICABLE_CHECKS_BY_ASSET_TYPE: Record<AssetNodeType, string[]> = {
  domain: ["dns", "subdomains", "origin"],
  url: ["audit", "ssl", "tech", "waf", "vulns", "methods", "redirects"],
  subdomain: ["audit", "ssl", "waf"],
  ip: ["ports"],
  repository: ["trust", "scan-dir", "code", "deps", "infra", "db", "sbom"],
  technology: [],
  port: [],
  package: [],
  iac_file: [],
  database_schema: [],
};

function resolveWorkspaceDir(baseDir = process.cwd()): string {
  return path.resolve(baseDir, ".chimeraguard", "workspace");
}

function resolveAssetGraphPath(baseDir = process.cwd()): string {
  return path.join(resolveWorkspaceDir(baseDir), "asset-graph.json");
}

function resolveExplorationGraphsDir(baseDir = process.cwd()): string {
  return path.join(resolveWorkspaceDir(baseDir), "graphs");
}

function resolveExplorationGraphPath(taskId: string, baseDir = process.cwd()): string {
  const safeId = taskId.replace(/[^a-zA-Z0-9_-]/g, "_");
  return path.join(resolveExplorationGraphsDir(baseDir), `${safeId}.json`);
}

function normalizeAssetValue(type: AssetNodeType, value: string): string {
  let normalized = value.trim();
  if (type === "url") {
    normalized = normalized.toLowerCase().replace(/\/+$/, "");
  } else if (type !== "repository" && type !== "iac_file") {
    normalized = normalized.toLowerCase();
  }
  return normalized;
}

/**
 * Generates a deterministic canonical AssetNode ID from asset type and normalized value.
 */
export function canonicalAssetId(type: AssetNodeType, value: string): string {
  const normalized = normalizeAssetValue(type, value);
  const hash = createHash("sha256").update(`${type}:${normalized}`, "utf8").digest("hex").slice(0, 12);
  return `asset-${type}-${hash}`;
}

export function createEmptyAssetGraph(): AssetGraph {
  return {
    version: "1.0",
    updatedAt: new Date().toISOString(),
    nodes: [],
    edges: [],
  };
}

export function loadAssetGraph(baseDir = process.cwd()): AssetGraph {
  const filePath = resolveAssetGraphPath(baseDir);
  if (!fs.existsSync(filePath)) {
    return createEmptyAssetGraph();
  }
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw) as Partial<AssetGraph>;
    return {
      version: "1.0",
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
      nodes: Array.isArray(parsed.nodes) ? parsed.nodes : [],
      edges: Array.isArray(parsed.edges) ? parsed.edges : [],
    };
  } catch {
    return createEmptyAssetGraph();
  }
}

export function saveAssetGraph(graph: AssetGraph, baseDir = process.cwd()): string {
  const filePath = resolveAssetGraphPath(baseDir);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  graph.updatedAt = new Date().toISOString();
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, JSON.stringify(graph, null, 2), "utf8");
  fs.renameSync(tmpPath, filePath);
  return filePath;
}

export function upsertAssetNode(
  graph: AssetGraph,
  input: {
    type: AssetNodeType;
    value: string;
    label?: string;
    parentId?: string;
    attributes?: Record<string, string | number | boolean | string[]>;
    taskId?: string;
    tags?: string[];
  }
): AssetNode {
  const now = new Date().toISOString();
  const id = canonicalAssetId(input.type, input.value);
  const existing = graph.nodes.find((n) => n.id === id);

  if (existing) {
    existing.lastSeenAt = now;
    if (input.label) existing.label = input.label;
    if (input.parentId && !existing.parentId) existing.parentId = input.parentId;
    if (input.attributes) {
      existing.attributes = { ...existing.attributes, ...input.attributes };
    }
    if (input.taskId && !existing.discoveredByTaskIds.includes(input.taskId)) {
      existing.discoveredByTaskIds.push(input.taskId);
    }
    if (input.tags) {
      for (const tag of input.tags) {
        if (!existing.tags.includes(tag)) existing.tags.push(tag);
      }
    }
    graph.updatedAt = now;
    return existing;
  }

  const created: AssetNode = {
    id,
    type: input.type,
    value: input.value.trim(),
    label: input.label?.trim() || input.value.trim(),
    ...(input.parentId ? { parentId: input.parentId } : {}),
    attributes: { ...(input.attributes ?? {}) },
    firstSeenAt: now,
    lastSeenAt: now,
    discoveredByTaskIds: input.taskId ? [input.taskId] : [],
    tags: input.tags ? Array.from(new Set(input.tags)) : [],
  };
  graph.nodes.push(created);
  graph.updatedAt = now;
  return created;
}

export function upsertAssetEdge(
  graph: AssetGraph,
  fromId: string,
  toId: string,
  relation: AssetEdgeRelation
): AssetEdge {
  const existing = graph.edges.find(
    (e) => e.fromId === fromId && e.toId === toId && e.relation === relation
  );
  if (existing) return existing;

  const edge: AssetEdge = {
    fromId,
    toId,
    relation,
    createdAt: new Date().toISOString(),
  };
  graph.edges.push(edge);
  graph.updatedAt = edge.createdAt;
  return edge;
}

export function createExplorationGraph(taskId: string, goalLabel: string): ExplorationGraph {
  const now = new Date().toISOString();
  return {
    version: "1.0",
    taskId,
    updatedAt: now,
    nodes: [
      {
        id: `goal-${taskId}`,
        taskId,
        type: "goal",
        label: goalLabel,
        status: "pending",
        createdAt: now,
        updatedAt: now,
      },
    ],
    edges: [],
    anchors: [],
  };
}

export function loadExplorationGraph(taskId: string, baseDir = process.cwd()): ExplorationGraph | null {
  const filePath = resolveExplorationGraphPath(taskId, baseDir);
  if (!fs.existsSync(filePath)) return null;
  try {
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw) as Partial<ExplorationGraph>;
    return {
      version: "1.0",
      taskId: typeof parsed.taskId === "string" ? parsed.taskId : taskId,
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
      nodes: Array.isArray(parsed.nodes) ? parsed.nodes : [],
      edges: Array.isArray(parsed.edges) ? parsed.edges : [],
      anchors: Array.isArray(parsed.anchors) ? parsed.anchors : [],
    };
  } catch {
    return null;
  }
}

export function saveExplorationGraph(graph: ExplorationGraph, baseDir = process.cwd()): string {
  const filePath = resolveExplorationGraphPath(graph.taskId, baseDir);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  graph.updatedAt = new Date().toISOString();
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmpPath, JSON.stringify(graph, null, 2), "utf8");
  fs.renameSync(tmpPath, filePath);
  return filePath;
}

export function listExplorationGraphs(baseDir = process.cwd()): ExplorationGraph[] {
  const dir = resolveExplorationGraphsDir(baseDir);
  if (!fs.existsSync(dir)) return [];
  const entries = fs.readdirSync(dir).filter((f) => f.endsWith(".json"));
  const graphs: ExplorationGraph[] = [];
  for (const file of entries) {
    try {
      const raw = fs.readFileSync(path.join(dir, file), "utf8");
      const parsed = JSON.parse(raw) as ExplorationGraph;
      if (parsed && typeof parsed.taskId === "string") {
        graphs.push({
          version: "1.0",
          taskId: parsed.taskId,
          updatedAt: parsed.updatedAt || new Date().toISOString(),
          nodes: Array.isArray(parsed.nodes) ? parsed.nodes : [],
          edges: Array.isArray(parsed.edges) ? parsed.edges : [],
          anchors: Array.isArray(parsed.anchors) ? parsed.anchors : [],
        });
      }
    } catch {
      // Skip malformed graph files
    }
  }
  return graphs;
}

export function upsertExplorationNode(
  graph: ExplorationGraph,
  input: {
    id: string;
    type: ExplorationNodeType;
    label: string;
    status: ExplorationNodeStatus;
    engineId?: string;
    metadata?: Record<string, unknown>;
  }
): ExplorationNode {
  const now = new Date().toISOString();
  const existing = graph.nodes.find((n) => n.id === input.id);
  if (existing) {
    existing.label = input.label;
    existing.status = input.status;
    if (input.engineId !== undefined) existing.engineId = input.engineId;
    if (input.metadata !== undefined) {
      existing.metadata = { ...(existing.metadata ?? {}), ...input.metadata };
    }
    existing.updatedAt = now;
    graph.updatedAt = now;
    return existing;
  }

  const created: ExplorationNode = {
    id: input.id,
    taskId: graph.taskId,
    type: input.type,
    label: input.label,
    status: input.status,
    ...(input.engineId !== undefined ? { engineId: input.engineId } : {}),
    createdAt: now,
    updatedAt: now,
    ...(input.metadata !== undefined ? { metadata: input.metadata } : {}),
  };
  graph.nodes.push(created);
  graph.updatedAt = now;
  return created;
}

export function addExplorationEdge(
  graph: ExplorationGraph,
  edge: { fromId: string; toId: string; relation: ExplorationEdgeRelation }
): ExplorationEdge {
  const existing = graph.edges.find(
    (e) => e.fromId === edge.fromId && e.toId === edge.toId && e.relation === edge.relation
  );
  if (existing) return existing;

  const created: ExplorationEdge = {
    ...edge,
    createdAt: new Date().toISOString(),
  };
  graph.edges.push(created);
  graph.updatedAt = created.createdAt;
  return created;
}

export function addGraphAnchor(
  graph: ExplorationGraph,
  anchor: { explorationNodeId: string; assetNodeId: string; relation: GraphAnchor["relation"] }
): GraphAnchor {
  const existing = graph.anchors.find(
    (a) =>
      a.explorationNodeId === anchor.explorationNodeId &&
      a.assetNodeId === anchor.assetNodeId &&
      a.relation === anchor.relation
  );
  if (existing) return existing;

  const created: GraphAnchor = {
    ...anchor,
    createdAt: new Date().toISOString(),
  };
  graph.anchors.push(created);
  graph.updatedAt = created.createdAt;
  return created;
}

function getApplicableChecksForAsset(asset: AssetNode): string[] {
  if (asset.type === "technology") {
    return asset.value.toLowerCase().includes("php") ? ["php"] : [];
  }
  return APPLICABLE_CHECKS_BY_ASSET_TYPE[asset.type] ?? [];
}

/**
 * Computes deterministic asset test coverage by tracing anchored Exploration Graph check nodes.
 */
export function computeCoverageMatrix(
  assetGraph: AssetGraph,
  explorationGraphs: ExplorationGraph[]
): CoverageSummary {
  const rows: AssetCoverageRow[] = [];
  const recommendedNextChecks: RecommendedNextCheck[] = [];

  for (const asset of assetGraph.nodes) {
    const applicableChecks = getApplicableChecksForAsset(asset);
    const completedSet = new Set<string>();
    let findingsCount = 0;

    for (const expGraph of explorationGraphs) {
      const anchoredNodeIds = new Set(
        expGraph.anchors
          .filter((a) => a.assetNodeId === asset.id)
          .map((a) => a.explorationNodeId)
      );

      for (const node of expGraph.nodes) {
        if (!anchoredNodeIds.has(node.id)) continue;
        if (
          node.type === "check" &&
          node.engineId &&
          (node.status === "passed" || node.status === "warning" || node.status === "failed")
        ) {
          completedSet.add(node.engineId);
        }
        if (node.type === "finding") {
          findingsCount++;
        }
      }
    }

    const completedChecks = applicableChecks.filter((chk) => completedSet.has(chk));
    const missingChecks = applicableChecks.filter((chk) => !completedSet.has(chk));
    const coveragePercent =
      applicableChecks.length === 0
        ? 100
        : Math.round((completedChecks.length / applicableChecks.length) * 100);

    rows.push({
      assetId: asset.id,
      assetType: asset.type,
      label: asset.label,
      value: asset.value,
      applicableChecks,
      completedChecks,
      missingChecks,
      coveragePercent,
      findingsCount,
    });

    for (const engineId of missingChecks) {
      if (recommendedNextChecks.length >= 15) break;
      recommendedNextChecks.push({
        assetId: asset.id,
        assetLabel: asset.label,
        target: asset.value,
        engineId,
        reason: `Ativo '${asset.label}' (${asset.type}) ainda não executou o check '${engineId}'.`,
      });
    }
  }

  const checkableRows = rows.filter((r) => r.applicableChecks.length > 0);
  const coveredAssets = checkableRows.filter((r) => r.missingChecks.length === 0).length;
  const totalApplicable = checkableRows.reduce((acc, r) => acc + r.applicableChecks.length, 0);
  const totalCompleted = checkableRows.reduce((acc, r) => acc + r.completedChecks.length, 0);
  const overallCoveragePercent =
    totalApplicable === 0 ? 100 : Math.round((totalCompleted / totalApplicable) * 100);

  return {
    totalAssets: assetGraph.nodes.length,
    coveredAssets,
    overallCoveragePercent,
    rows,
    recommendedNextChecks,
  };
}

/**
 * Queries full bidirectional context for a single AssetNode across both graphs.
 */
export function queryAssetContext(
  assetGraph: AssetGraph,
  explorationGraphs: ExplorationGraph[],
  assetId: string
): AssetContextResult {
  const asset = assetGraph.nodes.find((n) => n.id === assetId) ?? null;
  if (!asset) {
    return {
      asset: null,
      outgoingEdges: [],
      incomingEdges: [],
      linkedExplorationNodes: [],
      findingsCount: 0,
      coverage: null,
    };
  }

  const outgoingEdges = assetGraph.edges.filter((e) => e.fromId === asset.id);
  const incomingEdges = assetGraph.edges.filter((e) => e.toId === asset.id);
  const linkedExplorationNodes: ExplorationNode[] = [];

  for (const expGraph of explorationGraphs) {
    const linkedIds = new Set(
      expGraph.anchors
        .filter((a) => a.assetNodeId === asset.id)
        .map((a) => a.explorationNodeId)
    );
    for (const node of expGraph.nodes) {
      if (linkedIds.has(node.id)) {
        linkedExplorationNodes.push(node);
      }
    }
  }

  const coverageMatrix = computeCoverageMatrix(
    { ...assetGraph, nodes: [asset] },
    explorationGraphs
  );
  const coverage = coverageMatrix.rows[0] ?? null;
  const findingsCount = linkedExplorationNodes.filter((n) => n.type === "finding").length;

  return {
    asset,
    outgoingEdges,
    incomingEdges,
    linkedExplorationNodes,
    findingsCount,
    coverage,
  };
}
