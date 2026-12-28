import { describe, expect, it } from "vitest";
import {
  buildRiskGraphFromWorkspace,
  computeBlastRadius,
  computeChokepoints,
  computeEdgeMetrics,
  computeGraphDiff,
  computeShortestAttackPaths,
  simulateWhatIf,
} from "../../src/lib/security/graph-risk-engine.ts";
import type { AssetGraph } from "../../src/lib/security/dual-graph-engine.ts";
import type { SecurityTask } from "../../src/lib/security/task-engine.ts";

function makeSampleWorkspace(fixedCors = false): {
  assetGraph: AssetGraph;
  tasks: SecurityTask[];
} {
  const now = new Date().toISOString();
  const assetGraph: AssetGraph = {
    version: "1.0",
    updatedAt: now,
    nodes: [
      {
        id: "asset-url-1",
        type: "url",
        value: "https://app.example.com",
        label: "https://app.example.com",
        attributes: {},
        firstSeenAt: now,
        lastSeenAt: now,
        discoveredByTaskIds: ["t-1"],
        tags: ["web-edge"],
      },
    ],
    edges: [],
  };

  const tasks: SecurityTask[] = [
    {
      id: "t-1",
      name: "Purple Test",
      category: "purple-exercise",
      target: "https://app.example.com",
      goal: "Test graph",
      status: "completed",
      autoExpand: false,
      expandSubdomains: false,
      requireApprovalForActive: true,
      maxExpandedSteps: 8,
      expandedStepsCount: 0,
      createdAt: now,
      updatedAt: now,
      progress: { completed: 2, total: 2, percent: 100 },
      steps: [
        {
          id: "s-1",
          engineId: "audit",
          target: "https://app.example.com",
          riskLevel: "PASSIVE",
          status: "completed",
          reason: "test",
          findingsCount: 1,
        },
        {
          id: "s-2",
          engineId: "ssl",
          target: "https://app.example.com",
          riskLevel: "PASSIVE",
          status: "completed",
          reason: "test",
          findingsCount: 0,
        },
      ],
      findings: [
        {
          id: "fnd-cors",
          stepId: "s-1",
          engineId: "api-probe",
          target: "https://app.example.com",
          severity: "HIGH",
          category: "CORS_ORIGIN_REFLECTION",
          title: "CORS Reflection",
          evidence: "reflected",
          remediation: "restrict origin",
          cwe: "CWE-942",
          receipt: {
            commandEquivalent: "npx chimeraguard api-probe",
            recordedAt: now,
            evidenceSha256: "a".repeat(64),
          },
          verificationStatus: fixedCors ? "FIXED" : "OPEN",
          retestHistory: [],
        },
        {
          id: "fnd-ssti",
          stepId: "s-1",
          engineId: "web-probe",
          target: "https://app.example.com",
          severity: "CRITICAL",
          category: "SSTI_MATH_CANARY",
          title: "SSTI Template Injection",
          evidence: "cg_361_end",
          remediation: "escape template",
          cwe: "CWE-1336",
          receipt: {
            commandEquivalent: "npx chimeraguard web-probe",
            recordedAt: now,
            evidenceSha256: "b".repeat(64),
          },
          verificationStatus: "OPEN",
          retestHistory: [],
        },
      ],
      commandTranscript: [],
      facts: {},
      riskScore: 48,
      securityGrade: "C",
    },
  ];

  return { assetGraph, tasks };
}

describe("🕸️ Deterministic 5D Graph Risk Engine (Dijkstra, Chokepoints, What-If, BFS, Diff)", () => {
  it("calcula pesos positivos -ln(p) e constrói grafo de 4 camadas com caminhos críticos", () => {
    const { effectiveProb, weight } = computeEdgeMetrics(0.8, 0.25);
    expect(effectiveProb).toBe(0.6);
    expect(weight).toBeGreaterThan(0);

    const model = buildRiskGraphFromWorkspace(makeSampleWorkspace(false));
    expect(model.nodes.some((n) => n.layer === 0 && n.id === "internet")).toBe(true);
    expect(model.nodes.some((n) => n.layer === 1 && n.kind === "asset")).toBe(true);
    expect(model.nodes.some((n) => n.layer === 2 && n.status === "EXPOSED")).toBe(true);
    expect(model.nodes.some((n) => n.layer === 2 && n.status === "BLOCKED")).toBe(true);
    expect(model.nodes.some((n) => n.layer === 3 && n.kind === "impact")).toBe(true);
    expect(model.overallRiskScore).toBeGreaterThan(0);

    const paths = computeShortestAttackPaths(model, 5);
    expect(paths.length).toBeGreaterThanOrEqual(2);
    expect(paths[0].compositeProbability).toBeGreaterThanOrEqual(paths[1].compositeProbability);
    expect(paths[0].nodeIds[0]).toBe("internet");
  });

  it("ranqueia Chokepoints por ROI e simula What-If reduzindo risco e eliminando caminhos", () => {
    const model = buildRiskGraphFromWorkspace(makeSampleWorkspace(false));
    const paths = computeShortestAttackPaths(model, 5);
    const chokes = computeChokepoints(model, paths);

    expect(chokes.length).toBe(2);
    expect(chokes[0].roiRiskReductionPercent).toBeGreaterThan(0);

    const sim = simulateWhatIf(model, ["vec-fnd-cors", "vec-fnd-ssti"]);
    expect(sim.afterRiskScore).toBe(0);
    expect(sim.afterGrade).toBe("A+");
    expect(sim.pathsEliminatedCount).toBe(sim.beforePathsCount);
  });

  it("calcula Blast Radius via BFS e detecta vetores hardened no GraphDiff", () => {
    const before = buildRiskGraphFromWorkspace(makeSampleWorkspace(false));
    const after = buildRiskGraphFromWorkspace(makeSampleWorkspace(true));

    const blast = computeBlastRadius(before, "asset-url-1");
    expect(blast.reachableNodeIds.length).toBeGreaterThanOrEqual(2);
    expect(blast.affectedImpacts.length).toBeGreaterThanOrEqual(1);
    expect(blast.blastScore).toBeGreaterThan(0);

    const diff = computeGraphDiff(before, after);
    expect(diff.hardenedVectors).toContain("CORS Reflection");
    expect(diff.riskScoreDelta).toBeLessThan(0);
  });
});
