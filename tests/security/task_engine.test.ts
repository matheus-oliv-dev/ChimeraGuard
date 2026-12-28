import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  approveTaskSteps,
  archiveTask,
  createTask,
  getTask,
  getWorkspaceOverview,
  listTasks,
  pauseTask,
  retestTask,
  runTask,
  type TaskEngineExecutorMap,
  type TaskProgressEvent,
} from "../../src/lib/security/task-engine.ts";
import { loadExplorationGraph } from "../../src/lib/security/dual-graph-engine.ts";
import { verifyAuditLogChain } from "../../src/lib/security/ocsf-audit-logger.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-tasks-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("🎯 Deterministic Task Engine, Rule-Based Planner & Retest Loop", () => {
  it("rejeita criação de tarefa contra domínio bloqueado pelo ScopeGuard (*.gov.br)", () => {
    const dir = createTempDir();
    expect(() =>
      createTask(
        { category: "web-edge", target: "https://portal.gov.br" },
        { baseDir: dir }
      )
    ).toThrow(/bloqueado|Scope/i);
  });

  it("pausa em waiting_approval antes de etapas ACTIVE, expande regras determinísticas, grava OCSF e verifica FIXED no Retest", async () => {
    const dir = createTempDir();
    let cspFixed = false;

    const mockExecutors: TaskEngineExecutorMap = {
      audit: async () => ({
        summary: cspFixed ? "CSP ativo" : "CSP ausente",
        findings: cspFixed
          ? []
          : [
              {
                severity: "HIGH",
                category: "EDGE_HEADER",
                title: "Content-Security-Policy (CSP) ausente",
                evidence: "Header Content-Security-Policy ausente",
                remediation: "Adicionar CSP restritivo",
              },
            ],
        discoveredAssets: [
          { type: "technology", value: "PHP 8.2", label: "PHP 8.2", relation: "runs" },
        ],
        facts: [
          { key: "phpDetected", value: true },
          { key: "missingCsp", value: false },
        ],
      }),
      ssl: async () => ({
        summary: "TLS 1.3 OK",
        findings: [],
      }),
      php: async () => ({
        summary: "PHP 8.2 sem CVEs críticas",
        findings: [],
      }),
      vulns: async () => ({
        summary: "Nenhuma exposição .git/.env",
        findings: [],
      }),
    };

    const events: TaskProgressEvent[] = [];
    const created = createTask(
      {
        category: "custom",
        target: "https://staging.example.com",
        engines: ["audit", "ssl", "vulns"],
        autoExpand: true,
        requireApprovalForActive: true,
      },
      { baseDir: dir }
    );

    expect(created.status).toBe("queued");
    expect(created.steps).toHaveLength(3);

    // 1. Run -> executes passive steps (audit, ssl), planner spawns `php` (ACTIVE), pauses at `vulns` (ACTIVE)
    const pausedForApproval = await runTask(created.id, {
      baseDir: dir,
      engineExecutors: mockExecutors,
      onEvent: (ev) => events.push(ev),
    });

    expect(pausedForApproval.status).toBe("waiting_approval");
    expect(pausedForApproval.steps.some((s) => s.engineId === "php" && s.spawnedByStepId)).toBe(true);
    expect(events.some((e) => e.type === "step_spawned" && e.engineId === "php")).toBe(true);
    expect(events.some((e) => e.type === "approval_required")).toBe(true);
    expect(pausedForApproval.findings).toHaveLength(1);
    expect(pausedForApproval.findings[0].receipt.evidenceSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(pausedForApproval.findings[0].receipt.ocsfEntryHash).toMatch(/^[a-f0-9]{64}$/);

    // 2. Approve active steps and resume
    approveTaskSteps(created.id, "all", { baseDir: dir });
    const completed = await runTask(created.id, {
      baseDir: dir,
      engineExecutors: mockExecutors,
    });

    expect(completed.status).toBe("completed");
    expect(completed.progress.completed).toBe(completed.progress.total);
    expect(completed.securityGrade).toBe("B"); // 1 HIGH = 18 riskScore

    // 3. Verify OCSF audit chain integrity
    const chain = verifyAuditLogChain({ baseDir: dir });
    expect(chain.valid).toBe(true);
    expect(chain.totalEntries).toBeGreaterThanOrEqual(4);

    // 4. Retest while still broken -> STILL_OPEN
    const retestOpen = await retestTask(created.id, {
      baseDir: dir,
      engineExecutors: mockExecutors,
    });
    expect(retestOpen.report.stillOpenCount).toBe(1);
    expect(retestOpen.task.findings[0].verificationStatus).toBe("STILL_OPEN");

    // 5. Fix CSP and retest -> FIXED & Grade A+
    cspFixed = true;
    const retestFixed = await retestTask(created.id, {
      baseDir: dir,
      engineExecutors: mockExecutors,
    });
    expect(retestFixed.report.fixedCount).toBe(1);
    expect(retestFixed.task.findings[0].verificationStatus).toBe("FIXED");
    expect(retestFixed.task.findings[0].retestHistory).toHaveLength(2);
    expect(retestFixed.task.securityGrade).toBe("A+");

    // 6. Verify Exploration Graph has retest node + verifies edge
    const expGraph = loadExplorationGraph(created.id, dir);
    expect(expGraph?.nodes.some((n) => n.type === "retest")).toBe(true);
    expect(expGraph?.edges.some((e) => e.relation === "verifies")).toBe(true);

    // 7. Workspace overview, pause & archive
    const overview = getWorkspaceOverview({ baseDir: dir });
    expect(overview.stats.totalTasks).toBe(1);
    expect(overview.stats.fixedFindings).toBe(1);

    pauseTask(created.id, { baseDir: dir });
    expect(getTask(created.id, { baseDir: dir })?.status).toBe("paused");

    archiveTask(created.id, { baseDir: dir });
    expect(listTasks({ baseDir: dir })).toHaveLength(0);
    expect(listTasks({ baseDir: dir, includeArchived: true })).toHaveLength(1);
  });

  it("scruba PII das evidências (LGPD) e atualiza purpleScorecard para HARDENED após retest", async () => {
    const dir = createTempDir();
    let exposed = true;
    const task = createTask(
      {
        category: "purple-exercise",
        target: "https://purple.example.com",
        engines: ["api-probe"],
        autoExpand: false,
        requireApprovalForActive: false,
        lgpdLegalBasis: "OWNER_CONSENT",
      },
      { baseDir: dir }
    );

    const completed = await runTask(task.id, {
      baseDir: dir,
      enableAuditLog: false,
      engineExecutors: {
        "api-probe": async () => ({
          summary: exposed ? "CORS exposed" : "CORS blocked",
          findings: exposed
            ? [
                {
                  severity: "HIGH",
                  category: "CORS_ORIGIN_REFLECTION",
                  title: "CORS origin reflection",
                  evidence: "Leaked CPF 123.456.789-00 and email dev@example.com",
                  remediation: "Restrict Origin",
                },
              ]
            : [],
        }),
      },
    });

    expect(completed.findings[0].evidence).not.toContain("123.456.789-00");
    expect(completed.findings[0].evidence).toContain("[REDACTED_CPF]");
    expect(completed.findings[0].evidence).toContain("[REDACTED_EMAIL]");
    expect(completed.purpleScorecard?.exposedCount).toBe(1);
    expect(completed.purpleScorecard?.countermeasures.length).toBeGreaterThanOrEqual(1);

    exposed = false;
    const retested = await retestTask(task.id, {
      baseDir: dir,
      enableAuditLog: false,
      engineExecutors: {
        "api-probe": async () => ({ summary: "CORS blocked", findings: [] }),
      },
    });
    expect(retested.task.purpleScorecard?.hardenedCount).toBe(1);
    expect(retested.task.purpleScorecard?.exposedCount).toBe(0);
    expect(retested.task.purpleScorecard?.blueDefenseScore).toBe(100);
  });
});
