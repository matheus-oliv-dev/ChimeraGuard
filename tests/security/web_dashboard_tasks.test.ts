import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createWebServer } from "../../src/server/web-server.ts";
import type { TaskEngineExecutorMap } from "../../src/lib/security/task-engine.ts";

describe("🖥️ Web Dashboard Ops & Tasks REST/SSE API", () => {
  let server: http.Server;
  let baseUrl: string;
  let tmpDir: string;
  let issuePresent = true;

  const mockExecutors: TaskEngineExecutorMap = {
    audit: async () => ({
      summary: issuePresent ? "CSP missing" : "CSP OK",
      findings: issuePresent
        ? [
            {
              severity: "HIGH",
              category: "EDGE_HEADER",
              title: "CSP missing",
              evidence: "No CSP header",
              remediation: "Set CSP",
            },
          ]
        : [],
    }),
    methods: async () => ({
      summary: "HTTP methods OK",
      findings: [],
    }),
  };

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-web-ops-"));
    const created = createWebServer({
      baseDir: tmpDir,
      engineExecutors: mockExecutors,
      fetchImpl: (async () =>
        new Response("ok", { status: 429, headers: { "retry-after": "15" } })) as typeof fetch,
    });
    server = created.server;
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => {
        const addr = server.address();
        if (addr && typeof addr === "object") {
          baseUrl = `http://127.0.0.1:${addr.port}`;
        }
        resolve();
      });
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("rejeita POST /api/tasks sem acceptedTerms ou contra domínio bloqueado", async () => {
    const noTerms = await fetch(`${baseUrl}/api/tasks`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        category: "web-edge",
        target: "https://staging.example.com",
        acceptedTerms: false,
      }),
    });
    expect(noTerms.status).toBe(403);

    const blocked = await fetch(`${baseUrl}/api/tasks`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        category: "web-edge",
        target: "https://portal.gov.br",
        acceptedTerms: true,
      }),
    });
    expect(blocked.status).toBe(403);
  });

  it("executa ciclo completo create -> waiting_approval -> approve -> retest -> SSE stream -> workspace", async () => {
    const createRes = await fetch(`${baseUrl}/api/tasks`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        category: "custom",
        target: "https://staging.example.com",
        engines: ["audit", "methods"],
        autoExpand: false,
        requireApprovalForActive: true,
        acceptedTerms: true,
        runImmediately: true,
      }),
    });
    expect(createRes.status).toBe(201);
    const createdData = await createRes.json();
    const taskId = createdData.task.id;
    expect(createdData.task.status).toBe("waiting_approval");

    const approveRes = await fetch(`${baseUrl}/api/tasks/${taskId}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ runAfter: true }),
    });
    expect(approveRes.status).toBe(200);
    const approvedData = await approveRes.json();
    expect(approvedData.task.status).toBe("completed");

    issuePresent = false;
    const retestRes = await fetch(`${baseUrl}/api/tasks/${taskId}/retest`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    expect(retestRes.status).toBe(200);
    const retestData = await retestRes.json();
    expect(retestData.report.fixedCount).toBe(1);

    const wsRes = await fetch(`${baseUrl}/api/workspace`);
    expect(wsRes.status).toBe(200);
    const wsData = await wsRes.json();
    expect(wsData.stats.totalTasks).toBe(1);
    expect(wsData.stats.fixedFindings).toBe(1);

    const assetsRes = await fetch(`${baseUrl}/api/assets`);
    expect(assetsRes.status).toBe(200);
    const assetsData = await assetsRes.json();
    expect(assetsData.assetGraph.nodes.length).toBeGreaterThanOrEqual(1);

    const purpleRes = await fetch(`${baseUrl}/api/tasks/${taskId}/purple`);
    expect(purpleRes.status).toBe(200);
    const purpleData = await purpleRes.json();
    expect(purpleData.scorecard.hardenedCount).toBe(1);
    expect(purpleData.sigmaBundleYaml).toContain("ChimeraGuard");

    const blueRes = await fetch(`${baseUrl}/api/blue-rules`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ taskId }),
    });
    expect(blueRes.status).toBe(200);
    const blueData = await blueRes.json();
    expect(blueData.total).toBe(1);

    // Check SSE initial snapshot
    const controller = new AbortController();
    const sseRes = await fetch(`${baseUrl}/api/tasks/${taskId}/stream`, {
      signal: controller.signal,
    });
    expect(sseRes.status).toBe(200);
    expect(sseRes.headers.get("content-type")).toContain("text/event-stream");
    const reader = sseRes.body!.getReader();
    const firstChunk = await reader.read();
    const text = new TextDecoder().decode(firstChunk.value);
    expect(text).toContain("event: snapshot");
    controller.abort();
  });

  it("expõe /api/graph/*, /api/logs, /api/red-probe e ciclo completo do Cyber-Lab (/api/lab/*)", async () => {
    const graphRes = await fetch(`${baseUrl}/api/graph/analysis`);
    expect(graphRes.status).toBe(200);
    const graphData = await graphRes.json();
    expect(graphData.model).toBeDefined();
    expect(Array.isArray(graphData.attackPaths)).toBe(true);

    const whatIfRes = await fetch(`${baseUrl}/api/graph/what-if`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mitigateNodeIds: [] }),
    });
    expect(whatIfRes.status).toBe(200);
    expect((await whatIfRes.json()).simulation).toBeDefined();

    const blastRes = await fetch(`${baseUrl}/api/graph/blast-radius`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ nodeId: "internet" }),
    });
    expect(blastRes.status).toBe(200);
    expect((await blastRes.json()).blastRadius.startNodeId).toBe("internet");

    const logsRes = await fetch(`${baseUrl}/api/logs?limit=10`);
    expect(logsRes.status).toBe(200);
    const logsData = await logsRes.json();
    expect(logsData.verification.valid).toBe(true);

    const redBlocked = await fetch(`${baseUrl}/api/red-probe`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://portal.gov.br", acceptedTerms: true }),
    });
    expect(redBlocked.status).toBe(403);

    const redOk = await fetch(`${baseUrl}/api/red-probe`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: "https://staging.example.com",
        acceptedTerms: true,
        probes: ["rate"],
        burstCount: 3,
      }),
    });
    expect(redOk.status).toBe(200);
    const redData = await redOk.json();
    expect(redData.scorecard.blockedCount).toBe(1);

    // Embedded Cyber-Lab lifecycle
    const st0 = await (await fetch(`${baseUrl}/api/lab/status`)).json();
    expect(st0.running).toBe(false);

    const st1 = await (
      await fetch(`${baseUrl}/api/lab/start`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ephemeral: true, hardened: false }),
      })
    ).json();
    expect(st1.running).toBe(true);
    expect(st1.url).toContain("http://127.0.0.1:");
    expect(st1.hardened).toBe(false);

    const st2 = await (
      await fetch(`${baseUrl}/api/lab/mode`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hardened: true }),
      })
    ).json();
    expect(st2.hardened).toBe(true);

    const st3 = await (
      await fetch(`${baseUrl}/api/lab/stop`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      })
    ).json();
    expect(st3.running).toBe(false);
  });
});
