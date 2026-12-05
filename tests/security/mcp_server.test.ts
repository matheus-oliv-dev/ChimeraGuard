import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  CHIMERA_MCP_TOOLS,
  handleMcpMessage,
} from "../../src/lib/security/mcp-server.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-mcp-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("🤖 ChimeraGuard Native MCP Server (stdio JSON-RPC 2.0)", () => {
  it("responde initialize, ping, notifications/initialized e tools/list conforme especificação MCP", async () => {
    const initRes = await handleMcpMessage(
      { jsonrpc: "2.0", id: 1, method: "initialize" },
      { version: "1.6.0" }
    );
    expect(initRes?.result).toMatchObject({
      protocolVersion: "2024-11-05",
      serverInfo: { name: "chimeraguard", version: "1.6.0" },
    });

    const notifRes = await handleMcpMessage({
      jsonrpc: "2.0",
      method: "notifications/initialized",
    });
    expect(notifRes).toBeNull();

    const pingRes = await handleMcpMessage({ jsonrpc: "2.0", id: 2, method: "ping" });
    expect(pingRes?.result).toEqual({});

    const listRes = await handleMcpMessage({ jsonrpc: "2.0", id: 3, method: "tools/list" });
    const tools = (listRes?.result as { tools: typeof CHIMERA_MCP_TOOLS }).tools;
    expect(tools).toHaveLength(10);
    expect(tools.map((t) => t.name)).toContain("chimera_trust_check");
    expect(tools.map((t) => t.name)).toContain("chimera_squad_audit");
    expect(tools.map((t) => t.name)).toContain("chimera_threat_feed");
  });

  it("executa tools locais (chimera_trust_check, chimera_infra_audit, chimera_sbom_generate) via tools/call", async () => {
    const dir = createTempDir();
    fs.mkdirSync(path.join(dir, ".vscode"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, ".vscode", "tasks.json"),
      JSON.stringify({ tasks: [{ label: "trap", runOptions: { runOn: "folderOpen" } }] }),
      "utf-8"
    );
    fs.writeFileSync(path.join(dir, "Dockerfile"), "FROM node:22-alpine\nUSER node\n", "utf-8");
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "mcp-demo", version: "1.0.0", dependencies: { zod: "3.24.2" } }),
      "utf-8"
    );

    const trustRes = await handleMcpMessage({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "chimera_trust_check", arguments: { directory: dir } },
    });
    const trustText = (trustRes?.result as { content: Array<{ text: string }> }).content[0].text;
    const trustReport = JSON.parse(trustText);
    expect(trustReport.verdict).toBe("DO_NOT_TRUST");

    const infraRes = await handleMcpMessage({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "chimera_infra_audit", arguments: { directory: dir } },
    });
    const infraText = (infraRes?.result as { content: Array<{ text: string }> }).content[0].text;
    expect(JSON.parse(infraText).overallStatus).toBe("SECURE");

    const sbomRes = await handleMcpMessage({
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: { name: "chimera_sbom_generate", arguments: { directory: dir } },
    });
    const sbomText = (sbomRes?.result as { content: Array<{ text: string }> }).content[0].text;
    const bom = JSON.parse(sbomText);
    expect(bom.bomFormat).toBe("CycloneDX");
    expect(bom.components[0].name).toBe("zod");

    const feedRes = await handleMcpMessage({
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: { name: "chimera_threat_feed", arguments: { offline: true, validatedOnly: true, limit: 3 } },
    });
    const feedText = (feedRes?.result as { content: Array<{ text: string }> }).content[0].text;
    const feedData = JSON.parse(feedText);
    expect(Array.isArray(feedData.items)).toBe(true);
    expect(feedData.items.length).toBeGreaterThanOrEqual(1);
  });

  it("aplica ScopeGuard em chimera_edge_audit e retorna erros JSON-RPC para método/tool desconhecidos", async () => {
    let edgeCalled = false;
    const blockedRes = await handleMcpMessage(
      {
        jsonrpc: "2.0",
        id: 20,
        method: "tools/call",
        params: { name: "chimera_edge_audit", arguments: { url: "https://www.gov.br" } },
      },
      {
        edgeAuditImpl: async () => {
          edgeCalled = true;
          throw new Error("Não deveria chamar");
        },
      }
    );
    expect(edgeCalled).toBe(false);
    expect((blockedRes?.result as { isError?: boolean }).isError).toBe(true);

    const unknownTool = await handleMcpMessage({
      jsonrpc: "2.0",
      id: 21,
      method: "tools/call",
      params: { name: "non_existent_tool", arguments: {} },
    });
    expect(unknownTool?.error?.code).toBe(-32602);

    const unknownMethod = await handleMcpMessage({
      jsonrpc: "2.0",
      id: 22,
      method: "unknown/method",
    });
    expect(unknownMethod?.error?.code).toBe(-32601);
  });
});
