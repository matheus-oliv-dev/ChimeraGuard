import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  appendOcsfAuditEvent,
  readOcsfAuditEvents,
  resolveAuditLogPath,
  verifyAuditLogChain,
} from "../../src/lib/security/ocsf-audit-logger.ts";
import { handleMcpMessage } from "../../src/lib/security/mcp-server.ts";

describe("ocsf-audit-logger", () => {
  it("writes hash-chained OCSF events and verifies chain integrity", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "chimera-ocsf-"));
    try {
      const ev1 = appendOcsfAuditEvent(
        {
          activity_id: 1,
          activity_name: "Scan",
          class_uid: 6007,
          class_name: "Scan Activity",
          severity_id: 1,
          status_id: 1,
          message: "Primeiro scan limpo",
        },
        { baseDir: tmpDir }
      );
      const ev2 = appendOcsfAuditEvent(
        {
          activity_id: 1,
          activity_name: "Scan",
          class_uid: 6007,
          class_name: "Scan Activity",
          severity_id: 4,
          status_id: 2,
          message: "Segundo scan com achado HIGH",
        },
        { baseDir: tmpDir }
      );

      expect(ev1.prev_hash).toBe("0".repeat(64));
      expect(ev2.prev_hash).toBe(ev1.entry_hash);

      const check = verifyAuditLogChain({ baseDir: tmpDir });
      expect(check.valid).toBe(true);
      expect(check.totalEntries).toBe(2);
      expect(check.lastHash).toBe(ev2.entry_hash);

      const events = readOcsfAuditEvents({ baseDir: tmpDir, limit: 1 });
      expect(events).toHaveLength(1);
      expect(events[0].message).toBe("Segundo scan com achado HIGH");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("detects tampering when a line in audit-log.jsonl is modified", () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "chimera-ocsf-tamper-"));
    try {
      appendOcsfAuditEvent(
        {
          activity_id: 1,
          activity_name: "Scan",
          class_uid: 6007,
          class_name: "Scan Activity",
          severity_id: 1,
          status_id: 1,
          message: "Evento original",
        },
        { baseDir: tmpDir }
      );
      appendOcsfAuditEvent(
        {
          activity_id: 1,
          activity_name: "Scan",
          class_uid: 6007,
          class_name: "Scan Activity",
          severity_id: 1,
          status_id: 1,
          message: "Evento 2",
        },
        { baseDir: tmpDir }
      );

      const logPath = resolveAuditLogPath(tmpDir);
      const lines = fs.readFileSync(logPath, "utf8").split(/\r?\n/).filter(Boolean);
      const tampered = JSON.parse(lines[0]) as Record<string, unknown>;
      tampered.message = "Evento adulterado";
      lines[0] = JSON.stringify(tampered);
      fs.writeFileSync(logPath, `${lines.join("\n")}\n`, "utf8");

      const check = verifyAuditLogChain({ baseDir: tmpDir });
      expect(check.valid).toBe(false);
      expect(check.brokenAtLine).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("logs MCP tool calls when enableAuditLog is explicitly enabled", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "chimera-mcp-log-"));
    try {
      await handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "chimera_trust_check", arguments: { directory: tmpDir } },
        },
        { enableAuditLog: true, auditLogDir: tmpDir }
      );

      const events = readOcsfAuditEvents({ baseDir: tmpDir });
      expect(events).toHaveLength(1);
      expect(events[0].class_uid).toBe(6003);
      expect(events[0].metadata.toolName).toBe("chimera_trust_check");
      expect(verifyAuditLogChain({ baseDir: tmpDir }).valid).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
