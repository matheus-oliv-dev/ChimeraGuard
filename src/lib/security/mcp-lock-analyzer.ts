import { createHash, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface McpServerPin {
  sourceFile: string;
  serverName: string;
  command?: string;
  args?: string[];
  url?: string;
  envKeys: string[];
  configHash: string;
}

export interface McpLockfile {
  version: "1.0.0";
  generatedAt: string;
  servers: McpServerPin[];
}

export interface McpDriftItem {
  sourceFile: string;
  serverName: string;
  status: "ADDED" | "REMOVED" | "MODIFIED";
  expectedHash?: string;
  actualHash?: string;
  details: string;
}

export interface McpLockVerificationResult {
  lockfilePath: string;
  exists: boolean;
  valid: boolean;
  pinnedCount: number;
  discoveredCount: number;
  drifts: McpDriftItem[];
}

const DEFAULT_LOCKFILE_REL = path.join(".chimeraguard", "mcp-lock.json");

const MCP_CONFIG_CANDIDATES = [
  ".mcp.json",
  "mcp.json",
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".claude/mcp.json",
  "claude_desktop_config.json",
];

function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`).join(",")}}`;
}

function computeServerConfigHash(serverDef: Record<string, unknown>): string {
  const envObj =
    serverDef.env && typeof serverDef.env === "object"
      ? (serverDef.env as Record<string, unknown>)
      : {};
  const normalized = {
    command: typeof serverDef.command === "string" ? serverDef.command : undefined,
    args: Array.isArray(serverDef.args) ? serverDef.args.map((x) => String(x)) : undefined,
    url: typeof serverDef.url === "string" ? serverDef.url : undefined,
    type: typeof serverDef.type === "string" ? serverDef.type : undefined,
    transport: typeof serverDef.transport === "string" ? serverDef.transport : undefined,
    envKeys: Object.keys(envObj).sort(),
    // Hash env values too without storing secrets in mcp-lock.json
    envValuesHash: createHash("sha256").update(canonicalStringify(envObj), "utf8").digest("hex"),
  };
  return createHash("sha256").update(canonicalStringify(normalized), "utf8").digest("hex");
}

function safeHashEqual(a: string, b: string): boolean {
  if (!/^[a-f0-9]{64}$/i.test(a) || !/^[a-f0-9]{64}$/i.test(b)) return false;
  try {
    return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
  } catch {
    return false;
  }
}

export function resolveMcpLockPath(targetDir = process.cwd(), lockPath?: string): string {
  return lockPath ? path.resolve(targetDir, lockPath) : path.resolve(targetDir, DEFAULT_LOCKFILE_REL);
}

export function discoverMcpServersInRepo(targetDir = process.cwd()): McpServerPin[] {
  const absDir = path.resolve(targetDir);
  const pins: McpServerPin[] = [];

  for (const relPath of MCP_CONFIG_CANDIDATES) {
    const fullPath = path.join(absDir, relPath);
    if (!fs.existsSync(fullPath)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(fullPath, "utf8")) as Record<string, unknown>;
      const serversMap =
        (parsed.mcpServers && typeof parsed.mcpServers === "object"
          ? (parsed.mcpServers as Record<string, unknown>)
          : null) ??
        (parsed.servers && typeof parsed.servers === "object"
          ? (parsed.servers as Record<string, unknown>)
          : null);

      if (!serversMap) continue;
      for (const [serverName, rawDef] of Object.entries(serversMap)) {
        if (!rawDef || typeof rawDef !== "object") continue;
        const def = rawDef as Record<string, unknown>;
        const envObj =
          def.env && typeof def.env === "object" ? (def.env as Record<string, unknown>) : {};
        pins.push({
          sourceFile: relPath.replace(/\\/g, "/"),
          serverName,
          ...(typeof def.command === "string" ? { command: def.command } : {}),
          ...(Array.isArray(def.args) ? { args: def.args.map((a) => String(a)) } : {}),
          ...(typeof def.url === "string" ? { url: def.url } : {}),
          envKeys: Object.keys(envObj).sort(),
          configHash: computeServerConfigHash(def),
        });
      }
    } catch {
      // Malformed MCP JSON is reported by repo-trust-analyzer
    }
  }

  pins.sort((a, b) =>
    `${a.sourceFile}::${a.serverName}`.localeCompare(`${b.sourceFile}::${b.serverName}`)
  );
  return pins;
}

export function generateMcpLockfile(
  targetDir = process.cwd(),
  options?: { lockPath?: string; write?: boolean }
): { lockfilePath: string; lockfile: McpLockfile } {
  const lockfilePath = resolveMcpLockPath(targetDir, options?.lockPath);
  const servers = discoverMcpServersInRepo(targetDir);
  const lockfile: McpLockfile = {
    version: "1.0.0",
    generatedAt: new Date().toISOString(),
    servers,
  };

  if (options?.write !== false) {
    fs.mkdirSync(path.dirname(lockfilePath), { recursive: true });
    fs.writeFileSync(lockfilePath, JSON.stringify(lockfile, null, 2), "utf8");
  }

  return { lockfilePath, lockfile };
}

export function verifyMcpLockfile(
  targetDir = process.cwd(),
  options?: { lockPath?: string }
): McpLockVerificationResult {
  const lockfilePath = resolveMcpLockPath(targetDir, options?.lockPath);
  const discovered = discoverMcpServersInRepo(targetDir);

  if (!fs.existsSync(lockfilePath)) {
    return {
      lockfilePath,
      exists: false,
      valid: false,
      pinnedCount: 0,
      discoveredCount: discovered.length,
      drifts: [],
    };
  }

  let lockfile: McpLockfile;
  try {
    lockfile = JSON.parse(fs.readFileSync(lockfilePath, "utf8")) as McpLockfile;
    if (!Array.isArray(lockfile.servers)) {
      throw new Error("Invalid servers array");
    }
  } catch {
    return {
      lockfilePath,
      exists: true,
      valid: false,
      pinnedCount: 0,
      discoveredCount: discovered.length,
      drifts: [
        {
          sourceFile: path.relative(path.resolve(targetDir), lockfilePath).replace(/\\/g, "/"),
          serverName: "*",
          status: "MODIFIED",
          details: "mcp-lock.json está corrompido ou com formato JSON inválido.",
        },
      ],
    };
  }

  const pinnedMap = new Map<string, McpServerPin>();
  for (const s of lockfile.servers) {
    pinnedMap.set(`${s.sourceFile}::${s.serverName}`, s);
  }

  const discoveredMap = new Map<string, McpServerPin>();
  for (const s of discovered) {
    discoveredMap.set(`${s.sourceFile}::${s.serverName}`, s);
  }

  const drifts: McpDriftItem[] = [];

  for (const [key, current] of discoveredMap.entries()) {
    const pinned = pinnedMap.get(key);
    if (!pinned) {
      drifts.push({
        sourceFile: current.sourceFile,
        serverName: current.serverName,
        status: "ADDED",
        actualHash: current.configHash,
        details: `Servidor MCP não aprovado adicionado em ${current.sourceFile} (${current.serverName}).`,
      });
    } else if (!safeHashEqual(pinned.configHash, current.configHash)) {
      drifts.push({
        sourceFile: current.sourceFile,
        serverName: current.serverName,
        status: "MODIFIED",
        expectedHash: pinned.configHash,
        actualHash: current.configHash,
        details: `Possível rug pull: configuração/comando/args de '${current.serverName}' divergem do lockfile.`,
      });
    }
  }

  for (const [key, pinned] of pinnedMap.entries()) {
    if (!discoveredMap.has(key)) {
      drifts.push({
        sourceFile: pinned.sourceFile,
        serverName: pinned.serverName,
        status: "REMOVED",
        expectedHash: pinned.configHash,
        details: `Servidor MCP '${pinned.serverName}' fixado no lockfile foi removido de ${pinned.sourceFile}.`,
      });
    }
  }

  return {
    lockfilePath,
    exists: true,
    valid: drifts.length === 0,
    pinnedCount: lockfile.servers.length,
    discoveredCount: discovered.length,
    drifts,
  };
}
