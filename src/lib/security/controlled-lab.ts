import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import type { ObsidianConfig } from "../config/obsidian-config.ts";

export interface ControlledLabConfigResult {
  configPath: string;
  config: ObsidianConfig;
}

export interface ControlledLabServer {
  server: http.Server;
  isHardened: () => boolean;
  setHardened: (v: boolean) => void;
}

function normalizeOwnedDomain(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0]
    .split("?")[0]
    .split(":")[0]
    .replace(/^\*\./, "");
}

/**
 * Generates a strict ScopeGuard configuration (`strictMode: true`) allowing only
 * localhost/loopback, *.local, *.test, and explicitly owned domains (e.g. redubla.com.br).
 */
export function generateControlledLabConfig(options?: {
  baseDir?: string;
  ownedDomains?: string[];
  overwrite?: boolean;
}): ControlledLabConfigResult {
  const baseDir = options?.baseDir ?? process.cwd();
  const configPath = path.resolve(baseDir, "chimeraguard.config.json");

  const allowSet = new Set<string>(["localhost", "127.0.0.1", "::1", "*.local", "*.test"]);
  for (const rawDomain of options?.ownedDomains ?? []) {
    const clean = normalizeOwnedDomain(rawDomain);
    if (!clean) continue;
    allowSet.add(clean);
    allowSet.add(`*.${clean}`);
  }

  const config: ObsidianConfig = {
    version: "2.0.0",
    scope: {
      strictMode: true,
      allowlist: Array.from(allowSet),
      blocklist: ["*.gov.br", "*.mil.br", "*.jus.br", "*.edu.br", "*.gov", "*.mil"],
    },
    ai: {
      enabled: false,
      provider: "offline",
      maxRequestsPerHour: 10,
      cacheTtlHours: 72,
    },
    threatIntel: {
      autoRefreshHours: 24,
      failOnSeverity: "HIGH",
    },
  };

  if (options?.overwrite !== false || !fs.existsSync(configPath)) {
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2), "utf8");
  }

  return { configPath, config };
}

function escapeHtmlBasic(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function readSmallBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let data = "";
    req.on("data", (chunk) => {
      data += chunk;
      if (data.length > 16384) req.destroy();
    });
    req.on("end", () => resolve(data));
    req.on("error", () => resolve(""));
  });
}

/**
 * Creates a strictly local (127.0.0.1) Red/Blue/Purple Team training server
 * with a toggleable `hardened` posture for safe, non-destructive security study.
 */
export function createControlledLabServer(options?: {
  hardened?: boolean;
}): ControlledLabServer {
  let hardened = options?.hardened ?? false;
  let requestCounter = 0;

  const setHardened = (v: boolean) => {
    hardened = Boolean(v);
    requestCounter = 0;
  };

  const server = http.createServer(async (req, res) => {
    const rawUrl = req.url || "/";
    const parsedUrl = new URL(rawUrl, "http://127.0.0.1");
    const pathname = parsedUrl.pathname;

    // Mode toggle endpoint for Purple Team exercises
    if (pathname === "/_lab/mode" && req.method === "POST") {
      const body = await readSmallBody(req);
      try {
        const json = JSON.parse(body || "{}") as { hardened?: boolean };
        if (typeof json.hardened === "boolean") {
          setHardened(json.hardened);
        }
      } catch {
        // Ignore malformed body
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ hardened }));
      return;
    }

    if (hardened) {
      res.setHeader(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none';"
      );
      res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
      res.setHeader("X-Frame-Options", "DENY");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
      res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
      res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    }

    // Rate-limit simulation on non-mode endpoints
    requestCounter++;
    if (hardened && requestCounter > 4) {
      res.setHeader("X-RateLimit-Limit", "4");
      res.setHeader("Retry-After", "10");
      res.writeHead(429, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Rate limit enforced by Blue Team Lab." }));
      return;
    }
    if (hardened) {
      res.setHeader("X-RateLimit-Limit", "4");
    }

    // CORS handling
    const reqOrigin = req.headers.origin;
    if (!hardened && reqOrigin) {
      res.setHeader("Access-Control-Allow-Origin", reqOrigin);
      res.setHeader("Access-Control-Allow-Credentials", "true");
    }

    // OpenAPI exposure
    if (pathname === "/openapi.json") {
      if (!hardened) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ openapi: "3.0.3", info: { title: "ChimeraLab API", version: "1.0.0" } }));
      } else {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Forbidden" }));
      }
      return;
    }

    // GraphQL introspection exposure
    if (pathname === "/graphql" && req.method === "POST") {
      if (!hardened) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ data: { __schema: { types: [{ name: "Query" }] } } }));
      } else {
        res.writeHead(403, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Introspection disabled" }));
      }
      return;
    }

    // BOLA & JWT alg:none endpoint
    if (pathname === "/api/orders/1") {
      const auth = req.headers.authorization || "";
      const isAlgNone = auth.startsWith("Bearer eyJhbGciOiJub25l");
      if (!auth) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }
      if (isAlgNone) {
        if (!hardened) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ orderId: 1, status: "paid" }));
        } else {
          res.writeHead(401, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Invalid JWT algorithm" }));
        }
        return;
      }
      if (auth === "Bearer tok-a") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ orderId: 1, owner: "user-a" }));
        return;
      }
      if (auth === "Bearer tok-b") {
        if (!hardened) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ orderId: 1, owner: "user-a" }));
        } else {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Forbidden: BOLA blocked" }));
        }
        return;
      }
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Unauthorized" }));
      return;
    }

    // Open Redirect endpoint
    if (pathname === "/redirect") {
      const nextUrl =
        parsedUrl.searchParams.get("url") ||
        parsedUrl.searchParams.get("next") ||
        parsedUrl.searchParams.get("redirect") ||
        "/";
      if (!hardened) {
        res.writeHead(302, { Location: nextUrl });
        res.end();
      } else {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "External redirects blocked" }));
      }
      return;
    }

    // Root / Search: XSS canary, SSTI math canary, CRLF canary, Host Header canary, JWT alg:none check
    const auth = req.headers.authorization || "";
    if (auth.startsWith("Bearer eyJhbGciOiJub25l")) {
      res.writeHead(hardened ? 401 : 200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ hardened, auth: hardened ? "rejected" : "accepted" }));
      return;
    }

    if (parsedUrl.searchParams.get("requireAuth") === "1" && !auth) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Authentication required" }));
      return;
    }

    if (!hardened && /%0d%0aX-Chimera-Canary:1/i.test(rawUrl)) {
      res.setHeader("X-Chimera-Canary", "1");
    }

    const q = parsedUrl.searchParams.get("q") || "";
    let renderedQ = hardened ? escapeHtmlBasic(q) : q;
    if (!hardened && q.includes("cg_{{19*19}}_end")) {
      renderedQ = renderedQ.replace("cg_{{19*19}}_end", "cg_361_end");
    }

    const fwdHost = req.headers["x-forwarded-host"];
    const canonicalTag =
      !hardened && typeof fwdHost === "string" && fwdHost
        ? `<link rel="canonical" href="https://${fwdHost}/">`
        : `<link rel="canonical" href="http://127.0.0.1/">`;

    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(
      `<!DOCTYPE html><html><head>${canonicalTag}<title>ChimeraGuard Lab</title></head><body><h1>ChimeraGuard Controlled Cyber-Lab</h1><p>Mode: ${hardened ? "HARDENED (BLUE)" : "VULNERABLE (RED PRACTICE)"}</p><div>Query: ${renderedQ}</div></body></html>`
    );
  });

  return {
    server,
    isHardened: () => hardened,
    setHardened,
  };
}
