import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import {
  createControlledLabServer,
  generateControlledLabConfig,
} from "../../src/lib/security/controlled-lab.ts";
import { validateTargetScope } from "../../src/lib/security/scope-guard.ts";
import {
  runApiBoundaryProbe,
  runRateLimitResilienceProbe,
  runWebCanaryProbe,
} from "../../src/lib/security/red-team-prober.ts";
import { createWebServer } from "../../src/server/web-server.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-lab-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("🧪 Controlled Cyber-Lab & Standalone SEA Fallback", () => {
  it("generateControlledLabConfig cria strictMode=true permitindo apenas localhost e domínios próprios", () => {
    const dir = createTempDir();
    const { configPath, config } = generateControlledLabConfig({
      baseDir: dir,
      ownedDomains: ["https://redubla.com.br/login", "meusite.dev"],
    });

    expect(fs.existsSync(configPath)).toBe(true);
    expect(config.scope.strictMode).toBe(true);
    expect(validateTargetScope("http://127.0.0.1:4040", config).allowed).toBe(true);
    expect(validateTargetScope("https://redubla.com.br", config).allowed).toBe(true);
    expect(validateTargetScope("https://api.redubla.com.br", config).allowed).toBe(true);
    expect(validateTargetScope("https://unauthorized-site.com", config).allowed).toBe(false);
    expect(validateTargetScope("https://portal.gov.br", config).allowed).toBe(false);
  });

  it("executa Red Team Probers reais contra o Lab vulnerável e comprova 100% de defesa após alternar para hardened", async () => {
    const lab = createControlledLabServer({ hardened: false });
    await new Promise<void>((resolve) => lab.server.listen(0, "127.0.0.1", () => resolve()));
    const addr = lab.server.address() as { port: number };
    const labUrl = `http://127.0.0.1:${addr.port}`;

    try {
      const apiVuln = await runApiBoundaryProbe(`${labUrl}/search?requireAuth=1`, {
        enableAuditLog: false,
      });
      const webVuln = await runWebCanaryProbe(`${labUrl}/search`, {
        enableAuditLog: false,
      });
      const rateVuln = await runRateLimitResilienceProbe(`${labUrl}/search`, {
        enableAuditLog: false,
        burstCount: 6,
      });

      expect(apiVuln.exposedCount).toBeGreaterThanOrEqual(2);
      expect(webVuln.exposedCount).toBe(4);
      expect(rateVuln.exposedCount).toBe(1);

      // Toggle Blue Team Hardened mode via /_lab/mode
      const modeRes = await fetch(`${labUrl}/_lab/mode`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ hardened: true }),
      });
      expect((await modeRes.json()).hardened).toBe(true);

      const apiHard = await runApiBoundaryProbe(`${labUrl}/search?requireAuth=1`, {
        enableAuditLog: false,
      });
      const webHard = await runWebCanaryProbe(`${labUrl}/search`, {
        enableAuditLog: false,
      });
      const rateHard = await runRateLimitResilienceProbe(`${labUrl}/search`, {
        enableAuditLog: false,
        burstCount: 6,
      });

      expect(apiHard.exposedCount).toBe(0);
      expect(webHard.exposedCount).toBe(0);
      expect(rateHard.exposedCount).toBe(0);
      expect(rateHard.blueDefenseRatePercent).toBe(100);
    } finally {
      await new Promise<void>((resolve) => lab.server.close(() => resolve()));
    }
  });

  it("createWebServer serve embeddedIndexHtml quando publicDir não existe no disco (modo SEA .exe)", async () => {
    const dir = createTempDir();
    const missingPublic = path.join(dir, "nonexistent-public");
    const { server } = createWebServer({
      baseDir: dir,
      publicDir: missingPublic,
      embeddedIndexHtml: "<!doctype html><html><body>SEA-EMBEDDED-UI</body></html>",
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address() as { port: number };
    try {
      const res = await fetch(`http://127.0.0.1:${addr.port}/`);
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).toContain("SEA-EMBEDDED-UI");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
