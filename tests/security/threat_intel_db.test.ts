import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  BUILTIN_THREAT_DB,
  computeThreatDbHash,
  evaluateDeclarativeAdvisories,
  isCycleEol,
  loadThreatIntelDb,
  syncThreatIntelDb,
  verifyThreatDbIntegrity,
  type ThreatIntelDatabase,
} from "../../src/lib/security/threat-intel-db.ts";
import {
  evaluatePhpVersionVulnerabilities,
  evaluateServerBannerVulnerabilities,
} from "../../src/lib/security/php-and-vuln-analyzer.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-ti-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("🔄 Threat Intelligence Live Database Engine", () => {
  it("sincroniza CISA KEV, endoflife.date e feed customizado com assinatura SHA-256 válida", async () => {
    const cacheDir = createTempDir();

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes("known_exploited_vulnerabilities.json")) {
        return new Response(
          JSON.stringify({
            vulnerabilities: [
              {
                cveID: "CVE-2026-10001",
                vendorProject: "Nginx",
                product: "Nginx",
                vulnerabilityName: "Nginx Test Zero-Day",
                dateAdded: "2026-11-20",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("endoflife.date/api/php.json")) {
        return new Response(
          JSON.stringify([
            { cycle: "8.1", eol: "2025-12-31", latest: "8.1.31" },
            { cycle: "8.3", eol: "2027-12-31", latest: "8.3.20" },
          ]),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url.includes("endoflife.date/api/")) {
        return new Response(
          JSON.stringify([{ cycle: "22", eol: "2027-04-30", lts: true }]),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (url === "https://intel.example.com/advisories.json") {
        return new Response(
          JSON.stringify({
            advisories: [
              {
                cveId: "CVE-2026-99999",
                component: "Nginx Web Server",
                productKey: "nginx",
                affectedRanges: [{ branch: "*", lessThan: "1.28.1" }],
                severity: "HIGH",
                cvssScore: 8.2,
                title: "Nginx Dynamic Advisory Test",
                description: "Regra declarativa baixada dinamicamente.",
                patchedVersion: "1.28.1+",
                remediation: "Atualizar Nginx para >= 1.28.1.",
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("Not found", { status: 404 });
    };

    const result = await syncThreatIntelDb({
      cacheDir,
      fetchImpl: mockFetch,
      customFeedUrl: "https://intel.example.com/advisories.json",
      now: new Date("2026-12-05T12:00:00.000Z"),
    });

    expect(result.success).toBe(true);
    expect(result.kevCount).toBe(1);
    expect(result.eolProductsSynced).toContain("php");
    expect(result.advisoriesCount).toBe(1);
    expect(fs.existsSync(result.dbPath)).toBe(true);

    const loaded = loadThreatIntelDb({
      cacheDir,
      now: new Date("2026-12-05T13:00:00.000Z"),
    });
    expect(loaded.source).toBe("CACHE");
    expect(loaded.integrityValid).toBe(true);
    expect(loaded.isStale).toBe(false);
    expect(verifyThreatDbIntegrity(loaded.db)).toBe(true);
  });

  it("detecta adulteração do threat-db.json via SHA-256 e faz fallback seguro para BUILTIN_THREAT_DB", async () => {
    const cacheDir = createTempDir();
    const dbPath = path.join(cacheDir, "threat-db.json");

    const tampered = {
      ...BUILTIN_THREAT_DB,
      updatedAt: "2099-01-01T00:00:00.000Z", // Altera campo sem recalcular sha256
    };
    fs.writeFileSync(dbPath, JSON.stringify(tampered), "utf-8");

    const loaded = loadThreatIntelDb({ cacheDir });
    expect(loaded.source).toBe("BUILTIN");
    expect(loaded.integrityValid).toBe(false);
    expect(loaded.warning).toContain("SHA-256");
  });

  it("tolera falha parcial de rede e retorna success=false quando todas as fontes falham", async () => {
    const cacheDir = createTempDir();

    const partialFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes("known_exploited_vulnerabilities.json")) {
        return new Response("Server Error", { status: 500 });
      }
      return new Response(
        JSON.stringify([{ cycle: "8.3", eol: "2027-12-31" }]),
        { status: 200 }
      );
    };

    const partialRes = await syncThreatIntelDb({
      cacheDir,
      fetchImpl: partialFetch,
      eolProducts: ["php"],
    });
    expect(partialRes.success).toBe(true);
    expect(partialRes.warnings.some((w) => w.includes("CISA KEV"))).toBe(true);

    const failingFetch: typeof fetch = async () => {
      throw new Error("Network offline");
    };
    const failRes = await syncThreatIntelDb({
      cacheDir,
      fetchImpl: failingFetch,
      eolProducts: ["php"],
    });
    expect(failRes.success).toBe(false);
    expect(failRes.warnings.length).toBeGreaterThan(0);
  });

  it("bloqueia customFeedUrl apontando para IP interno/metadata (proteção SSRF)", async () => {
    const cacheDir = createTempDir();
    const okFetch: typeof fetch = async () =>
      new Response(JSON.stringify([{ cycle: "8.3", eol: "2027-12-31" }]), { status: 200 });

    const res = await syncThreatIntelDb({
      cacheDir,
      fetchImpl: okFetch,
      eolProducts: ["php"],
      customFeedUrl: "https://169.254.169.254/latest/meta-data/",
    });

    expect(res.warnings.some((w) => w.includes("SSRF"))).toBe(true);
  });

  it("avalia ciclos EOL dinamicamente e enriquece PHP/Server CVEs com CISA KEV e advisories declarativos", () => {
    const refDate = new Date("2026-12-05T00:00:00.000Z");
    expect(isCycleEol("php", "8.1.30", BUILTIN_THREAT_DB, refDate)).toBe(true);
    expect(isCycleEol("php", "8.3.15", BUILTIN_THREAT_DB, refDate)).toBe(false);

    // CVE-2024-4577 está no BUILTIN_THREAT_DB.kev
    const phpEval = evaluatePhpVersionVulnerabilities("8.3.6");
    const cve4577 = phpEval.cves.find((c) => c.cveId === "CVE-2024-4577");
    expect(cve4577?.inCisaKev).toBe(true);

    // Advisory declarativo injetado via base customizada
    const customBody: Omit<ThreatIntelDatabase, "sha256"> = {
      ...BUILTIN_THREAT_DB,
      advisories: [
        {
          cveId: "CVE-2026-55555",
          component: "PHP Core",
          productKey: "php",
          affectedRanges: [{ branch: "8.3", lessThan: "8.3.20" }],
          severity: "HIGH",
          cvssScore: 8.1,
          title: "PHP 8.3 < 8.3.20 Declarative Advisory",
          description: "Detectado sem alterar código.",
          patchedVersion: "8.3.20+",
          remediation: "Atualizar PHP para >= 8.3.20.",
        },
        {
          cveId: "CVE-2026-66666",
          component: "Nginx Web Server",
          productKey: "nginx",
          affectedRanges: [{ branch: "*", lessThan: "1.28.1" }],
          severity: "CRITICAL",
          cvssScore: 9.4,
          title: "Nginx < 1.28.1 Declarative Advisory",
          description: "Detectado via regra JSON.",
          patchedVersion: "1.28.1+",
          remediation: "Atualizar Nginx.",
        },
      ],
    };
    const customDb: ThreatIntelDatabase = {
      ...customBody,
      sha256: computeThreatDbHash(customBody),
    };

    const dynPhp = evaluatePhpVersionVulnerabilities("8.3.15", { threatDb: customDb, now: refDate });
    expect(dynPhp.cves.some((c) => c.cveId === "CVE-2026-55555")).toBe(true);

    const dynNginx = evaluateServerBannerVulnerabilities("nginx/1.26.2", "", { threatDb: customDb });
    expect(dynNginx.some((c) => c.cveId === "CVE-2026-66666")).toBe(true);
    expect(evaluateDeclarativeAdvisories("nginx", "1.28.1", customDb)).toHaveLength(0);
  });
});
