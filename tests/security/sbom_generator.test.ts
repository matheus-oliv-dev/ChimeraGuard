import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  buildPurl,
  generateCycloneDxSbom,
  parseSriIntegrityToCycloneDxHash,
} from "../../src/lib/security/sbom-generator.ts";
import type { DependencyAuditReport } from "../../src/lib/security/dependency-supply-chain-analyzer.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-sbom-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("📄 CycloneDX v1.5 SBOM Generator", () => {
  it("constrói PURLs válidos para npm (simples e @scope), PyPI, Packagist e Go", () => {
    expect(
      buildPurl({
        name: "zod",
        version: "3.24.2",
        ecosystem: "npm",
        isDev: false,
        isDirect: true,
        sourceFile: "package-lock.json",
      })
    ).toBe("pkg:npm/zod@3.24.2");

    expect(
      buildPurl({
        name: "@supabase/supabase-js",
        version: "2.49.1",
        ecosystem: "npm",
        isDev: false,
        isDirect: true,
        sourceFile: "package-lock.json",
      })
    ).toBe("pkg:npm/%40supabase/supabase-js@2.49.1");

    expect(
      buildPurl({
        name: "FastAPI",
        version: "0.110.0",
        ecosystem: "PyPI",
        isDev: false,
        isDirect: true,
        sourceFile: "requirements.txt",
      })
    ).toBe("pkg:pypi/fastapi@0.110.0");

    expect(
      buildPurl({
        name: "laravel/framework",
        version: "11.1.0",
        ecosystem: "Packagist",
        isDev: false,
        isDirect: false,
        sourceFile: "composer.lock",
      })
    ).toBe("pkg:composer/laravel/framework@11.1.0");

    expect(
      buildPurl({
        name: "github.com/gin-gonic/gin",
        version: "v1.9.1",
        ecosystem: "Go",
        isDev: false,
        isDirect: true,
        sourceFile: "go.mod",
      })
    ).toBe("pkg:golang/github.com/gin-gonic/gin@v1.9.1");
  });

  it("converte integridade SRI sha512 Base64 para hexadecimal CycloneDX", () => {
    const sampleBuf = Buffer.alloc(64, 0xab);
    const sri = `sha512-${sampleBuf.toString("base64")}`;
    const hash = parseSriIntegrityToCycloneDxHash(sri);
    expect(hash).not.toBeNull();
    expect(hash?.alg).toBe("SHA-512");
    expect(hash?.content).toHaveLength(128);
    expect(hash?.content).toBe("ab".repeat(64));
  });

  it("gera SBOM CycloneDX v1.5 completo com hashes e vulnerabilidades VEX vinculadas", () => {
    const dir = createTempDir();
    const sampleBuf = Buffer.alloc(64, 0x11);
    const integrity = `sha512-${sampleBuf.toString("base64")}`;

    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "my-service", version: "2.1.0", dependencies: { zod: "^3.24.2" } }),
      "utf-8"
    );
    fs.writeFileSync(
      path.join(dir, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          "": { dependencies: { zod: "^3.24.2" } },
          "node_modules/zod": {
            version: "3.24.2",
            resolved: "https://registry.npmjs.org/zod/-/zod-3.24.2.tgz",
            integrity,
          },
        },
      }),
      "utf-8"
    );

    const mockAuditReport: DependencyAuditReport = {
      directory: dir,
      scannedAt: new Date().toISOString(),
      offlineMode: true,
      ecosystemsDetected: ["npm"],
      lockfilesAnalyzed: ["package-lock.json"],
      totalPackagesScanned: 1,
      directDependenciesCount: 1,
      vulnerabilities: [
        {
          id: "GHSA-test-1234",
          aliases: ["CVE-2026-12345"],
          cveIds: ["CVE-2026-12345"],
          packageName: "zod",
          installedVersion: "3.24.2",
          ecosystem: "npm",
          sourceFile: "package-lock.json",
          severity: "HIGH",
          cvssScore: 7.5,
          isMalicious: false,
          inCisaKev: true,
          kevDateAdded: "2026-12-01",
          fixedVersion: "3.25.0",
          summary: "Test vulnerability in zod",
          references: [],
        },
      ],
      supplyChainFindings: [],
      summary: {
        critical: 0,
        high: 1,
        medium: 0,
        low: 0,
        maliciousCount: 0,
        kevCount: 1,
        totalIssues: 1,
      },
      riskScore: 50,
      securityGrade: "C",
      overallStatus: "CRITICAL",
      threatDbInfo: {
        source: "BUILTIN",
        updatedAt: "2026-12-01T00:00:00.000Z",
        kevCount: 6,
        isStale: false,
      },
      warnings: [],
      durationMs: 10,
    };

    const bom = generateCycloneDxSbom(dir, {
      toolVersion: "1.6.0",
      auditReport: mockAuditReport,
    });

    expect(bom.bomFormat).toBe("CycloneDX");
    expect(bom.specVersion).toBe("1.5");
    expect(bom.serialNumber.startsWith("urn:uuid:")).toBe(true);
    expect(bom.metadata.component.name).toBe("my-service");
    expect(bom.metadata.component.version).toBe("2.1.0");
    expect(bom.components).toHaveLength(1);
    expect(bom.components[0].purl).toBe("pkg:npm/zod@3.24.2");
    expect(bom.components[0].hashes?.[0].alg).toBe("SHA-512");
    expect(bom.vulnerabilities).toHaveLength(1);
    expect(bom.vulnerabilities?.[0].affects[0].ref).toBe(bom.components[0]["bom-ref"]);
    expect(bom.vulnerabilities?.[0].recommendation).toBe("Upgrade to >= 3.25.0");
  });
});
