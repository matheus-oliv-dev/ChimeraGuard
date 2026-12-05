/**
 * CycloneDX v1.5 SBOM (Software Bill of Materials) Generator
 * Gera inventário padrão CycloneDX com Package URLs (PURL), hashes SHA-512
 * e vulnerabilidades VEX embarcadas a partir dos lockfiles do projeto.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  extractProjectDependencies,
  type DependencyAuditReport,
  type ParsedDependency,
} from "./dependency-supply-chain-analyzer.ts";

export interface CycloneDxHash {
  alg: "SHA-512" | "SHA-384" | "SHA-256" | "SHA-1";
  content: string;
}

export interface CycloneDxComponent {
  type: "library" | "application";
  "bom-ref": string;
  name: string;
  version: string;
  purl: string;
  scope?: "required" | "optional";
  hashes?: CycloneDxHash[];
  properties?: Array<{ name: string; value: string }>;
}

export interface CycloneDxVulnerability {
  id: string;
  source: { name: string; url: string };
  ratings?: Array<{
    score?: number;
    severity: "critical" | "high" | "medium" | "low" | "info";
    method?: "CVSSv31" | "other";
  }>;
  description?: string;
  recommendation?: string;
  affects: Array<{ ref: string }>;
  properties?: Array<{ name: string; value: string }>;
}

export interface CycloneDxBom {
  bomFormat: "CycloneDX";
  specVersion: "1.5";
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: {
      components: Array<{
        type: "application";
        name: string;
        version: string;
        publisher?: string;
      }>;
    };
    component: {
      type: "application";
      "bom-ref": string;
      name: string;
      version: string;
    };
  };
  components: CycloneDxComponent[];
  vulnerabilities?: CycloneDxVulnerability[];
}

/**
 * Constrói um Package URL (PURL) conforme a especificação oficial.
 */
export function buildPurl(dep: ParsedDependency): string {
  const cleanVer = encodeURIComponent(dep.version);

  switch (dep.ecosystem) {
    case "npm": {
      if (dep.name.startsWith("@") && dep.name.includes("/")) {
        const [scope, pkg] = dep.name.split("/");
        return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}@${cleanVer}`;
      }
      return `pkg:npm/${encodeURIComponent(dep.name)}@${cleanVer}`;
    }
    case "PyPI":
      return `pkg:pypi/${encodeURIComponent(dep.name.toLowerCase())}@${cleanVer}`;
    case "Packagist": {
      if (dep.name.includes("/")) {
        const [vendor, pkg] = dep.name.split("/");
        return `pkg:composer/${encodeURIComponent(vendor)}/${encodeURIComponent(pkg)}@${cleanVer}`;
      }
      return `pkg:composer/${encodeURIComponent(dep.name)}@${cleanVer}`;
    }
    case "Go":
      return `pkg:golang/${dep.name}@${cleanVer}`;
  }
}

/**
 * Converte integridade SRI (ex: `sha512-base64...`) para o formato hexadecimal CycloneDX.
 */
export function parseSriIntegrityToCycloneDxHash(integrity?: string): CycloneDxHash | null {
  if (!integrity) return null;
  const firstToken = integrity.trim().split(/\s+/)[0];
  const match = firstToken.match(/^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)$/i);
  if (!match) return null;

  const algMap: Record<string, CycloneDxHash["alg"]> = {
    sha512: "SHA-512",
    sha384: "SHA-384",
    sha256: "SHA-256",
    sha1: "SHA-1",
  };
  const alg = algMap[match[1].toLowerCase()];
  if (!alg) return null;

  const hex = Buffer.from(match[2], "base64").toString("hex");
  if (!hex) return null;

  return { alg, content: hex };
}

/**
 * Gera um documento SBOM no formato CycloneDX v1.5 a partir dos lockfiles do projeto.
 */
export function generateCycloneDxSbom(
  targetDir: string = process.cwd(),
  options?: {
    includeDev?: boolean;
    toolVersion?: string;
    auditReport?: DependencyAuditReport;
    projectName?: string;
    projectVersion?: string;
  }
): CycloneDxBom {
  const absDir = path.resolve(targetDir);
  let projectName = options?.projectName || path.basename(absDir);
  let projectVersion = options?.projectVersion || "0.0.0";

  const pkgJsonPath = path.join(absDir, "package.json");
  if (fs.existsSync(pkgJsonPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgJsonPath, "utf-8")) as {
        name?: string;
        version?: string;
      };
      if (!options?.projectName && typeof pkg.name === "string" && pkg.name.trim()) {
        projectName = pkg.name.trim();
      }
      if (!options?.projectVersion && typeof pkg.version === "string" && pkg.version.trim()) {
        projectVersion = pkg.version.trim();
      }
    } catch {
      // Usa fallback
    }
  }

  const extracted = extractProjectDependencies(absDir, options?.includeDev ?? true);
  const componentMap = new Map<string, CycloneDxComponent>();

  for (const dep of extracted.dependencies) {
    const purl = buildPurl(dep);
    if (componentMap.has(purl)) continue;

    const hash = parseSriIntegrityToCycloneDxHash(dep.integrity);
    componentMap.set(purl, {
      type: "library",
      "bom-ref": purl,
      name: dep.name,
      version: dep.version,
      purl,
      scope: dep.isDev ? "optional" : "required",
      ...(hash ? { hashes: [hash] } : {}),
      properties: [
        { name: "chimeraguard:sourceFile", value: dep.sourceFile },
        { name: "chimeraguard:direct", value: String(dep.isDirect) },
      ],
    });
  }

  const components = Array.from(componentMap.values());

  let vulnerabilities: CycloneDxVulnerability[] | undefined;
  if (options?.auditReport && options.auditReport.vulnerabilities.length > 0) {
    vulnerabilities = options.auditReport.vulnerabilities.map((v) => {
      const matchingComp = components.find(
        (c) => c.name === v.packageName && c.version === v.installedVersion
      );
      const ref =
        matchingComp?.["bom-ref"] ||
        buildPurl({
          name: v.packageName,
          version: v.installedVersion,
          ecosystem: v.ecosystem,
          isDev: false,
          isDirect: false,
          sourceFile: v.sourceFile,
        });

      return {
        id: v.id,
        source: {
          name: "OSV.dev",
          url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`,
        },
        ratings: [
          {
            ...(v.cvssScore !== null ? { score: v.cvssScore } : {}),
            severity: v.severity.toLowerCase() as "critical" | "high" | "medium" | "low",
            method: v.cvssScore !== null ? "CVSSv31" : "other",
          },
        ],
        description: v.summary,
        ...(v.fixedVersion ? { recommendation: `Upgrade to >= ${v.fixedVersion}` } : {}),
        affects: [{ ref }],
        properties: [
          { name: "chimeraguard:inCisaKev", value: String(v.inCisaKev) },
          { name: "chimeraguard:isMalicious", value: String(v.isMalicious) },
        ],
      };
    });
  }

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: "application",
            name: "ChimeraGuard",
            version: options?.toolVersion || "1.6.0",
            publisher: "ChimeraGuard DevSecOps",
          },
        ],
      },
      component: {
        type: "application",
        "bom-ref": `pkg:generic/${encodeURIComponent(projectName)}@${encodeURIComponent(projectVersion)}`,
        name: projectName,
        version: projectVersion,
      },
    },
    components,
    ...(vulnerabilities ? { vulnerabilities } : {}),
  };
}
