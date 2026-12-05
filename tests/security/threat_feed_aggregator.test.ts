import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  filterThreatFeed,
  loadThreatFeed,
  mergeAndDeduplicateFeedItems,
  parseCisaKevToFeedItems,
  parseGhsaToFeedItems,
  parseNvdToFeedItems,
  parseRssOrAtomXml,
  syncThreatFeed,
  verifyThreatFeedIntegrity,
} from "../../src/lib/security/threat-feed-aggregator.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-feed-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("📰 Threat Feed Aggregator & Validation Filter", () => {
  it("faz parse de CISA KEV, GHSA, NVD 2.0 (Analyzed/Awaiting/Rejected) e RSS/Atom XML", () => {
    const kevItems = parseCisaKevToFeedItems({
      vulnerabilities: [
        {
          cveID: "CVE-2026-1111",
          vendorProject: "Apache",
          product: "HTTP Server",
          vulnerabilityName: "Apache RCE",
          dateAdded: "2026-12-03",
          knownRansomwareCampaignUse: "Known",
        },
      ],
    });
    expect(kevItems).toHaveLength(1);
    expect(kevItems[0]).toMatchObject({
      id: "CVE-2026-1111",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      ransomwareUse: true,
    });

    const ghsaItems = parseGhsaToFeedItems([
      {
        ghsa_id: "GHSA-aaaa-bbbb-cccc",
        cve_id: "CVE-2026-2222",
        summary: "Next.js SSRF",
        severity: "high",
        cvss: { score: 8.2 },
        published_at: "2026-12-04T10:00:00Z",
        vulnerabilities: [{ package: { ecosystem: "npm", name: "next" } }],
      },
    ]);
    expect(ghsaItems).toHaveLength(1);
    expect(ghsaItems[0]).toMatchObject({
      validationStatus: "REVIEWED",
      validated: true,
      ecosystems: ["npm"],
      products: ["next"],
    });

    const nvdItems = parseNvdToFeedItems({
      vulnerabilities: [
        {
          cve: {
            id: "CVE-2026-3333",
            vulnStatus: "Analyzed",
            published: "2026-12-04T00:00:00.000",
            descriptions: [{ lang: "en", value: "Validated NVD flaw" }],
            metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL" } }] },
          },
        },
        {
          cve: {
            id: "CVE-2026-4444",
            vulnStatus: "Awaiting Analysis",
            published: "2026-12-05T00:00:00.000",
            descriptions: [{ lang: "en", value: "Pending analysis flaw" }],
          },
        },
        {
          cve: {
            id: "CVE-2026-5555",
            vulnStatus: "Rejected",
            published: "2026-12-01T00:00:00.000",
            descriptions: [{ lang: "en", value: "Rejected CVE" }],
          },
        },
      ],
    });
    expect(nvdItems.find((i) => i.id === "CVE-2026-3333")?.validationStatus).toBe("VALIDATED");
    expect(nvdItems.find((i) => i.id === "CVE-2026-4444")?.validationStatus).toBe("UNVALIDATED");
    expect(nvdItems.find((i) => i.id === "CVE-2026-5555")?.validationStatus).toBe("REJECTED");

    const rssXml = `<rss><channel><item>
      <title><![CDATA[CISA Releases Advisory for CVE-2026-6666]]></title>
      <link>https://www.cisa.gov/news-events/alerts/aa26</link>
      <description>Critical vulnerability CVE-2026-6666</description>
      <pubDate>Thu, 04 Dec 2026 12:00:00 GMT</pubDate>
    </item></channel></rss>`;
    const rssItems = parseRssOrAtomXml(
      rssXml,
      "cisa-advisories",
      "CISA Advisories RSS",
      "TIER1_OFFICIAL"
    );
    expect(rssItems).toHaveLength(1);
    expect(rssItems[0].cveIds).toContain("CVE-2026-6666");
    expect(rssItems[0].validated).toBe(true);
  });

  it("deduplica mesma CVE entre NVD (UNVALIDATED) e CISA KEV (EXPLOITED_IN_WILD) e aplica filtros", () => {
    const nvdPending = parseNvdToFeedItems({
      vulnerabilities: [
        {
          cve: {
            id: "CVE-2026-1111",
            vulnStatus: "Awaiting Analysis",
            published: "2026-12-04T00:00:00.000Z",
            descriptions: [{ lang: "en", value: "Detailed NVD description" }],
          },
        },
        {
          cve: {
            id: "CVE-2026-9999",
            vulnStatus: "Rejected",
            published: "2026-12-04T00:00:00.000Z",
            descriptions: [{ lang: "en", value: "Rejected entry" }],
          },
        },
      ],
    });
    const kev = parseCisaKevToFeedItems({
      vulnerabilities: [
        {
          cveID: "CVE-2026-1111",
          vendorProject: "Next",
          product: "next",
          vulnerabilityName: "Next.js Active Exploit",
          dateAdded: "2026-12-05",
        },
      ],
    });

    const merged = mergeAndDeduplicateFeedItems([...nvdPending, ...kev]);
    const cve1111 = merged.find((i) => i.id === "CVE-2026-1111");
    expect(cve1111?.validationStatus).toBe("EXPLOITED_IN_WILD");
    expect(cve1111?.validated).toBe(true);
    expect(cve1111?.exploitedInWild).toBe(true);

    const now = new Date("2026-12-05T15:00:00.000Z");
    const onlyValidated = filterThreatFeed(merged, {
      validatedOnly: true,
      sinceDays: 7,
      now,
    });
    expect(onlyValidated).toHaveLength(1);
    expect(onlyValidated[0].id).toBe("CVE-2026-1111");
  });

  it("sincroniza, assina com SHA-256, bloqueia SSRF em RSS customizado e faz fallback se adulterado", async () => {
    const cacheDir = createTempDir();
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes("known_exploited_vulnerabilities.json")) {
        return new Response(
          JSON.stringify({
            vulnerabilities: [
              {
                cveID: "CVE-2026-7001",
                vendorProject: "OpenSSL",
                product: "OpenSSL",
                vulnerabilityName: "OpenSSL Active KEV",
                dateAdded: "2026-12-04",
              },
            ],
          }),
          { status: 200 }
        );
      }
      if (url.includes("api.github.com/advisories")) {
        return new Response(
          JSON.stringify([
            {
              ghsa_id: "GHSA-demo-1234",
              cve_id: "CVE-2026-7002",
              summary: "Reviewed npm flaw",
              severity: "high",
              published_at: "2026-12-04T12:00:00Z",
              vulnerabilities: [{ package: { ecosystem: "npm", name: "zod" } }],
            },
          ]),
          { status: 200 }
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const syncRes = await syncThreatFeed({
      cacheDir,
      fetchImpl: mockFetch,
      customRssUrls: ["https://169.254.169.254/feed.xml"],
      now: new Date("2026-12-05T15:00:00.000Z"),
    });

    expect(syncRes.success).toBe(true);
    expect(syncRes.warnings.some((w) => w.includes("SSRF"))).toBe(true);
    expect(verifyThreatFeedIntegrity(syncRes.cache)).toBe(true);

    const loaded = loadThreatFeed({ cacheDir, now: new Date("2026-12-05T16:00:00.000Z") });
    expect(loaded.source).toBe("CACHE");
    expect(loaded.isStale).toBe(false);

    // Adultera 1 campo no cache
    const tampered = { ...syncRes.cache, updatedAt: "2099-01-01T00:00:00.000Z" };
    fs.writeFileSync(syncRes.feedPath, JSON.stringify(tampered), "utf-8");
    const fallback = loadThreatFeed({ cacheDir });
    expect(fallback.source).toBe("BUILTIN");
    expect(fallback.integrityValid).toBe(false);
  });
});
