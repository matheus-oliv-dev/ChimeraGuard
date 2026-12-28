import { describe, expect, it } from "vitest";
import {
  runApiBoundaryProbe,
  runRateLimitResilienceProbe,
  runWebCanaryProbe,
} from "../../src/lib/security/red-team-prober.ts";

describe("🔴 Red Team Non-Destructive Canary Probers (LGPD Safe)", () => {
  it("runApiBoundaryProbe detecta CORS reflection, JWT alg:none, BOLA e OpenAPI exposure e calcula taxa de defesa", async () => {
    const mockFetch = (async (input: string | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      const origin = headers.get("origin");
      const auth = headers.get("authorization") || "";

      if (url.endsWith("/openapi.json")) {
        return new Response(JSON.stringify({ openapi: "3.0.0", info: { title: "API" } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url.endsWith("/swagger.json") || url.endsWith("/graphql")) {
        return new Response("not found", { status: 404 });
      }
      if (origin === "https://canary-origin.chimeraguard.invalid") {
        return new Response("ok", {
          status: 200,
          headers: {
            "access-control-allow-origin": origin,
            "access-control-allow-credentials": "true",
          },
        });
      }
      if (auth.startsWith("Bearer eyJhbGciOiJub25l")) {
        return new Response("accepted", { status: 200 });
      }
      if (auth === "Bearer tok-a" || auth === "Bearer tok-b") {
        return new Response(JSON.stringify({ secret: "shared-data" }), { status: 200 });
      }
      return new Response("unauthorized", { status: 401 });
    }) as typeof fetch;

    const report = await runApiBoundaryProbe("https://api.example.com/v1/resource", {
      authorizedConfirmed: true,
      enableAuditLog: false,
      authTokenA: "tok-a",
      authTokenB: "tok-b",
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });

    expect(report.totalVectorsTested).toBe(4);
    expect(report.exposedCount).toBe(4);
    expect(report.blueDefenseRatePercent).toBe(0);
    expect(report.findings.map((f) => f.vector)).toEqual([
      "CORS_ORIGIN_REFLECTION",
      "JWT_ALG_NONE_ACCEPTANCE",
      "BOLA_DIFFERENTIAL_CHECK",
      "API_SCHEMA_EXPOSURE",
    ]);
  });

  it("runWebCanaryProbe detecta canários XSS, SSTI (361), CRLF e Host Header sem payloads destrutivos", async () => {
    const mockFetch = (async (input: string | URL, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input.toString();
      const parsed = new URL(url);
      const q = parsed.searchParams.get("q") || "";
      const headers = new Headers(init?.headers);

      if (q.includes("cg_canary_")) {
        return new Response(`<html><body>Search: ${q}</body></html>`, {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      if (q === "cg_{{19*19}}_end") {
        return new Response("Result: cg_361_end", {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      }
      if (url.includes("%0d%0aX-Chimera-Canary:1")) {
        return new Response("ok", {
          status: 200,
          headers: { "x-chimera-canary": "1" },
        });
      }
      if (headers.get("x-forwarded-host") === "canary-host.chimeraguard.invalid") {
        return new Response("", {
          status: 302,
          headers: { location: "https://canary-host.chimeraguard.invalid/login" },
        });
      }
      return new Response("ok", { status: 200 });
    }) as typeof fetch;

    const report = await runWebCanaryProbe("https://app.example.com/search", {
      authorizedConfirmed: true,
      enableAuditLog: false,
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });

    expect(report.totalVectorsTested).toBe(4);
    expect(report.exposedCount).toBe(4);
    expect(report.findings.every((f) => f.purpleVerdict === "EXPOSED")).toBe(true);
  });

  it("runRateLimitResilienceProbe limita rajada a <= 12 e distingue BLOCKED (429) de EXPOSED", async () => {
    let callsBlocked = 0;
    const blockedReport = await runRateLimitResilienceProbe("https://api.example.com/login", {
      authorizedConfirmed: true,
      enableAuditLog: false,
      burstCount: 99, // clamped to 12
      fetchImpl: (async () => {
        callsBlocked++;
        return callsBlocked >= 4
          ? new Response("too many", { status: 429, headers: { "retry-after": "30" } })
          : new Response("ok", { status: 200 });
      }) as typeof fetch,
      sleepImpl: async () => {},
    });

    expect(blockedReport.blockedCount).toBe(1);
    expect(blockedReport.findings[0].purpleVerdict).toBe("BLOCKED");

    let callsExposed = 0;
    const exposedReport = await runRateLimitResilienceProbe("https://api.example.com/login", {
      authorizedConfirmed: true,
      enableAuditLog: false,
      burstCount: 99,
      fetchImpl: (async () => {
        callsExposed++;
        return new Response("ok", { status: 200 });
      }) as typeof fetch,
      sleepImpl: async () => {},
    });

    expect(callsExposed).toBe(12); // Hard-capped non-DoS
    expect(exposedReport.exposedCount).toBe(1);
    expect(exposedReport.findings[0].purpleVerdict).toBe("EXPOSED");
  });
});
