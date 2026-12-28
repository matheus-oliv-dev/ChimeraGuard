import { describe, expect, it } from "vitest";
import {
  EgressGovernor,
  redactSensitiveHeaders,
  redactSensitiveUrl,
} from "../../src/lib/security/egress-governor.ts";
import { DEFAULT_OBSIDIAN_CONFIG } from "../../src/lib/config/obsidian-config.ts";

describe("🚦 Egress Noise Governor & Sanitized Traffic Recorder", () => {
  it("bloqueia alvos proibidos pelo ScopeGuard e IPs privados/metadados antes do fetch", async () => {
    let fetchCalled = false;
    const governor = new EgressGovernor({
      config: DEFAULT_OBSIDIAN_CONFIG,
      fetchImpl: async () => {
        fetchCalled = true;
        return new Response("ok", { status: 200 });
      },
      sleepImpl: async () => {},
    });

    await expect(governor.fetch("https://portal.gov.br/admin")).rejects.toThrow(/SCOPE_BLOCKED|bloqueado/i);
    await expect(governor.fetch("http://169.254.169.254/latest/meta-data/")).rejects.toThrow(/SSRF_BLOCKED/);
    await expect(governor.fetch("http://127.0.0.1:8080/health")).rejects.toThrow(/SSRF_BLOCKED/);
    expect(fetchCalled).toBe(false);
    expect(governor.getStats().blockedRequests).toBe(3);
  });

  it("permite localhost apenas quando allowLocalhost=true, aplica backoff em 429 e redacta segredos", async () => {
    let calls = 0;
    const sleeps: number[] = [];

    const governor = new EgressGovernor({
      policy: {
        allowLocalhost: true,
        minDelayMs: 10,
        jitterMs: 5,
        maxRetriesOnThrottle: 2,
        baseBackoffMs: 100,
        maxTotalRequests: 10,
      },
      fetchImpl: async () => {
        calls++;
        if (calls === 1) {
          return new Response("rate limited", {
            status: 429,
            headers: { "retry-after": "1" },
          });
        }
        return new Response("{\"ok\":true}", {
          status: 200,
          headers: {
            "content-type": "application/json",
            "set-cookie": "session=super-secret-cookie",
          },
        });
      },
      sleepImpl: async (ms) => {
        sleeps.push(ms);
      },
    });

    const res = await governor.fetch(
      "http://localhost:3333/api/check?token=secret123&safe=1",
      {
        headers: {
          Authorization: "Bearer super-secret-jwt",
          "X-Custom": "visible",
        },
      },
      { taskId: "t-1", stepId: "step-1" }
    );

    expect(res.status).toBe(200);
    expect(calls).toBe(2);
    expect(sleeps.some((s) => s === 1000)).toBe(true);

    const log = governor.getTrafficLog();
    expect(log).toHaveLength(1);
    expect(log[0].url).toContain("token=%5BREDACTED%5D");
    expect(log[0].url).toContain("safe=1");
    expect(log[0].requestHeaders.authorization).toBe("[REDACTED]");
    expect(log[0].requestHeaders["x-custom"]).toBe("visible");
    expect(log[0].responseHeaders["set-cookie"]).toBe("[REDACTED]");
    expect(log[0].evidenceSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(log[0].throttledRetries).toBe(1);
  });

  it("respeita maxTotalRequests e redacta helpers diretamente", async () => {
    const governor = new EgressGovernor({
      policy: { allowLocalhost: true, maxTotalRequests: 1, minDelayMs: 0, jitterMs: 0 },
      fetchImpl: async () => new Response("ok", { status: 200 }),
      sleepImpl: async () => {},
    });

    await governor.fetch("http://localhost:3000/a");
    await expect(governor.fetch("http://localhost:3000/b")).rejects.toThrow(/EGRESS_BUDGET_EXCEEDED/);

    const redactedHeaders = redactSensitiveHeaders({
      Cookie: "sid=abc",
      "X-Api-Key": "k_123",
      Accept: "application/json",
    });
    expect(redactedHeaders.cookie).toBe("[REDACTED]");
    expect(redactedHeaders["x-api-key"]).toBe("[REDACTED]");
    expect(redactedHeaders.accept).toBe("application/json");

    expect(redactSensitiveUrl("https://example.com/cb?api_key=xyz&page=2")).toContain(
      "api_key=%5BREDACTED%5D"
    );
  });
});
