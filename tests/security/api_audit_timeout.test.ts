import { describe, it, expect, vi, afterEach } from "vitest";
import auditHandler from "../../api/audit";

function createMockRes() {
  const out: { status?: number; body?: any; headers: Record<string, string> } = { headers: {} };
  const res: any = {
    setHeader: (k: string, v: string) => {
      out.headers[k] = v;
      return res;
    },
    status: (code: number) => {
      out.status = code;
      return res;
    },
    json: (body: any) => {
      out.body = body;
      return res;
    },
  };
  return { res, out };
}

describe("api/audit timeout handling, HEAD fallback & upstream HTTP status", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("falls back to HEAD and returns 200 when primary GET times out", async () => {
    const fetchMock = vi
      .fn()
      .mockRejectedValueOnce(new DOMException("The operation was aborted.", "AbortError"))
      .mockResolvedValueOnce(
        new Response(null, {
          status: 200,
          headers: {
            server: "cloudflare",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "strict-transport-security": "max-age=63072000; includeSubDomains",
            "permissions-policy": "camera=(), microphone=()",
            "referrer-policy": "strict-origin-when-cross-origin",
            "cross-origin-opener-policy": "same-origin",
          },
        })
      );
    vi.stubGlobal("fetch", fetchMock);

    const { res, out } = createMockRes();
    await auditHandler(
      {
        method: "POST",
        headers: {},
        body: { url: "http://93.184.216.34/", acceptedTerms: true },
      } as any,
      res
    );

    expect(out.status).toBe(200);
    expect(out.body?.score).toBe(100);
    expect(out.body?.securityHeaders?.csp?.present).toBe(true);
    expect(out.body?.vulnInspection?.adaptiveTestsExecuted).toContain(
      "Fallback HEAD Header Audit (Target GET exceeded 8s window)"
    );
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0][1]?.method).toBe("GET");
    expect(fetchMock.mock.calls[1][1]?.method).toBe("HEAD");
  });

  it("returns HTTP 504 (not 500) when both GET and HEAD time out", async () => {
    const fetchMock = vi
      .fn()
      .mockRejectedValue(new DOMException("The operation was aborted.", "AbortError"));
    vi.stubGlobal("fetch", fetchMock);

    const { res, out } = createMockRes();
    await auditHandler(
      {
        method: "POST",
        headers: {},
        body: { url: "http://93.184.216.34/", acceptedTerms: true },
      } as any,
      res
    );

    expect(out.status).toBe(504);
    expect(String(out.body?.error || "")).toMatch(/timeout/i);
  });

  it("returns HTTP 502 (not 500) when upstream connection is refused", async () => {
    const connErr = Object.assign(new TypeError("fetch failed"), {
      cause: { code: "ECONNREFUSED" },
    });
    const fetchMock = vi.fn().mockRejectedValueOnce(connErr);
    vi.stubGlobal("fetch", fetchMock);

    const { res, out } = createMockRes();
    await auditHandler(
      {
        method: "POST",
        headers: {},
        body: { url: "http://93.184.216.34/", acceptedTerms: true },
      } as any,
      res
    );

    expect(out.status).toBe(502);
    expect(String(out.body?.error || "")).toMatch(/econnrefused|connection/i);
  });
});
