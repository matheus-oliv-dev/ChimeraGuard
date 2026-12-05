import { describe, it, expect, vi, afterEach } from "vitest";
import * as audit from "../../api/audit";
import * as badge from "../../api/badge";
import { createWebServer } from "@/server/web-server";

// DNS falso: nenhum teste deste arquivo depende de rede externa.
const FAKE_DNS: Record<string, string[]> = {
  "example.com": ["93.184.216.34"],
  "v6only.example": ["2606:2800:220:1:248:1893:25c8:1946"],
  "rebind.attacker.example": ["10.0.0.5"],
  "mixed.attacker.example": ["93.184.216.34", "127.0.0.1"],
  "v6private.attacker.example": ["fd12:3456::1"],
};
const fakeResolver = async (host: string) => {
  const addrs = FAKE_DNS[host];
  if (!addrs) throw Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), { code: "ENOTFOUND" });
  return addrs.map((address) => ({ address }));
};

const CASES: Array<[string, string, true | 400 | 403]> = [
  ["domínio público", "https://example.com", true],
  ["sem esquema", "example.com", true],
  ["porta 8443", "https://example.com:8443/painel", true],
  ["só IPv6 público", "https://v6only.example", true],
  ["gov.br", "https://www.gov.br", 403],
  ["subdomínio de jus.br", "https://portal.stf.jus.br", 403],
  ["localhost", "http://localhost", 403],
  ["loopback", "http://127.0.0.1", 403],
  ["loopback em decimal", "http://2130706433", 403],
  ["loopback em hexadecimal", "http://0x7f.0.0.1", 403],
  ["IPv6 loopback", "http://[::1]", 403],
  ["IPv4 mapeado em IPv6", "http://[::ffff:127.0.0.1]", 403],
  ["metadados de nuvem", "http://169.254.169.254/latest/meta-data", 403],
  ["CGNAT 100.64/10", "http://100.64.0.1", 403],
  ["rede privada 172.16/12", "http://172.16.5.4", 403],
  ["DNS aponta para rede interna", "https://rebind.attacker.example", 403],
  ["um dos IPs resolvidos é loopback", "https://mixed.attacker.example", 403],
  ["DNS aponta para IPv6 privado", "https://v6private.attacker.example", 403],
  ["sufixo .internal", "https://db.internal", 403],
  ["porta SSH", "https://example.com:22", 403],
  ["protocolo ftp", "ftp://example.com", 400],
  ["credenciais embutidas", "https://user:pass@example.com", 400],
  ["domínio que não resolve", "https://nao-existe.example", 400],
];

describe.each([
  ["api/audit", audit],
  ["api/badge", badge],
])("Target guard da versão hospedada (%s)", (_name, mod) => {
  it.each(CASES)("%s: %s", async (_desc, input, expected) => {
    const verdict = await mod.checkHostedTarget(input, fakeResolver);
    if (expected === true) {
      expect(verdict.ok).toBe(true);
    } else {
      expect(verdict.ok).toBe(false);
      if (!verdict.ok) expect(verdict.status).toBe(expected);
    }
  });
});

describe("isBlockedIp: as cópias em api/audit e api/badge não divergem", () => {
  const BLOCKED = [
    "0.0.0.0", "10.1.2.3", "127.0.0.1", "169.254.169.254", "172.16.0.1", "172.31.255.255",
    "192.168.0.1", "192.0.0.8", "192.0.2.10", "100.64.0.1", "100.127.255.254", "198.18.0.1",
    "224.0.0.1", "255.255.255.255", "::", "::1", "::ffff:7f00:1", "fe80::1", "fd00::1",
    "ff02::1", "64:ff9b::a00:1", "2002:7f00:1::1", "nao-e-ip",
  ];
  const ALLOWED = [
    "8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "192.0.1.1", "100.128.0.1",
    "2001:4860:4860::8888", "2606:4700:4700::1111",
  ];

  it("bloqueia endereços internos e reservados", () => {
    for (const ip of BLOCKED) {
      expect(audit.isBlockedIp(ip), ip).toBe(true);
      expect(badge.isBlockedIp(ip), ip).toBe(true);
    }
  });

  it("libera endereços públicos", () => {
    for (const ip of ALLOWED) {
      expect(audit.isBlockedIp(ip), ip).toBe(false);
      expect(badge.isBlockedIp(ip), ip).toBe(false);
    }
  });
});

describe.each([
  ["api/audit", audit],
  ["api/badge", badge],
])("guardedFetch revalida cada redirecionamento (%s)", (_name, mod) => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("bloqueia redirecionamento para metadados de nuvem", async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(null, { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data" } })
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(mod.guardedFetch("http://93.184.216.34/")).rejects.toThrow(/SSRF/);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("segue redirecionamento para destino público, sempre em modo manual", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(new Response(null, { status: 301, headers: { location: "https://1.1.1.1/home" } }))
      .mockResolvedValueOnce(new Response("ok", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    const res = await mod.guardedFetch("http://93.184.216.34/");
    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(String(fetchMock.mock.calls[1][0])).toBe("https://1.1.1.1/home");
    expect(fetchMock.mock.calls[0][1].redirect).toBe("manual");
    expect(fetchMock.mock.calls[1][1].redirect).toBe("manual");
  });

  it("interrompe após redirecionamentos demais", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(null, { status: 302, headers: { location: "http://93.184.216.34/loop" } })
    );
    vi.stubGlobal("fetch", fetchMock);

    await expect(mod.guardedFetch("http://93.184.216.34/", {}, 3)).rejects.toThrow(/redirecionamentos/);
    expect(fetchMock).toHaveBeenCalledTimes(4);
  });
});

describe("api/dns respeita a blocklist de escopo", () => {
  it("responde 403 para domínio .gov.br sem consultar o DNS", async () => {
    const dnsHandler = (await import("../../api/dns")).default;
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const out: { status?: number; body?: any } = {};
    const res: any = {
      setHeader: () => res,
      status: (code: number) => {
        out.status = code;
        return res;
      },
      json: (body: any) => {
        out.body = body;
        return res;
      },
    };
    await dnsHandler({ query: { domain: "https://www.gov.br/x" }, body: {} } as any, res);
    vi.unstubAllGlobals();

    expect(out.status).toBe(403);
    expect(String(out.body?.error)).toMatch(/escopo/);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("Dashboard local respeita o Scope Guard", () => {
  it("bloqueia alvo .gov.br com 403 e errorCode SCOPE_BLOCKED", async () => {
    const { server } = createWebServer();
    await new Promise<void>((resolve) => server.listen(0, () => resolve()));
    const { port } = server.address() as { port: number };
    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: "https://www.gov.br", acceptedTerms: true }),
      });
      expect(res.status).toBe(403);
      const body = await res.json();
      expect(body.errorCode).toBe("SCOPE_BLOCKED");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
