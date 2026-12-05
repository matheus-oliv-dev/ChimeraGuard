import { describe, it, expect, beforeEach } from "vitest";
import { readFileSync } from "node:fs";
import { pickGeminiKey, __resetServerAiUsage } from "../../api/audit";

const HOUR = 3600_000;
const ENV_OFF = { GEMINI_API_KEY: "server-key" } as NodeJS.ProcessEnv;
const ENV_ON = { GEMINI_API_KEY: "server-key", CHIMERAGUARD_SERVER_AI: "on" } as NodeJS.ProcessEnv;

describe("Chave Gemini da versão hospedada (api/audit)", () => {
  beforeEach(() => __resetServerAiUsage());

  it("usa a chave informada pelo visitante, sem gastar a do servidor", () => {
    const r = pickGeminiKey("visitor-key", "1.1.1.1", ENV_ON, 0);
    expect(r).toEqual({ key: "visitor-key", source: "visitor" });
  });

  it("NÃO usa a chave do servidor sem CHIMERAGUARD_SERVER_AI=on (padrão seguro)", () => {
    expect(pickGeminiKey("", "1.1.1.1", ENV_OFF, 0)).toEqual({ key: "", source: "none" });
    expect(pickGeminiKey(undefined, "1.1.1.1", ENV_OFF, 0).source).toBe("none");
  });

  it("sem GEMINI_API_KEY configurada, cai no motor offline mesmo com opt-in", () => {
    expect(pickGeminiKey("", "1.1.1.1", { CHIMERAGUARD_SERVER_AI: "on" } as NodeJS.ProcessEnv, 0).source).toBe("none");
  });

  it("com opt-in, limita a 3 usos por IP por hora", () => {
    const now = 1_000_000;
    for (let i = 0; i < 3; i++) expect(pickGeminiKey("", "9.9.9.9", ENV_ON, now + i).source).toBe("server");
    expect(pickGeminiKey("", "9.9.9.9", ENV_ON, now + 10).source).toBe("none");
    expect(pickGeminiKey("", "8.8.8.8", ENV_ON, now + 11).source).toBe("server");
    expect(pickGeminiKey("", "9.9.9.9", ENV_ON, now + HOUR + 5).source).toBe("server");
  });

  it("com opt-in, limita a 60 usos por instância por hora, somando todos os IPs", () => {
    let served = 0;
    for (let i = 0; i < 100; i++) {
      if (pickGeminiKey("", `10.0.${Math.floor(i / 3)}.${i % 3}`, ENV_ON, 5_000 + i).source === "server") served++;
    }
    expect(served).toBe(60);
  });

  it("ignora chave de visitante absurda (vazia ou gigante) e segue as regras do servidor", () => {
    expect(pickGeminiKey("   ", "1.1.1.1", ENV_OFF, 0).source).toBe("none");
    expect(pickGeminiKey("x".repeat(500), "1.1.1.1", ENV_OFF, 0).source).toBe("none");
  });

  it("não coloca a chave na URL da API do Gemini (vai no cabeçalho x-goog-api-key)", () => {
    const src = readFileSync(new URL("../../api/audit.ts", import.meta.url), "utf8");
    expect(src).not.toMatch(/generateContent\?key=/);
    expect(src).toMatch(/"x-goog-api-key": finalApiKey/);
  });
});
