import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  auditAiLlmSecurity,
  auditBrowserHardening,
  auditDatabaseSecurity,
} from "../../src/lib/security/internal-agents-analyzer.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-internal-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("🛡️ Internal Security Agents (DB/RLS, Browser Hardening, AI/LLM)", () => {
  it("DB Guardian detecta tabela sem RLS, GRANT ALL TO anon, SECURITY DEFINER sem search_path e $queryRawUnsafe, sem falso positivo entre migrações", () => {
    const dir = createTempDir();
    const migDir = path.join(dir, "supabase", "migrations");
    fs.mkdirSync(migDir, { recursive: true });

    // Tabela `users` tem RLS habilitado na migração 002; `secrets_leak` NÃO tem RLS
    fs.writeFileSync(
      path.join(migDir, "001_init.sql"),
      `
CREATE TABLE public.users (id uuid primary key);
CREATE TABLE public.secrets_leak (id uuid primary key, token text);
GRANT ALL ON TABLE public.secrets_leak TO anon;
CREATE FUNCTION public.admin_fn() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN END; $$;
`,
      "utf-8"
    );
    fs.writeFileSync(
      path.join(migDir, "002_rls.sql"),
      `ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;`,
      "utf-8"
    );

    fs.mkdirSync(path.join(dir, "src"), { recursive: true });
    fs.writeFileSync(
      path.join(dir, "src", "repo.ts"),
      `export async function find(prisma: any, id: string) { return prisma.$queryRawUnsafe("SELECT * FROM users WHERE id=" + id); }`,
      "utf-8"
    );

    const report = auditDatabaseSecurity(dir);
    expect(report.status).toBe("FAILED");
    const ids = report.findings.map((f) => f.id);
    expect(ids).toContain("DB-MISSING-RLS");
    expect(ids).toContain("DB-ANON-GRANT-ALL");
    expect(ids).toContain("DB-SECURITY-DEFINER-SEARCH-PATH");
    expect(ids).toContain("DB-PRISMA-RAW-UNSAFE");
    // `users` recebeu RLS na 002_rls.sql, não pode gerar falso positivo
    expect(report.findings.some((f) => f.id === "DB-MISSING-RLS" && f.title.includes("users"))).toBe(false);
  });

  it("Browser Hardening Sentinel detecta DOM sinks perigosos e aprova código sanitizado", () => {
    const dir = createTempDir();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });

    fs.writeFileSync(
      path.join(dir, "src", "unsafe.tsx"),
      `
export function render(el: HTMLElement, userInput: string, url: string) {
  document.write(userInput);
  el.innerHTML = userInput;
  window.location.href = url;
  window.parent.postMessage(userInput, "*");
  return <div dangerouslySetInnerHTML={{ __html: userInput }} />;
}
`,
      "utf-8"
    );
    fs.writeFileSync(
      path.join(dir, "src", "safe.ts"),
      `
export function renderSafe(el: HTMLElement, html: string) {
  el.innerHTML = DOMPurify.sanitize(html);
}
`,
      "utf-8"
    );

    const report = auditBrowserHardening(dir);
    expect(report.status).toBe("FAILED");
    const ids = report.findings.map((f) => f.id);
    expect(ids).toEqual(
      expect.arrayContaining([
        "DOM-DOCUMENT-WRITE",
        "DOM-INNERHTML-UNSAFE",
        "DOM-OPEN-REDIRECT-LOCATION",
        "DOM-POSTMESSAGE-WILDCARD",
        "DOM-DANGEROUSLY-SET-INNER-HTML",
      ])
    );
    expect(report.findings.some((f) => f.filePath === "src/safe.ts")).toBe(false);
  });

  it("AI Red Teamer detecta RCE via eval(aiResponse), DOM injection de LLM e prompt injection direto", () => {
    const dir = createTempDir();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });

    fs.writeFileSync(
      path.join(dir, "src", "ai-unsafe.ts"),
      `
export function run(aiResponse: string, userInput: string, box: HTMLElement) {
  const systemPrompt = \`Answer user: \${userInput}\`;
  box.innerHTML = aiResponse;
  return eval(aiResponse);
}
`,
      "utf-8"
    );

    const report = auditAiLlmSecurity(dir);
    expect(report.status).toBe("FAILED");
    expect(report.findings.map((f) => f.id)).toEqual(
      expect.arrayContaining([
        "LLM-PROMPT-INJECTION-DIRECT",
        "LLM-INSECURE-OUTPUT-DOM",
        "LLM-OUTPUT-EXEC-RCE",
      ])
    );
  });
});
