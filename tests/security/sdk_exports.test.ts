import { describe, it, expect, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { scanDirectoryForSecrets } from "../../src/lib/security/local-secret-scanner.ts";
import { auditBrowserHardening } from "../../src/lib/security/internal-agents-analyzer.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-sdk-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("📦 SDK Exports (dist/) & Scanner Calibration Regression", () => {
  it("gera bundles e tipos .d.ts em dist/ sem aliases @/ e exporta chimeraguard/shield e chimeraguard/agents", async () => {
    const distDir = path.resolve(process.cwd(), "dist");
    for (const file of [
      "index.js",
      "index.d.ts",
      "shield.js",
      "shield.d.ts",
      "agents.js",
      "agents.d.ts",
    ]) {
      const fullPath = path.join(distDir, file);
      expect(fs.existsSync(fullPath)).toBe(true);
      if (file.endsWith(".d.ts")) {
        const dtsContent = fs.readFileSync(fullPath, "utf-8");
        expect(dtsContent).not.toContain('"@/');
        expect(dtsContent).not.toContain("'@/");
      }
    }

    const shieldMod = await import(pathToFileURL(path.join(distDir, "shield.js")).href);
    expect(shieldMod.isPrivateOrMetadataIp("169.254.169.254")).toBe(true);
    expect(shieldMod.isPrivateOrMetadataIp("8.8.8.8")).toBe(false);
    expect(typeof shieldMod.sanitizeInput).toBe("function");

    const agentsMod = await import(pathToFileURL(path.join(distDir, "agents.js")).href);
    expect(typeof agentsMod.runUnifiedSquadAudit).toBe("function");
    expect(typeof agentsMod.runCustomAgentPlugins).toBe("function");

    const pluginResult = await agentsMod.runCustomAgentPlugins(
      [
        {
          id: "custom-ok",
          name: "Custom Plugin OK",
          scope: "INTERNAL",
          run: () => [
            {
              id: "CUST-01",
              agent: "code",
              category: "CUSTOM",
              severity: "MEDIUM",
              title: "Custom rule triggered",
              fileOrTarget: "src/app.ts",
              evidence: "sample",
              remediation: "fix it",
            },
          ],
        },
        {
          id: "custom-err",
          name: "Broken Plugin",
          scope: "INTERNAL",
          run: () => {
            throw new Error("boom");
          },
        },
      ],
      { targetDir: "." }
    );

    expect(pluginResult.findings).toHaveLength(1);
    expect(pluginResult.summaries).toHaveLength(2);
    expect(pluginResult.summaries[1].status).toBe("FAILED");
    expect(pluginResult.summaries[1].summary).toContain("boom");
  });

  it("calibração: evita falsos positivos em variáveis ${NPM_TOKEN}, regexes de regras e innerHTML escapado", () => {
    const dir = createTempDir();
    fs.mkdirSync(path.join(dir, "src"), { recursive: true });

    fs.writeFileSync(
      path.join(dir, "src", "rules-sample.ts"),
      `
export const r = {
  regex: /-----BEGIN ENCRYPTED PRIVATE KEY-----/,
  remediation: "Use //registry.npmjs.org/:_authToken=\${NPM_TOKEN}",
};
`,
      "utf-8"
    );

    const secretReport = scanDirectoryForSecrets(dir);
    expect(secretReport.findings).toHaveLength(0);

    fs.writeFileSync(
      path.join(dir, "src", "ui.ts"),
      `
export function safeStatic(el: HTMLElement) {
  el.innerHTML = \`<span class="ok">Tudo certo</span>\`;
}
export function safeEscaped(el: HTMLElement, items: Array<{ title: string }>) {
  el.innerHTML = items.map(i => \`
    <div>\${escapeHtml(i.title)}</div>
  \`).join('');
}
export function unsafeDirect(el: HTMLElement, userInput: string) {
  el.innerHTML = userInput;
}
export function unsafeTemplate(el: HTMLElement, item: { title: string }) {
  el.innerHTML = \`<div>\${item.title}</div>\`;
}
`,
      "utf-8"
    );

    const browserReport = auditBrowserHardening(dir);
    expect(browserReport.findings).toHaveLength(2);
    expect(browserReport.findings.map((f) => f.lineNumber)).toEqual([11, 14]);
  });
});
