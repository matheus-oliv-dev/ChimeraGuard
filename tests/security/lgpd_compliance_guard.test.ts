import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  assertAuthorizedRedProbe,
  isLocalDevTarget,
  scrubPiiFromText,
} from "../../src/lib/security/lgpd-compliance-guard.ts";
import { verifyAuditLogChain } from "../../src/lib/security/ocsf-audit-logger.ts";

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "chimeraguard-lgpd-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("⚖️ LGPD Compliance Guard & Non-Destructive Authorization", () => {
  it("scruba CPF, CNPJ, email, telefone, cartão, Bearer/JWT e cookies de sessão", () => {
    const raw =
      "User CPF 123.456.789-00 cpf=11122233344 CNPJ 12.345.678/0001-99 " +
      "email alice@example.com phone (11) 98765-4321 card 4111-2222-3333-4444 " +
      "Authorization: Bearer tok_abc123 jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig " +
      "Cookie: PHPSESSID=xyz987";

    const res = scrubPiiFromText(raw);
    expect(res.redactedCount).toBeGreaterThanOrEqual(8);
    expect(res.sanitizedText).not.toContain("123.456.789-00");
    expect(res.sanitizedText).not.toContain("11122233344");
    expect(res.sanitizedText).not.toContain("12.345.678/0001-99");
    expect(res.sanitizedText).not.toContain("alice@example.com");
    expect(res.sanitizedText).not.toContain("98765-4321");
    expect(res.sanitizedText).not.toContain("4111-2222-3333-4444");
    expect(res.sanitizedText).not.toContain("tok_abc123");
    expect(res.sanitizedText).not.toContain("xyz987");
    expect(res.sanitizedText).toContain("[REDACTED_CPF]");
    expect(res.sanitizedText).toContain("[REDACTED_CNPJ]");
    expect(res.sanitizedText).toContain("[REDACTED_EMAIL]");
    expect(res.sanitizedText).toContain("[REDACTED_PHONE]");
    expect(res.sanitizedText).toContain("[REDACTED_CARD]");
    expect(res.sanitizedText).toContain("[REDACTED_TOKEN]");
    expect(res.sanitizedText).toContain("[REDACTED_SESSION]");
  });

  it("bloqueia alvos proibidos, exige confirmação para alvos externos e grava atestado OCSF íntegro", () => {
    const dir = createTempDir();

    expect(() =>
      assertAuthorizedRedProbe("https://portal.gov.br", {
        authorizedConfirmed: true,
        baseDir: dir,
      })
    ).toThrow(/SCOPE_BLOCKED/i);

    expect(() =>
      assertAuthorizedRedProbe("https://staging.example.com", {
        authorizedConfirmed: false,
        baseDir: dir,
      })
    ).toThrow(/AUTHORIZATION_REQUIRED/i);

    expect(isLocalDevTarget("http://localhost:3333")).toBe(true);

    const att = assertAuthorizedRedProbe("https://staging.example.com", {
      authorizedConfirmed: true,
      legalBasis: "CONTRACTUAL_PENTEST",
      operatorId: "sec-ops-1",
      baseDir: dir,
    });
    expect(att.nonDestructiveOnly).toBe(true);
    expect(att.dataMinimizationEnabled).toBe(true);
    expect(att.attestationSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(att.ocsfEntryHash).toMatch(/^[a-f0-9]{64}$/);

    const chain = verifyAuditLogChain({ baseDir: dir });
    expect(chain.valid).toBe(true);
    expect(chain.totalEntries).toBe(1);
  });
});
