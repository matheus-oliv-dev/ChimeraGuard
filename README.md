# 🛡️ ChimeraGuard // Multi-Vector DevSecOps Platform & Defense Arsenal

<div align="center">

[![npm version](https://img.shields.io/npm/v/chimeraguard.svg?color=10b981&style=for-the-badge)](https://www.npmjs.com/package/chimeraguard)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)
[![Tests](https://img.shields.io/badge/Tests-302%20%7C%2057%20files-10b981.svg?style=for-the-badge)](https://github.com/matheus-oliv-dev/ChimeraGuard/actions)
[![Security Tools: 33 Engines](https://img.shields.io/badge/Arsenal-33%20Engines%20in%201%20CLI-blueviolet.svg?style=for-the-badge)](https://github.com/matheus-oliv-dev/ChimeraGuard)
[![Quality Gate](https://img.shields.io/badge/CI%2FCD-Quality%20Gate%20Ready-black.svg?style=for-the-badge)](https://github.com/matheus-oliv-dev/ChimeraGuard)

**The All-In-One DevSecOps, Edge Defense, SAST & Reconnaissance CLI.**  
*Consolidating 33 specialized security engines into a single, zero-dependency `npm install` (Windows, Linux, macOS, WSL & Containers).*

> ⚡ **Evolution Notice:** Formerly known as **ObsidianSec**. All existing commands (`npx obsidiansec ...`) continue to work seamlessly for backward compatibility!

</div>

---

## ⚡ Quick Start (No Install Needed)

Run any of the 16 tactical commands instantly using `npx`:

```bash
# 🔍 1. Complete Edge Audit (Headers, Cookies, CORS & MITRE Attack Chain)
npx chimeraguard audit https://your-website.com

# 🎯 2. Cloudflare & Origin Bypass Finder (Detects Real IP leaks via SPF, MX & Subdomains)
npx chimeraguard origin https://your-website.com

# 🐘 3. PHP Critical Vulnerability & EOL Auditor (CVE-2024-4577, CVE-2024-8926, phpinfo, .user.ini)
npx chimeraguard php https://your-website.com

# 🚨 4. Server CVE & Sensitive Exposure Scanner (Apache, Nginx, OpenSSL CVEs, .git, .env, Actuator)
npx chimeraguard vulns https://your-website.com

# 🔒 5. SSL/TLS Certificate & Protocol Security (SSL Labs Engine)
npx chimeraguard ssl https://your-website.com

# 🧬 6. Technology Stack Fingerprinting (Wappalyzer Engine: React, Next.js, Nginx, CDNs)
npx chimeraguard tech https://your-website.com

# 📡 7. HTTP Method Enumeration (Detects dangerous TRACE/XST, PUT, DELETE)
npx chimeraguard methods https://your-website.com

# 🔀 8. Open Redirect Detector (OWASP CWE-601 Parameter Fuzzing)
npx chimeraguard redirects https://your-website.com

# 🛡️ 9. Web Application Firewall Detector (22+ WAFs: Cloudflare, AWS WAF, Fastly, Fortinet)
npx chimeraguard waf https://your-website.com

# 🚪 10. TCP Port Scanner (37 Critical Ports: Redis, Mongo, MSSQL, Oracle, K8s, SMB, VNC)
npx chimeraguard ports your-server-ip-or-domain

# 🔐 11. Secret Hunter & SAST Local (45+ Patterns: AWS, Stripe, Supabase, Slack, Discord, PGP)
npx chimeraguard scan-dir ./

# 🎟️ 12. JWT Token Security Auditor (Detects alg: none, expiration & decodes claims)
npx chimeraguard jwt <your-jwt-token>

# 🌐 13. Passive Subdomain Reconnaissance (Certificate Transparency Logs)
npx chimeraguard subdomains your-domain.com

# 📧 14. DNS & Email Anti-Phishing Suite (SPF, DMARC, DNSSEC)
npx chimeraguard dns your-domain.com

# 🔑 15. Shannon Password Entropy & GPU Cluster Crack Time (Hashcat Model)
npx chimeraguard entropy "YourPasswordHere"

# ⚙️ 16. Generate Scope & AI Budget Config Template
npx chimeraguard init-config

# 📦 17. Multi-Ecosystem Dependency & Supply Chain Audit (OSV.dev + CISA KEV + npm)
npx chimeraguard deps ./

# 🔄 18. Sync Live Threat Intelligence DB (CISA KEV + endoflife.date)
npx chimeraguard update-db

# 🛡️ 19. Unified Multi-Agent Squad Audit (Secrets, Code, Deps, Infra, DB, DOM, AI, Edge)
npx chimeraguard squad ./

# 🐳 20. Infra, Container & CI/CD (IaC) Audit (Dockerfile, Compose, GitHub Actions, K8s, Terraform)
npx chimeraguard infra ./

# 🧬 21. Polyglot SAST Code Audit (Python, PHP, Java, C#, Go, JS/TS, SQL)
npx chimeraguard code ./

# 🗄️ 22. Database Migrations, RLS & ORM Security Audit
npx chimeraguard db ./

# 📄 23. CycloneDX v1.5 SBOM Generator (PURLs + SHA-512 + VEX Vulnerabilities)
npx chimeraguard sbom ./ --with-vulns --output=bom.cdx.json
npx chimeraguard deps ./ --sbom=bom.cdx.json

# 🔌 24. Hybrid External Adapters (Semgrep, Trivy, Gitleaks, Nuclei)
npx chimeraguard adapters --list
npx chimeraguard squad ./ --with-adapters

# 🔒 25. Pre-Execution Repository Quarantine Audit (IDE, AI Rules, MCP, Unicode, Scripts)
npx chimeraguard trust ./

# 🤖 26. Native MCP Server for AI Coding Agents (stdio JSON-RPC 2.0)
npx chimeraguard mcp

# 📰 27. Latest Validated Vulnerability Feed (CISA KEV, GHSA, NVD 2.0, CISA RSS)
npx chimeraguard feed --sync --validated --days=7

# 🎯 28. Stateful Ops & Deterministic Security Tasks (Playbooks, Approvals & Retest)
npx chimeraguard tasks create --category=web-edge --target=https://staging.yourdomain.com --run
npx chimeraguard tasks approve <task-id> --run
npx chimeraguard tasks retest <task-id>

# 🕸️ 29. Shared Asset Graph & Deterministic Coverage Matrix
npx chimeraguard assets --coverage

# 🔴🔵 30. Purple Team Exercise (Non-Destructive Red Canaries + Blue Sigma/WAF Rules)
npx chimeraguard red-probe https://staging.yourdomain.com --confirm-auth --legal-basis=OWNER_CONSENT
npx chimeraguard blue-rules <task-id> --format=sigma --output=rules.yml

# 🧪 31. Controlled Local Cyber-Lab & Standalone Executable
npx chimeraguard lab-init --domains=yourdomain.com
npx chimeraguard lab-target --port=4040
npm run build:exe
```

---

## 📋 Command Arsenal Matrix

| Command | Category | Engine / Reference | Key Capabilities |
|---|---|---|---|
| `audit <url>` | Edge Security | Mozilla Observatory / Burp | CSP, HSTS, X-Frame-Options, Cookie flags, CORS, MITRE ATT&CK Graph |
| `origin <url>` | Perimeter Defense | Shodan / DoH Recon | Uncovers real origin IP leaks bypassing Cloudflare/WAF; generates UFW patches |
| `php <url>` | Runtime CVE Audit | CVE-2024-4577 / PHP Foundation | Detects PHP-CGI Argument Injection (CVSS 9.8), EOL PHP branches, exposed `phpinfo` |
| `vulns <url>` | CVE & Exposure | NVD / OWASP Config | Scans Apache/Nginx/OpenSSL CVEs and exposed `.git`, `.env`, Actuator, `security.txt` |
| `ssl <url>` | Cryptography | SSL Labs | TLS 1.3/1.2 validation, SAN inspection, weak cipher/hash detection, expiry days |
| `tech <url>` | Reconnaissance | Wappalyzer / BuiltWith | Identifies React, Next.js, Vue, Angular, WordPress, Django, Nginx, Cloudflare |
| `methods <url>` | Protocol Audit | OWASP Testing Guide | Enumerates verbs; detects TRACE (XST vector), unauthenticated PUT/DELETE |
| `redirects <url>` | Web Vulnerability | OWASP CWE-601 | Probes 20+ redirect parameters against malicious external destinations |
| `waf <url>` | Edge Defense | WAFW00F Engine | Identifies 22+ WAF vendors (Cloudflare, AWS, Fastly, Fortinet, Imperva, Akamai) |
| `ports <host>` | Network SAST | Nmap / Shodan Model | Scans 37 critical ports (Databases, Remote Access, K8s, Legacy protocols) |
| `scan-dir [path]` | Code SAST | TruffleHog / Gitleaks Model | 45+ regex patterns for API keys, private keys, database strings, `.env` files |
| `jwt <token>` | Auth Audit | jwt_tool Model | Validates signature presence, `alg: none` bypass, expiration & claim decoding |
| `subdomains <dom>` | OSINT Recon | Subfinder / crt.sh | Passive subdomain enumeration via public Certificate Transparency logs |
| `dns <dom>` | Anti-Phishing | RFC 7208 / 7489 | Audits SPF hardfail mechanisms, DMARC reject policies, and DNSSEC |
| `entropy <pass>` | Cryptanalysis | Shannon Entropy / Hashcat | Bits of entropy, character set diversity & GPU brute-force crack time |
| `init-config` | Configuration | ChimeraGuard Core | Generates `chimeraguard.config.json` with authorized scope and AI budget limits |
| `deps [path]` | Supply Chain / SCA | OSV.dev / KEV / EPSS / OpenVEX | Audits lockfiles (`npm`/`pnpm`/`yarn`/`PyPI`/`Packagist`/`Go`), enriches with FIRST EPSS, supports OpenVEX suppression & detects `MAL-*` |
| `update-db` | Threat Intelligence | CISA KEV / endoflife.date | Updates local SHA-256 verified threat DB with active KEVs and runtime EOL schedules |
| `squad [path]` | Multi-Agent Orchestrator | 8 Internal + External Agents | Runs unified audit across 8 layers (`--changed-only` incremental Git diff mode, SARIF/JSON & cross-layer correlation) |
| `infra [path]` | IaC & CI/CD Security | Docker / GHA / K8s / Terraform | Detects root containers, unpinned actions, script injection, privileged pods & public S3 ACLs |
| `code [path]` | Polyglot SAST | Multi-Language AST/Rules | Scans Python, PHP, Java, C#, Go, JS/TS and SQL for SQLi, deserialization, LFI & unsafe sinks |
| `db [path]` | Database & RLS | PostgreSQL / Supabase / Prisma | Audits SQL migrations for missing RLS, `GRANT ALL TO anon`, permissive policies & unsafe raw queries |
| `sbom [path]` | Supply Chain SBOM | CycloneDX v1.5 / PURL / VEX | Generates CycloneDX v1.5 SBOM with Package URLs, SHA-512 hashes & embedded OSV vulnerabilities |
| `adapters [path]` | Hybrid Orchestration | Semgrep / Trivy / Gitleaks / Nuclei | Detects & runs installed external security tools, normalizing findings into unified reports & SARIF |
| `trust [path]` | Repo Quarantine | IDE / AI / MCP / Trojan Source | Inspects `.vscode/tasks.json`, `.cursorrules`/`CLAUDE.md`, `.mcp.json`, BiDi Unicode & scripts before running code |
| `mcp` | AI Agent Protocol | MCP stdio (JSON-RPC 2.0) | Exposes 18 Scope-Guarded ChimeraGuard security tools directly to AI agents (Antigravity, Claude, Cursor, Copilot) |
| `tasks <cmd>` | Stateful Ops Console | Deterministic Planner & Retest | Manages persistent missions (`create`, `run`, `approve`, `retest`, `pause`, `archive`) with human-in-the-loop gates & SHA-256 receipts |
| `assets` | Dual Graph & Coverage | Asset Graph + Exploration Graph | Tracks discovered infrastructure, anchors, test coverage percentages & recommended next checks |
| `red-probe <url>` | Red Team (LGPD Safe) | Non-Destructive Canaries | Tests CORS reflection, JWT `alg:none`, BOLA, XSS/SSTI/CRLF canaries & rate-limit resilience with explicit authorization & PII scrubbing |
| `blue-rules <id>` | Blue Team / SIEM | Detection Engineering | Generates Sigma YAML, Cloudflare WAF, ModSecurity `SecRule`, Nginx hardening & Vitest regression tests |
| `dashboard` | Standalone UI | Local HTTP + SSE Console | Launches the embedded Red/Blue/Purple & Ops dashboard on `127.0.0.1:3333` (default action when opening `chimeraguard.exe`) |
| `lab-init` | Controlled Scope | Strict ScopeGuard Preset | Generates `chimeraguard.config.json` with `strictMode: true` for `localhost` and your own domains |
| `lab-target` | Cyber-Lab Target | Local Practice Server | Starts a local `127.0.0.1` vulnerable/hardened practice server for safe Red & Blue Team exercises |
| `mcp-lock [path]` | MCP Anti-Rug-Pull | SHA-256 Config Pinning | Pins and verifies MCP server configs in `.chimeraguard/mcp-lock.json` against unauthorized drift |
| `logs` | Immutable Audit Log | OCSF + SHA-256 Hash Chain | Records CLI/MCP security activity in `.chimeraguard/audit-log.jsonl` and verifies tamper-evident hash chaining |
| `feed` | Threat News Feed | CISA KEV / GHSA / NVD 2.0 / RSS | Aggregates latest vulnerability advisories with validation status, source health & ecosystem filters |
| `doctor` | Cross-Platform Env | Windows / Linux / macOS / WSL | Inspects OS/arch, Node.js, `NO_COLOR`, Git, external tools (`winget`/`brew`/`pip`) & MCP config paths |

---

## 🏛️ Architecture & Core Defenses

### 1. 🛡️ Authorized Scope Guard
Prevents accidental audits against forbidden domains (e.g. government, military, unowned infrastructure) with allowlist/blocklist glob patterns:
```json
{
  "scope": {
    "strictMode": false,
    "allowlist": ["localhost", "127.0.0.1", "*.yourcompany.com"],
    "blocklist": ["*.gov.br", "*.mil.br", "*.jus.br"]
  }
}
```

### 2. 🧠 Token Budget Guard & Zero-Token Default
- **100% Free & Local by Default**: Operates without requiring external AI APIs or cloud tokens.
- **SHA-256 Deduplication Cache**: Caches audit findings locally for 72 hours (`0 tokens, 0 network cost` on repeated runs).
- **Circuit Breaker**: Enforces a strict maximum requests-per-hour limit when LLM features are enabled.

### 3. 🕸️ BloodHound MITRE ATT&CK Mapping
Translates missing headers into an **actionable exploitation graph**, demonstrating how an attacker chains missing CSP or CORS into session hijacking (`T1539`) and account takeover (`T1078`).

---

## 🤖 CI/CD Quality Gate Example (GitHub Actions)

Fail pull requests automatically if security standards or perimeter requirements are violated:

```yaml
name: ChimeraGuard CI/CD Quality Gate

on: [push, pull_request]

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Secret Hunter (SAST)
        run: npx chimeraguard scan-dir ./

      - name: Edge Security Audit (Quality Gate Grade >= A)
        run: npx chimeraguard audit https://staging.yourdomain.com --min-grade=A
```

---

## 🤖 MCP Server for AI Agents (Antigravity, Claude, Cursor, Copilot)

Give any MCP-compatible AI coding agent direct access to ChimeraGuard's verified security tools (no unverified external scripts needed):

```json
{
  "mcpServers": {
    "chimeraguard": {
      "command": "npx",
      "args": ["-y", "chimeraguard", "mcp"]
    }
  }
}
```

---

## 📦 Programmatic SDK (`chimeraguard/shield` & `chimeraguard/agents`)

Import runtime defenses or multi-agent orchestrators directly in Node.js / TypeScript ESM projects (published with `npm publish --provenance`):

```ts
// 1. Lightweight Runtime Defenses (SSRF guard, input sanitization, rate limit)
import { isPrivateOrMetadataIp, sanitizeInput } from "chimeraguard/shield";

// 2. Multi-Agent Orchestrator & Custom Plugins
import { runUnifiedSquadAudit, runCustomAgentPlugins } from "chimeraguard/agents";
```

---

## 🧪 Automated Testing

ChimeraGuard is tested with **41 Vitest test files and 242 automated tests**. Run them yourself with `npm ci && npm test`, and see live status in the GitHub Actions tab:

```bash
# Run complete test suite
npm test

# Build production bundle
npm run build
```

---

## 📜 License & Compliance

MIT License © 2026 Matheus Oliveira & ChimeraGuard Contributors.  
Designed in compliance with **OWASP Top 10**, **NIST SP 800-207 (Zero Trust)**, and **CWE Standards**.
