# Security Policy

## Ethical Use & Authorization

ChimeraGuard is a **defensive DevSecOps and reconnaissance tool**. Several of its
commands perform **active probing** of a target (TCP port scanning, open-redirect
fuzzing, origin-IP discovery, HTTP method enumeration).

**You must only run active scans against systems you own or are explicitly
authorized, in writing, to test.** Unauthorized scanning may be illegal in your
jurisdiction (e.g. Brazil's Lei nº 12.737/2012, the US Computer Fraud and Abuse
Act, the UK Computer Misuse Act). The authors accept no liability for misuse.

Use the `scope.allowlist` and `strictMode` settings in
`chimeraguard.config.json` to restrict ChimeraGuard to your authorized perimeter.

## LGPD Privacy-by-Design & Non-Destructive Red Team Policy

- **Explicit Authorization Attestation:** External Red Team probes (`red-probe`, `api-probe`, `web-probe`, `rate-probe`) require explicit authorization confirmation (`--confirm-auth` / `authorizedConfirmed: true`) and ScopeGuard approval, recorded in the tamper-evident OCSF audit chain.
- **Data Minimization (LGPD Art. 6º III & Art. 46):** All HTTP traffic previews and probe evidence are automatically scrubbed for personal data (CPF, CNPJ, email, phone, credit cards, Bearer/JWT tokens, and session cookies) before persistence.
- **Strictly Non-Destructive Canaries:** Red Team probes use benign reflection/arithmetic/header canaries and hard-capped rate bursts (`<= 12` requests) — never destructive payloads, RCE, or DoS floods.

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.6.x   | ✅        |
| < 1.6   | ❌        |

## Reporting a Vulnerability

If you find a security vulnerability **in ChimeraGuard itself**, please report it
privately — do **not** open a public issue.

- **Preferred:** open a private advisory via GitHub Security Advisories
  (`Security` tab → `Report a vulnerability`) at
  https://github.com/matheus-oliv-dev/ChimeraGuard
- **Email:** matheus2112oliveira@gmail.com

Please include steps to reproduce, affected version, and impact. You can expect
an initial acknowledgment within 5 business days. Thank you for helping keep
ChimeraGuard and its users safe.
