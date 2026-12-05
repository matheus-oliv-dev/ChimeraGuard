#!/usr/bin/env node

// src/cli-source.ts
import fs19 from "node:fs";
import path21 from "node:path";

// src/agents/polyglot/detector.ts
import fs from "node:fs";
import path from "node:path";
var EXTENSION_MAP = {
  ".py": "python",
  ".php": "php",
  ".java": "java",
  ".cs": "csharp",
  ".go": "go",
  ".rb": "ruby",
  ".ts": "typescript",
  ".tsx": "typescript",
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".sql": "sql"
};
function detectLocalTechStack(rootDir) {
  const languages = /* @__PURE__ */ new Set();
  const frameworks = /* @__PURE__ */ new Set();
  const dbHints = /* @__PURE__ */ new Set();
  let totalFiles = 0;
  function scan(dir) {
    if (!fs.existsSync(dir)) return;
    let entries = [];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (entry.name !== "node_modules" && entry.name !== ".git" && entry.name !== "dist" && entry.name !== "vendor" && entry.name !== "target" && entry.name !== "bin" && entry.name !== "obj" && entry.name !== ".venv" && entry.name !== "venv") {
          scan(path.join(dir, entry.name));
        }
      } else if (entry.isFile()) {
        totalFiles += 1;
        const ext = path.extname(entry.name).toLowerCase();
        const lang = EXTENSION_MAP[ext];
        if (lang) languages.add(lang);
        const fname = entry.name.toLowerCase();
        if (fname === "package.json") {
          try {
            const content = fs.readFileSync(path.join(dir, entry.name), "utf-8");
            if (content.includes('"next"')) frameworks.add("nextjs");
            if (content.includes('"express"')) frameworks.add("express");
            if (content.includes('"react"')) frameworks.add("react");
            if (content.includes('"pg"') || content.includes('"postgres"')) dbHints.add("PostgreSQL");
            if (content.includes('"mysql"')) dbHints.add("MySQL");
            if (content.includes('"sqlite"')) dbHints.add("SQLite");
          } catch {
          }
        }
        if (fname === "requirements.txt" || fname === "pyproject.toml" || fname === "pipfile") {
          try {
            const content = fs.readFileSync(path.join(dir, entry.name), "utf-8").toLowerCase();
            if (content.includes("django")) frameworks.add("django");
            if (content.includes("fastapi")) frameworks.add("fastapi");
            if (content.includes("flask")) frameworks.add("flask");
            if (content.includes("psycopg") || content.includes("asyncpg")) dbHints.add("PostgreSQL");
            if (content.includes("sqlalchemy")) dbHints.add("SQLAlchemy");
          } catch {
          }
        }
        if (fname === "composer.json") {
          try {
            const content = fs.readFileSync(path.join(dir, entry.name), "utf-8").toLowerCase();
            if (content.includes("laravel/framework")) frameworks.add("laravel");
            if (content.includes("wordpress")) frameworks.add("wordpress");
          } catch {
          }
        }
        if (fname === "pom.xml" || fname === "build.gradle") {
          try {
            const content = fs.readFileSync(path.join(dir, entry.name), "utf-8").toLowerCase();
            if (content.includes("spring-boot")) frameworks.add("springboot");
          } catch {
          }
        }
        if (fname.endsWith(".csproj")) {
          frameworks.add("aspnet");
        }
        if (fname === "go.mod") {
          try {
            const content = fs.readFileSync(path.join(dir, entry.name), "utf-8").toLowerCase();
            if (content.includes("gin-gonic")) frameworks.add("gin");
          } catch {
          }
        }
      }
    }
  }
  scan(rootDir);
  return {
    languages: Array.from(languages),
    frameworks: Array.from(frameworks),
    databaseHints: Array.from(dbHints),
    totalFiles
  };
}
function detectRemoteTechStack(headers) {
  const getH = (name) => (headers.get(name) || "").toLowerCase();
  const serverHeader = headers.get("server") || "";
  const xPowered = headers.get("x-powered-by") || "";
  const via = headers.get("via") || "";
  const sLower = serverHeader.toLowerCase();
  const vLower = via.toLowerCase();
  let server = "Servidor Web Oculto / Personalizado";
  let cdnOrProxy;
  let frameworkHint;
  let versionExposed = false;
  if (sLower.includes("cloudflare") || headers.get("cf-ray") || headers.get("cf-cache-status")) {
    cdnOrProxy = "Cloudflare Edge Global CDN";
    server = "Cloudflare Edge";
  } else if (vLower.includes("cloudfront") || headers.get("x-amz-cf-id") || headers.get("x-amz-cf-pop")) {
    cdnOrProxy = "AWS CloudFront CDN";
    server = "Amazon Web Services (CloudFront)";
  } else if (vLower.includes("fastly") || headers.get("x-served-by")?.includes("cache-") || headers.get("fastly-restarts")) {
    cdnOrProxy = "Fastly Real-Time Edge";
    server = "Fastly Edge Network";
  } else if (headers.get("x-akamai-transformed") || sLower.includes("akamaighost")) {
    cdnOrProxy = "Akamai Intelligent Edge";
    server = "Akamai Edge Platform";
  } else if (headers.get("x-vercel-id") || headers.get("x-vercel-cache") || sLower.includes("vercel")) {
    cdnOrProxy = "Vercel Edge Network";
    server = "Vercel Serverless Edge";
  } else if (headers.get("x-nf-request-id") || sLower.includes("netlify")) {
    cdnOrProxy = "Netlify Global Edge";
    server = "Netlify Edge Server";
  } else if (vLower.includes("varnish") || headers.get("x-varnish")) {
    cdnOrProxy = "Varnish Cache Reverse Proxy";
  }
  if (sLower.includes("nginx")) {
    server = serverHeader;
    if (/\d+\.\d+/.test(serverHeader)) versionExposed = true;
  } else if (sLower.includes("apache")) {
    server = serverHeader;
    if (/\d+\.\d+/.test(serverHeader)) versionExposed = true;
  } else if (sLower.includes("caddy")) {
    server = "Caddy Modern Web Server";
  } else if (sLower.includes("litespeed") || sLower.includes("openlitespeed")) {
    server = "LiteSpeed High-Performance Web Server";
  } else if (sLower.includes("traefik")) {
    server = "Traefik Cloud Native Edge Router";
  } else if (sLower.includes("envoy") || headers.get("x-envoy-upstream-service-time")) {
    server = "Envoy Proxy (Service Mesh / Cloud Native)";
  } else if (sLower.includes("openresty")) {
    server = "OpenResty (Nginx + Lua Engine)";
  } else if (sLower.includes("microsoft-iis") || sLower.includes("iis")) {
    server = serverHeader || "Microsoft IIS Web Server";
    if (/\d+\.\d+/.test(serverHeader)) versionExposed = true;
  } else if (sLower.includes("gunicorn") || sLower.includes("uvicorn")) {
    server = "Python WSGI/ASGI Server (Gunicorn/Uvicorn)";
  } else if (sLower.includes("kestrel")) {
    server = "Kestrel (.NET Core Web Server)";
  } else if (sLower.includes("kong")) {
    server = "Kong API Gateway";
  } else if (serverHeader && server === "Servidor Web Oculto / Personalizado") {
    server = serverHeader;
  }
  const xpLower = xPowered.toLowerCase();
  if (xpLower.includes("next.js") || headers.get("x-nextjs-cache")) frameworkHint = "Next.js (React Fullstack)";
  else if (xpLower.includes("express")) frameworkHint = "Express.js (Node.js)";
  else if (xpLower.includes("php")) frameworkHint = xPowered;
  else if (xpLower.includes("asp.net")) frameworkHint = "ASP.NET (.NET)";
  else if (xpLower.includes("nuxt")) frameworkHint = "Nuxt.js (Vue Fullstack)";
  else if (headers.get("x-drupal-cache")) frameworkHint = "Drupal CMS (PHP)";
  else if (headers.get("x-pingback")?.includes("xmlrpc.php")) frameworkHint = "WordPress CMS (PHP)";
  else if (headers.get("x-django-version")) frameworkHint = "Django (Python)";
  return {
    server,
    frameworkHint,
    cdnOrProxy,
    rawServerHeader: serverHeader || void 0,
    versionExposed
  };
}

// src/lib/security/cookie-cors-analyzer.ts
function analyzeSetCookieHeader(cookieStr) {
  const parts = cookieStr.split(";").map((p) => p.trim());
  const [nameValue, ...attributes] = parts;
  const name = nameValue.split("=")[0] || "";
  const attrLower = attributes.map((a) => a.toLowerCase());
  const isHttpOnly = attrLower.some((a) => a === "httponly");
  const isSecure = attrLower.some((a) => a === "secure");
  let sameSite = "Missing";
  const sameSiteAttr = attributes.find((a) => a.toLowerCase().startsWith("samesite="));
  if (sameSiteAttr) {
    const val = sameSiteAttr.split("=")[1]?.trim().toLowerCase();
    if (val === "strict") sameSite = "Strict";
    else if (val === "lax") sameSite = "Lax";
    else if (val === "none") sameSite = "None";
  }
  const issues = [];
  let prefixType = "none";
  let hasPrefix = false;
  if (name.startsWith("__Host-")) {
    prefixType = "__Host-";
    hasPrefix = true;
  } else if (name.startsWith("__Secure-")) {
    prefixType = "__Secure-";
    hasPrefix = true;
  }
  if (!isHttpOnly) {
    issues.push("Aus\xEAncia da flag 'HttpOnly': Cookie vulner\xE1vel a exfiltra\xE7\xE3o via Cross-Site Scripting (XSS).");
  }
  if (!isSecure) {
    issues.push("Aus\xEAncia da flag 'Secure': Cookie pode ser transmitido em conex\xF5es HTTP inseguras.");
  }
  if (sameSite === "Missing" || sameSite === "None") {
    issues.push("Configura\xE7\xE3o frouxa de SameSite: Cookie vulner\xE1vel a ataques de Cross-Site Request Forgery (CSRF).");
  }
  if (prefixType === "__Host-") {
    if (!isSecure) {
      issues.push("Prefixo __Host- exige flag 'Secure' ativa.");
    }
  }
  let severity = "PASSED";
  if (!isHttpOnly && !isSecure) severity = "HIGH";
  else if (!isHttpOnly || !isSecure) severity = "MEDIUM";
  else if (sameSite === "Missing") severity = "LOW";
  return {
    name,
    isHttpOnly,
    isSecure,
    sameSite,
    hasPrefix,
    prefixType,
    issues,
    severity
  };
}
function analyzeCorsHeaders(headers) {
  const getHeader = (key) => {
    if (typeof headers.get === "function") {
      return headers.get(key);
    }
    const rec = headers;
    const lowerKey = key.toLowerCase();
    for (const [k, v] of Object.entries(rec)) {
      if (k.toLowerCase() === lowerKey) return v;
    }
    return null;
  };
  const allowOrigin = getHeader("access-control-allow-origin") || void 0;
  const allowCredsStr = getHeader("access-control-allow-credentials");
  const allowCredentials = allowCredsStr?.toLowerCase() === "true";
  const allowMethodsStr = getHeader("access-control-allow-methods");
  const allowMethods = allowMethodsStr ? allowMethodsStr.split(",").map((m) => m.trim()) : void 0;
  const exposeHeadersStr = getHeader("access-control-expose-headers");
  const exposeHeaders = exposeHeadersStr ? exposeHeadersStr.split(",").map((h) => h.trim()) : void 0;
  const maxAgeStr = getHeader("access-control-max-age");
  const maxAge = maxAgeStr ? parseInt(maxAgeStr, 10) : void 0;
  const vary = getHeader("vary") || "";
  const issues = [];
  let hasWildcardWithCredentials = false;
  let hasInsecureOriginReflection = false;
  let isMissingVaryOrigin = false;
  if (allowOrigin === "*" && allowCredentials) {
    hasWildcardWithCredentials = true;
    issues.push("CORS Cr\xEDtico: 'Access-Control-Allow-Origin: *' combinado com 'Access-Control-Allow-Credentials: true' permite roubo de credenciais cross-origin.");
  }
  if (allowOrigin === "null") {
    issues.push("CORS Inseguro: 'Access-Control-Allow-Origin: null' pode ser explorado via iframes 'sandboxed' maliciosos.");
  }
  if (allowOrigin && allowOrigin !== "*" && !vary.toLowerCase().includes("origin")) {
    isMissingVaryOrigin = true;
    issues.push("Cache Poisoning Risk: Falta o cabe\xE7alho 'Vary: Origin' quando origens din\xE2micas s\xE3o permitidas.");
  }
  let severity = "PASSED";
  if (hasWildcardWithCredentials || allowOrigin === "null") severity = "HIGH";
  else if (issues.length > 0) severity = "MEDIUM";
  return {
    allowOrigin,
    allowCredentials,
    allowMethods,
    exposeHeaders,
    maxAge,
    hasWildcardWithCredentials,
    hasInsecureOriginReflection,
    isMissingVaryOrigin,
    issues,
    severity
  };
}
function runBurpHeaderAudit(headers, rawCookies = []) {
  const cookieResults = rawCookies.map(analyzeSetCookieHeader);
  const corsResult = analyzeCorsHeaders(headers);
  const findingsCount = cookieResults.filter((c) => c.severity !== "PASSED").length + (corsResult.severity !== "PASSED" ? 1 : 0);
  return {
    cookies: cookieResults,
    cors: corsResult,
    findingsCount
  };
}

// src/lib/security/attack-chain-analyzer.ts
function buildAttackChainGraph(targetUrl, defenses) {
  const nodes = [];
  const edges = [];
  const primaryPath = [];
  const priorities = [];
  if (defenses.serverVersionExposed) {
    nodes.push({
      id: "node-recon-server",
      stage: "RECON",
      title: "Identifica\xE7\xE3o de Vers\xE3o de Servidor Web (Server Fingerprinting)",
      description: "O cabe\xE7alho 'Server' exp\xF5e a vers\xE3o exata do software, permitindo mapeamento de CVEs conhecidas.",
      vector: "Banner Grabbing / Version Header",
      mitreTechnique: "T1592.002 (Gather Victim Host Information: Software)"
    });
    primaryPath.push("Identifica\xE7\xE3o de Vers\xE3o");
  }
  if (!defenses.hasCsp) {
    nodes.push({
      id: "node-xss-injection",
      stage: "INITIAL_ACCESS",
      title: "Inje\xE7\xE3o de Scripts Maliciosos (Cross-Site Scripting - XSS)",
      description: "A aus\xEAncia de Content-Security-Policy permite execu\xE7\xE3o irrestrita de scripts no contexto da v\xEDtima.",
      vector: "DOM / Reflected / Stored XSS",
      mitreTechnique: "T1189 (Drive-by Compromise / Browser Exploitation)"
    });
    primaryPath.push("Inje\xE7\xE3o de Script (XSS)");
    priorities.push("Configurar Content-Security-Policy (CSP) com restri\xE7\xE3o default-src e nonce/hashes.");
    if (nodes.some((n) => n.id === "node-recon-server")) {
      edges.push({
        fromNodeId: "node-recon-server",
        toNodeId: "node-xss-injection",
        condition: "Atacante seleciona payloads compat\xEDveis com a vers\xE3o do servidor.",
        likelihood: "HIGH"
      });
    }
  }
  if (!defenses.hasCsp && !defenses.hasSecureCookies) {
    nodes.push({
      id: "node-session-hijack",
      stage: "EXECUTION",
      title: "Exfiltra\xE7\xE3o de Cookies e Sequestro de Sess\xE3o (Session Hijacking)",
      description: "Cookies de autentica\xE7\xE3o sem a flag HttpOnly s\xE3o lidos via document.cookie pelo script XSS e enviados para servidor C2.",
      vector: "Document Cookie Exfiltration",
      mitreTechnique: "T1539 (Steal Web Session Cookie)"
    });
    primaryPath.push("Roubo de Cookie (Session Hijacking)");
    priorities.push("Habilitar flag HttpOnly e prefixos __Host- em todos os cookies de sess\xE3o.");
    edges.push({
      fromNodeId: "node-xss-injection",
      toNodeId: "node-session-hijack",
      condition: "Script malicioso executa document.cookie no navegador da v\xEDtima.",
      likelihood: "HIGH"
    });
  }
  if (!defenses.hasXFrameOptions) {
    nodes.push({
      id: "node-clickjacking",
      stage: "INITIAL_ACCESS",
      title: "Sequestro de Interface e A\xE7\xF5es Invis\xEDveis (Clickjacking)",
      description: "P\xE1ginas autenticadas podem ser incorporadas em iframes transparentes para induzir cliques involunt\xE1rios.",
      vector: "Transparent iFrame Overlay",
      mitreTechnique: "T1204.001 (User Execution: Malicious Link / UI Redress)"
    });
    priorities.push("Adicionar 'X-Frame-Options: DENY' e diretiva CSP 'frame-ancestors 'none''.");
    if (primaryPath.length === 0) {
      primaryPath.push("Clickjacking / UI Redressing");
    }
  }
  if (!defenses.hasHsts) {
    nodes.push({
      id: "node-hsts-downgrade",
      stage: "INITIAL_ACCESS",
      title: "Intercepta\xE7\xE3o de Tr\xE1fego e Downgrade para HTTP (SSL Strip)",
      description: "A falta de HSTS permite que atacantes na mesma rede interceptem a primeira requisi\xE7\xE3o e forcem HTTP plano.",
      vector: "ARP Spoofing / SSL Striping",
      mitreTechnique: "T1557.001 (Man-in-the-Middle: LLMNR/NBT-NS & SSL Strip)"
    });
    priorities.push("Habilitar 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'.");
  }
  let maxImpactLevel = "LOW";
  if (nodes.some((n) => n.id === "node-session-hijack")) {
    nodes.push({
      id: "node-account-takeover",
      stage: "IMPACT",
      title: "Tomada Completa de Conta & Acesso Administrativo (Account Takeover)",
      description: "Atacante utiliza a sess\xE3o roubada para assumir identidade leg\xEDtima e acessar dados internos.",
      vector: "Authenticated Impersonation",
      mitreTechnique: "T1078 (Valid Accounts)"
    });
    primaryPath.push("Comprometimento de Conta (Account Takeover)");
    maxImpactLevel = "CRITICAL";
    edges.push({
      fromNodeId: "node-session-hijack",
      toNodeId: "node-account-takeover",
      condition: "Atacante replica token em cabe\xE7alho Authorization/Cookie.",
      likelihood: "HIGH"
    });
  } else if (nodes.some((n) => n.id === "node-xss-injection") || nodes.some((n) => n.id === "node-clickjacking")) {
    maxImpactLevel = "HIGH";
  } else if (nodes.length > 0) {
    maxImpactLevel = "MEDIUM";
  }
  const riskSummary = primaryPath.length > 1 ? `Cadeia de Ataque Detectada: ${primaryPath.join(" \u2794 ")}` : nodes.length > 0 ? `Superf\xEDcie de Risco Identificada com ${nodes.length} vetores potenciais de invas\xE3o.` : "Nenhum vetor cr\xEDtico de encadeamento de ataque detectado nas camadas de borda.";
  return {
    target: targetUrl,
    riskSummary,
    primaryAttackPath: primaryPath,
    nodes,
    edges,
    maxImpactLevel,
    tacticalDefensePriority: priorities
  };
}

// src/scanner/universal-web-scanner.ts
function generateRemediationSnippets(serverName) {
  const snippets = [];
  snippets.push({
    serverType: "NGINX (/etc/nginx/conf.d/security.conf)",
    snippet: `add_header X-Frame-Options "DENY" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "microphone=(self), camera=(), geolocation=(), payment=()" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https:; frame-ancestors 'none'; object-src 'none';" always;
server_tokens off;`
  });
  snippets.push({
    serverType: "APACHE (.htaccess / httpd.conf)",
    snippet: `<IfModule mod_headers.c>
  Header always set X-Frame-Options "DENY"
  Header always set X-Content-Type-Options "nosniff"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
  Header always set Permissions-Policy "microphone=(self), camera=(), geolocation=(), payment=()"
  Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"
  Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https:; frame-ancestors 'none'; object-src 'none';"
</IfModule>
ServerSignature Off
ServerTokens Prod`
  });
  snippets.push({
    serverType: "VERCEL (vercel.json)",
    snippet: `{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "microphone=(self), camera=(), geolocation=(), payment=()" },
        { "key": "Content-Security-Policy", "value": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https:; frame-ancestors 'none'; object-src 'none';" }
      ]
    }
  ]
}`
  });
  snippets.push({
    serverType: "PYTHON FASTAPI (main.py)",
    snippet: `from fastapi import FastAPI, Response, Request
from starlette.middleware.base import BaseHTTPMiddleware

app = FastAPI()

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none';"
        return response

app.add_middleware(SecurityHeadersMiddleware)`
  });
  snippets.push({
    serverType: "NODE.JS EXPRESS (app.js / server.ts)",
    snippet: `import express from "express";
import helmet from "helmet";

const app = express();
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      frameAncestors: ["'none'"],
      objectSrc: ["'none'"],
    },
  },
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
  frameguard: { action: "deny" },
  noSniff: true,
}));`
  });
  snippets.push({
    serverType: "GO FIBER (main.go)",
    snippet: `package main

import (
    "github.com/gofiber/fiber/v2"
    "github.com/gofiber/fiber/v2/middleware/helmet"
)

func main() {
    app := fiber.New()
    app.Use(helmet.New(helmet.Config{
        XFrameOptions: "DENY",
        ContentTypeNosniff: "nosniff",
        HSTSMaxAge: 31536000,
        ContentSecurityPolicy: "default-src 'self'; frame-ancestors 'none';",
        ReferrerPolicy: "strict-origin-when-cross-origin",
    }))
    app.Listen(":3000")
}`
  });
  snippets.push({
    serverType: "PYTHON DJANGO (settings.py)",
    snippet: `SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
X_FRAME_OPTIONS = "DENY"
CSP_DEFAULT_SRC = ("'self'",)
CSP_SCRIPT_SRC = ("'self'",)
CSP_STYLE_SRC = ("'self'", "'unsafe-inline'")`
  });
  snippets.push({
    serverType: "PHP LARAVEL (app/Http/Middleware/SecurityHeaders.php)",
    snippet: `public function handle($request, Closure $next)
{
    $response = $next($request);
    $response->headers->set('X-Frame-Options', 'DENY');
    $response->headers->set('X-Content-Type-Options', 'nosniff');
    $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');
    $response->headers->set('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; frame-ancestors 'none';");
    return $response;
}`
  });
  snippets.push({
    serverType: "JAVA SPRING BOOT (SecurityConfig.java)",
    snippet: `@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.headers(headers -> headers
        .frameOptions(frame -> frame.deny())
        .contentTypeOptions(Customizer.withDefaults())
        .httpStrictTransportSecurity(hsts -> hsts.includeSubDomains(true).maxAgeInSeconds(31536000))
        .contentSecurityPolicy(csp -> csp.policyDirectives("default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none';"))
    );
    return http.build();
}`
  });
  snippets.push({
    serverType: "C# ASP.NET CORE (Program.cs)",
    snippet: `app.Use(async (context, next) =>
{
    context.Response.Headers.Append("X-Frame-Options", "DENY");
    context.Response.Headers.Append("X-Content-Type-Options", "nosniff");
    context.Response.Headers.Append("Referrer-Policy", "strict-origin-when-cross-origin");
    context.Response.Headers.Append("Content-Security-Policy", "default-src 'self'; script-src 'self'; frame-ancestors 'none';");
    await next();
});`
  });
  return snippets;
}
async function auditUniversalEndpoint(targetUrl) {
  const url = targetUrl.startsWith("http") ? targetUrl : `https://${targetUrl}`;
  let res;
  try {
    res = await fetch(url, {
      method: "GET",
      redirect: "follow",
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
      },
      signal: AbortSignal.timeout(5e3)
    });
  } catch (err) {
    const msg = (err?.message || "").toLowerCase();
    const causeMsg = String(err?.cause?.message || err?.cause?.code || "").toLowerCase();
    if (msg.includes("abort") || msg.includes("timeout")) {
      throw new Error("Tempo limite de conex\xE3o esgotado (timeout). O servidor alvo demorou a responder.");
    }
    if (msg.includes("fetch failed") || causeMsg.includes("enotfound") || causeMsg.includes("eai_again")) {
      throw new Error("N\xE3o foi poss\xEDvel localizar o endere\xE7o (DNS/Dom\xEDnio n\xE3o encontrado). Verifique se o dom\xEDnio foi digitado corretamente.");
    }
    if (causeMsg.includes("econnrefused")) {
      throw new Error("Conex\xE3o recusada pelo servidor de destino.");
    }
    throw new Error(err?.message || "Falha ao conectar com o servidor alvo.");
  }
  const headers = res.headers;
  const finalUrl = res.url || url;
  const stack = detectRemoteTechStack(headers);
  const cspEnforcing = headers.get("content-security-policy");
  const cspReportOnly = headers.get("content-security-policy-report-only");
  const cspValue = cspEnforcing || cspReportOnly;
  const xFrame = headers.get("x-frame-options");
  const nosniff = headers.get("x-content-type-options");
  const perm = headers.get("permissions-policy");
  const hsts = headers.get("strict-transport-security");
  const referrer = headers.get("referrer-policy");
  const coop = headers.get("cross-origin-opener-policy");
  const rawSetCookies = [];
  if (typeof headers.getSetCookie === "function") {
    rawSetCookies.push(...headers.getSetCookie());
  } else {
    const sc = headers.get("set-cookie");
    if (sc) rawSetCookies.push(sc);
  }
  const burpInspection = runBurpHeaderAudit(headers, rawSetCookies);
  const attackChain = buildAttackChainGraph(finalUrl, {
    hasCsp: !!cspEnforcing,
    hasXFrameOptions: !!xFrame,
    hasHsts: !!hsts,
    hasNosniff: !!nosniff,
    hasPermissionsPolicy: !!perm,
    hasSecureCookies: burpInspection.cookies.length === 0 || burpInspection.cookies.every((c) => c.isHttpOnly && c.isSecure),
    hasStrictCors: burpInspection.cors.severity === "PASSED",
    serverVersionExposed: stack.versionExposed
  });
  const isSecure = !!(cspEnforcing && xFrame && nosniff && perm && hsts);
  const snippets = generateRemediationSnippets(stack.server);
  return {
    targetUrl: finalUrl,
    httpStatus: res.status,
    serverDetected: stack.server,
    frameworkDetected: stack.frameworkHint,
    cdnOrProxy: stack.cdnOrProxy,
    versionExposed: stack.versionExposed,
    securityHeaders: {
      csp: {
        present: !!cspValue,
        value: cspValue || void 0,
        isReportOnly: !cspEnforcing && !!cspReportOnly
      },
      xFrameOptions: { present: !!xFrame, value: xFrame || void 0 },
      xContentTypeOptions: { present: !!nosniff, value: nosniff || void 0 },
      permissionsPolicy: { present: !!perm, value: perm || void 0 },
      hsts: { present: !!hsts, value: hsts || void 0 },
      referrerPolicy: { present: !!referrer, value: referrer || void 0 },
      coop: { present: !!coop, value: coop || void 0 }
    },
    burpInspection,
    attackChain,
    remediationSnippets: snippets,
    overallStatus: isSecure ? "SECURE" : "ACTION_REQUIRED"
  };
}

// src/lib/security/captcha.ts
var CAPTCHA_TTL_MS = 120 * 1e3;

// src/lib/security/token.ts
var DEFAULT_SECRET = process.env.SUPABASE_JWT_SECRET || process.env.RATE_LIMIT_SECRET || "default-secret-jwt-key-min-32-chars";

// src/lib/security/dns-security-analyzer.ts
function parseSpfRecord(txtRecords) {
  const spfRaw = txtRecords.find((r) => r.toLowerCase().startsWith("v=spf1"));
  if (!spfRaw) {
    return {
      present: false,
      hasWildcardPass: false,
      lookupCountEstimate: 0,
      isCompliant: false,
      verdict: "Aus\xEAncia de SPF: Qualquer servidor no mundo pode forjar emails em nome do dom\xEDnio.",
      issues: ["Crie uma entrada TXT com 'v=spf1 ... -all' autorizando apenas seus servidores de email leg\xEDtimos."]
    };
  }
  const parts = spfRaw.split(/\s+/);
  let qualifier = "~all";
  const issues = [];
  let lookupCount = 0;
  for (const part of parts) {
    const pLower = part.toLowerCase();
    if (pLower.startsWith("include:") || pLower.startsWith("a") || pLower.startsWith("mx") || pLower.startsWith("ptr:") || pLower.startsWith("exists:")) {
      lookupCount++;
    }
    if (pLower === "-all") qualifier = "-all";
    else if (pLower === "~all") qualifier = "~all";
    else if (pLower === "?all") qualifier = "?all";
    else if (pLower === "+all" || pLower === "all") qualifier = "+all";
  }
  const hasWildcardPass = qualifier === "+all";
  if (hasWildcardPass) {
    issues.push("VULNERABILIDADE CR\xCDTICA: '+all' autoriza qualquer IP na internet a enviar emails em seu nome.");
  }
  if (qualifier === "?all") {
    issues.push("Qualificador neutro '?all' n\xE3o instrui servidores a rejeitarem mensagens n\xE3o autorizadas.");
  }
  if (lookupCount > 10) {
    issues.push(`Excesso de Lookups DNS (${lookupCount} > 10). Excede o limite da RFC 7208 e pode invalidar o SPF (PermError).`);
  }
  const isCompliant = (qualifier === "-all" || qualifier === "~all") && !hasWildcardPass && lookupCount <= 10;
  let verdict = "SPF configurado corretamente com restri\xE7\xE3o de remetentes.";
  if (hasWildcardPass) verdict = "SPF Perigoso (+all): Permite spoofing irrestrito de email.";
  else if (qualifier === "-all") verdict = "SPF Blindado (HardFail -all): Rejei\xE7\xE3o estrita de remetentes n\xE3o autorizados.";
  else if (qualifier === "~all") verdict = "SPF Moderado (SoftFail ~all): Mensagens n\xE3o autorizadas s\xE3o marcadas como spam.";
  return {
    present: true,
    rawRecord: spfRaw,
    qualifier,
    hasWildcardPass,
    lookupCountEstimate: lookupCount,
    isCompliant,
    verdict,
    issues
  };
}
function parseDmarcRecord(txtRecords) {
  const dmarcRaw = txtRecords.find((r) => r.toLowerCase().startsWith("v=dmarc1"));
  if (!dmarcRaw) {
    return {
      present: false,
      percentage: 0,
      isEnforcing: false,
      verdict: "Aus\xEAncia de DMARC: Dom\xEDnio desprotegido contra ataques de Business Email Compromise (BEC) e Phishing.",
      issues: ["Configure uma entrada TXT em '_dmarc.seudominio.com' com pol\xEDtica 'v=DMARC1; p=reject; rua=mailto:dmarc@seudominio.com'."]
    };
  }
  const tags = dmarcRaw.split(";").map((t) => t.trim());
  let policy = "none";
  let subdomainPolicy;
  let percentage = 100;
  let aggregateReportUri;
  let forensicReportUri;
  const issues = [];
  for (const tag of tags) {
    const [key, val] = tag.split("=").map((s) => s?.trim());
    if (!key || !val) continue;
    const kLower = key.toLowerCase();
    const vLower = val.toLowerCase();
    if (kLower === "p") {
      if (vLower === "reject") policy = "reject";
      else if (vLower === "quarantine") policy = "quarantine";
      else policy = "none";
    }
    if (kLower === "sp") {
      if (vLower === "reject") subdomainPolicy = "reject";
      else if (vLower === "quarantine") subdomainPolicy = "quarantine";
      else subdomainPolicy = "none";
    }
    if (kLower === "pct") {
      percentage = parseInt(val, 10) || 100;
    }
    if (kLower === "rua") aggregateReportUri = val;
    if (kLower === "ruf") forensicReportUri = val;
  }
  if (policy === "none") {
    issues.push("Pol\xEDtica DMARC 'p=none' atua apenas como telemetria e N\xC3O bloqueia emails falsificados.");
  }
  if (percentage < 100) {
    issues.push(`Apenas ${percentage}% das mensagens sofrem aplica\xE7\xE3o da regra DMARC.`);
  }
  if (!aggregateReportUri) {
    issues.push("Nenhum endere\xE7o 'rua' configurado para receber relat\xF3rios agregados de tentativas de spoofing.");
  }
  const isEnforcing = policy === "reject" || policy === "quarantine";
  let verdict = "DMARC Ativo em Modo de Bloqueio.";
  if (policy === "reject") verdict = "DMARC M\xE1ximo (p=reject): Emails falsificados s\xE3o terminantemente descartados.";
  else if (policy === "quarantine") verdict = "DMARC M\xE9dio (p=quarantine): Emails falsificados s\xE3o isolados em quarentena/spam.";
  else verdict = "DMARC Apenas Monitoramento (p=none): N\xE3o impede envio de emails falsos.";
  return {
    present: true,
    rawRecord: dmarcRaw,
    policy,
    subdomainPolicy,
    percentage,
    aggregateReportUri,
    forensicReportUri,
    isEnforcing,
    verdict,
    issues
  };
}
async function queryDohRecords(domain, type) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=${type}`;
  try {
    const res = await fetch(url, {
      headers: { Accept: "application/dns-json" },
      signal: AbortSignal.timeout(3500)
    });
    if (!res.ok) return [];
    const data = await res.json();
    if (!data.Answer || !Array.isArray(data.Answer)) return [];
    return data.Answer.map((a) => {
      let dataStr = String(a.data || "");
      if (dataStr.startsWith('"') && dataStr.endsWith('"')) {
        dataStr = dataStr.slice(1, -1);
      }
      return dataStr;
    });
  } catch {
    return [];
  }
}
async function auditDomainDnsSecurity(domainInput) {
  const cleanDomain = domainInput.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0].trim().toLowerCase();
  const [domainTxt, dmarcTxt, mxRecords, dsRecords] = await Promise.all([
    queryDohRecords(cleanDomain, "TXT"),
    queryDohRecords(`_dmarc.${cleanDomain}`, "TXT"),
    queryDohRecords(cleanDomain, "MX"),
    queryDohRecords(cleanDomain, "DS")
  ]);
  const spf = parseSpfRecord(domainTxt);
  const dmarc = parseDmarcRecord(dmarcTxt);
  const dnssecActive = dsRecords.length > 0;
  const hasMxRecords = mxRecords.length > 0;
  let score = 0;
  const recommendations = [];
  if (spf.present && spf.isCompliant) {
    score += spf.qualifier === "-all" ? 40 : 30;
  } else if (spf.present) {
    score += 15;
  } else {
    recommendations.push("Publicar registro SPF (TXT) com '-all' para autenticar provedores de envio.");
  }
  if (dmarc.present && dmarc.isEnforcing) {
    score += dmarc.policy === "reject" ? 45 : 35;
  } else if (dmarc.present) {
    score += 15;
    recommendations.push("Evoluir a pol\xEDtica DMARC de 'p=none' para 'p=quarantine' ou 'p=reject'.");
  } else {
    recommendations.push("Configurar registro DMARC (_dmarc) para prote\xE7\xE3o ativa contra Phishing e BEC.");
  }
  if (dnssecActive) {
    score += 15;
  } else {
    recommendations.push("Ativar DNSSEC no registrador do dom\xEDnio para prote\xE7\xE3o contra envenenamento de cache DNS.");
  }
  score = Math.min(100, score);
  let overallStatus = "CRITICAL";
  if (score >= 80) overallStatus = "SECURE";
  else if (score >= 50) overallStatus = "WARNING";
  return {
    domain: cleanDomain,
    hasMxRecords,
    mxServers: mxRecords,
    spf,
    dmarc,
    dnssecActive,
    emailSecurityScore: score,
    overallStatus,
    recommendations
  };
}

// src/lib/security/crypto-entropy-analyzer.ts
function calculatePasswordEntropy(password) {
  const len = password.length;
  if (len === 0) {
    return {
      entropyBits: 0,
      charsetSize: 0,
      length: 0,
      strengthCategory: "VERY_WEAK",
      estimatedCrackTimeGpuCluster: "Instant\xE2neo (0s)",
      recommendations: ["Forne\xE7a uma senha n\xE3o vazia."]
    };
  }
  let charset = 0;
  if (/[a-z]/.test(password)) charset += 26;
  if (/[A-Z]/.test(password)) charset += 26;
  if (/[0-9]/.test(password)) charset += 10;
  if (/[^a-zA-Z0-9]/.test(password)) charset += 33;
  const entropyBits = Math.round(len * Math.log2(charset || 1));
  const recommendations = [];
  let strength = "VERY_WEAK";
  let crackTime = "Instant\xE2neo (< 1 segundo)";
  if (entropyBits < 36) {
    strength = "VERY_WEAK";
    crackTime = "Menos de 1 segundo";
    recommendations.push("Aumente o comprimento da senha para pelo menos 14 caracteres.");
  } else if (entropyBits < 56) {
    strength = "WEAK";
    crackTime = "Alguns minutos / horas em GPU cluster (RTX 4090)";
    recommendations.push("Adicione caracteres especiais, n\xFAmeros e letras mai\xFAsculas.");
  } else if (entropyBits < 72) {
    strength = "FAIR";
    crackTime = "Alguns meses a anos";
    recommendations.push("Considere utilizar uma frase-senha (passphrase) de 4+ palavras aleat\xF3rias.");
  } else if (entropyBits < 96) {
    strength = "STRONG";
    crackTime = "Centenas de anos (Resistente a ataques de for\xE7a bruta)";
  } else {
    strength = "VERY_STRONG";
    crackTime = "Milh\xF5es de anos (Seguran\xE7a criptogr\xE1fica de n\xEDvel militar)";
  }
  return {
    entropyBits,
    charsetSize: charset,
    length: len,
    strengthCategory: strength,
    estimatedCrackTimeGpuCluster: crackTime,
    recommendations
  };
}

// src/lib/security/local-secret-scanner.ts
import fs3 from "node:fs";
import path3 from "node:path";

// src/lib/security/custom-rule-loader.ts
import fs2 from "node:fs";
import path2 from "node:path";
function compileCustomRules(definitions) {
  const compiled = [];
  for (const def of definitions) {
    if (!def.id || !def.pattern || !def.description) continue;
    try {
      const regex = new RegExp(def.pattern, def.flags || "");
      compiled.push({
        id: def.id,
        category: def.category || "API_KEY",
        description: def.description,
        regex,
        severity: def.severity || "HIGH"
      });
    } catch (err) {
      console.warn(`[RULES] Aviso: Padr\xE3o regex inv\xE1lido na regra customizada '${def.id}': ${err.message}`);
    }
  }
  return compiled;
}
function loadCustomSecurityRules(targetDir = process.cwd()) {
  const rulesJsonPath = path2.resolve(targetDir, "obsidiansec.rules.json");
  const configJsonPath = path2.resolve(targetDir, "obsidiansec.config.json");
  try {
    if (fs2.existsSync(rulesJsonPath)) {
      const raw = fs2.readFileSync(rulesJsonPath, "utf-8");
      const parsed = JSON.parse(raw);
      const list = Array.isArray(parsed) ? parsed : parsed.rules || [];
      return compileCustomRules(list);
    }
  } catch (err) {
    console.warn(`[RULES] Aviso: Falha ao ler ${rulesJsonPath}: ${err.message}`);
  }
  try {
    if (fs2.existsSync(configJsonPath)) {
      const raw = fs2.readFileSync(configJsonPath, "utf-8");
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed.customRules)) {
        return compileCustomRules(parsed.customRules);
      }
    }
  } catch {
  }
  return [];
}
function mergeSecretPatterns(basePatterns, customPatterns) {
  const customIds = new Set(customPatterns.map((p) => p.id));
  const filteredBase = basePatterns.filter((p) => !customIds.has(p.id));
  return [...filteredBase, ...customPatterns];
}

// src/lib/security/local-secret-scanner.ts
var SECRET_PATTERNS = [
  // ═══════════════════════════════════════════════════════════════
  // CLOUD PROVIDERS (AWS, GCP, Azure)
  // ═══════════════════════════════════════════════════════════════
  {
    id: "aws-access-key",
    category: "API_KEY",
    description: "AWS Access Key ID",
    regex: /\b(AKIA[0-9A-Z]{16})\b/,
    severity: "CRITICAL"
  },
  {
    id: "aws-secret-key",
    category: "API_KEY",
    description: "AWS Secret Access Key",
    regex: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|secret_access_key)\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/,
    severity: "CRITICAL"
  },
  {
    id: "google-api-key",
    category: "API_KEY",
    description: "Google Cloud / Firebase API Key (AIza...)",
    regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/,
    severity: "HIGH"
  },
  {
    id: "gcp-service-account",
    category: "API_KEY",
    description: "GCP Service Account Private Key ID",
    regex: /"private_key_id"\s*:\s*"([a-f0-9]{40})"/,
    severity: "CRITICAL"
  },
  {
    id: "azure-storage-key",
    category: "API_KEY",
    description: "Azure Storage Account Key (Base64 88 chars)",
    regex: /(?:AccountKey|AZURE_STORAGE_KEY|azure_storage_key)\s*[=:]\s*['"]?([A-Za-z0-9+/]{86}==)['"]?/,
    severity: "CRITICAL"
  },
  {
    id: "azure-client-secret",
    category: "API_KEY",
    description: "Azure AD Client Secret",
    regex: /(?:AZURE_CLIENT_SECRET|client_secret)\s*[=:]\s*['"]([a-zA-Z0-9~._\-]{34,})['"]/,
    severity: "CRITICAL"
  },
  // ═══════════════════════════════════════════════════════════════
  // AI / ML PROVIDERS
  // ═══════════════════════════════════════════════════════════════
  {
    id: "openai-api-key",
    category: "API_KEY",
    description: "OpenAI API Key (sk-...)",
    regex: /\b(sk-[a-zA-Z0-9_-]{32,})\b/,
    severity: "CRITICAL"
  },
  // ═══════════════════════════════════════════════════════════════
  // PAYMENTS & COMMERCE
  // ═══════════════════════════════════════════════════════════════
  {
    id: "stripe-secret-key",
    category: "API_KEY",
    description: "Stripe Secret / Restricted Key (sk_live / rk_live)",
    regex: /\b((?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,})\b/,
    severity: "CRITICAL"
  },
  {
    id: "shopify-api-key",
    category: "API_KEY",
    description: "Shopify Admin API Token (shpat_)",
    regex: /\b(shpat_[a-fA-F0-9]{32})\b/,
    severity: "HIGH"
  },
  // ═══════════════════════════════════════════════════════════════
  // GIT PLATFORMS (GitHub, GitLab, Bitbucket)
  // ═══════════════════════════════════════════════════════════════
  {
    id: "github-pat",
    category: "API_KEY",
    description: "GitHub Personal Access Token (PAT)",
    regex: /\b(gh[pousr]_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{22,})\b/,
    severity: "CRITICAL"
  },
  {
    id: "gitlab-pat",
    category: "API_KEY",
    description: "GitLab Personal Access Token (glpat-)",
    regex: /\b(glpat-[0-9A-Za-z\-_]{20,})\b/,
    severity: "CRITICAL"
  },
  {
    id: "bitbucket-app-password",
    category: "API_KEY",
    description: "Bitbucket App Password (ATBB)",
    regex: /\b(ATBB[A-Za-z0-9]{32,})\b/,
    severity: "HIGH"
  },
  // ═══════════════════════════════════════════════════════════════
  // MESSAGING & CHAT (Slack, Discord, Telegram, Twitter)
  // ═══════════════════════════════════════════════════════════════
  {
    id: "slack-bot-token",
    category: "API_KEY",
    description: "Slack Bot / User / App Token (xoxb-, xoxp-, xoxa-)",
    regex: /\b(xox[bporsca]-[0-9a-zA-Z-]{10,})\b/,
    severity: "CRITICAL"
  },
  {
    id: "slack-webhook",
    category: "API_KEY",
    description: "Slack Webhook URL",
    regex: /https:\/\/hooks\.slack\.com\/services\/T[0-9A-Z]{8}\/B[0-9A-Z]{8}\/[0-9a-zA-Z]{24}/,
    severity: "HIGH"
  },
  {
    id: "discord-bot-token",
    category: "API_KEY",
    description: "Discord Bot Token",
    regex: /\b([MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27,})\b/,
    severity: "CRITICAL"
  },
  {
    id: "discord-webhook",
    category: "API_KEY",
    description: "Discord Webhook URL",
    regex: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]+/,
    severity: "HIGH"
  },
  {
    id: "telegram-bot-token",
    category: "API_KEY",
    description: "Telegram Bot Token",
    regex: /\b(\d{8,10}:[A-Za-z0-9_-]{35})\b/,
    severity: "HIGH"
  },
  {
    id: "twitter-bearer",
    category: "API_KEY",
    description: "Twitter / X API Bearer Token",
    regex: /\b(AAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{20,})\b/,
    severity: "HIGH"
  },
  {
    id: "facebook-access-token",
    category: "API_KEY",
    description: "Facebook / Meta Access Token",
    regex: /\b(EAA[A-Za-z0-9]{100,})\b/,
    severity: "HIGH"
  },
  // ═══════════════════════════════════════════════════════════════
  // EMAIL & COMMUNICATION (Twilio, SendGrid, Mailgun)
  // ═══════════════════════════════════════════════════════════════
  {
    id: "twilio-api-key",
    category: "API_KEY",
    description: "Twilio Account SID",
    regex: /\b(AC[0-9a-fA-F]{32})\b/,
    severity: "CRITICAL"
  },
  {
    id: "sendgrid-api-key",
    category: "API_KEY",
    description: "SendGrid API Key (SG.)",
    regex: /\b(SG\.[0-9A-Za-z\-_]{22,}\.[0-9A-Za-z\-_]{22,})\b/,
    severity: "HIGH"
  },
  {
    id: "mailgun-api-key",
    category: "API_KEY",
    description: "Mailgun API Key (key-)",
    regex: /\b(key-[0-9a-zA-Z]{32})\b/,
    severity: "HIGH"
  },
  // ═══════════════════════════════════════════════════════════════
  // HOSTING & DEVOPS (Heroku, DigitalOcean, Vercel, Netlify, Docker)
  // ═══════════════════════════════════════════════════════════════
  {
    id: "heroku-api-key",
    category: "API_KEY",
    description: "Heroku API Key (UUID)",
    regex: /(?:HEROKU_API_KEY|heroku_api_key)\s*[=:]\s*['"]?([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['"]?/,
    severity: "HIGH"
  },
  {
    id: "digitalocean-pat",
    category: "API_KEY",
    description: "DigitalOcean Personal Access Token",
    regex: /\b(dop_v1_[a-f0-9]{64})\b/,
    severity: "CRITICAL"
  },
  {
    id: "vercel-token",
    category: "API_KEY",
    description: "Vercel Deployment Token",
    regex: /(?:VERCEL_TOKEN|vercel_token)\s*[=:]\s*['"]?([A-Za-z0-9]{24,})['"]?/,
    severity: "HIGH"
  },
  {
    id: "netlify-token",
    category: "API_KEY",
    description: "Netlify Access Token",
    regex: /(?:NETLIFY_AUTH_TOKEN|netlify_token)\s*[=:]\s*['"]?([a-zA-Z0-9_-]{40,})['"]?/,
    severity: "HIGH"
  },
  {
    id: "docker-hub-token",
    category: "API_KEY",
    description: "Docker Hub Access Token (dckr_pat_)",
    regex: /\b(dckr_pat_[A-Za-z0-9_-]{24,})\b/,
    severity: "HIGH"
  },
  // ═══════════════════════════════════════════════════════════════
  // PACKAGE REGISTRIES (NPM, PyPI, NuGet)
  // ═══════════════════════════════════════════════════════════════
  {
    id: "npm-auth-token",
    category: "API_KEY",
    description: "NPM Auth Token",
    regex: /\/\/registry\.npmjs\.org\/:_authToken=(?!\$\{)([^\s'"]+)/,
    severity: "CRITICAL"
  },
  {
    id: "pypi-api-token",
    category: "API_KEY",
    description: "PyPI API Token (pypi-)",
    regex: /\b(pypi-[A-Za-z0-9_]{16,})\b/,
    severity: "HIGH"
  },
  {
    id: "nuget-api-key",
    category: "API_KEY",
    description: "NuGet API Key (oy2)",
    regex: /\b(oy2[a-z0-9]{43})\b/,
    severity: "HIGH"
  },
  // ═══════════════════════════════════════════════════════════════
  // DATABASES & INFRASTRUCTURE (Supabase, PlanetScale, Cloudflare, Vault)
  // ═══════════════════════════════════════════════════════════════
  {
    id: "supabase-key",
    category: "API_KEY",
    description: "Supabase Service Role Key (JWT)",
    regex: /(?:SUPABASE_SERVICE_ROLE_KEY|supabase_key)\s*[=:]\s*['"]?(eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]{20,})['"]?/,
    severity: "CRITICAL"
  },
  {
    id: "cloudflare-api-token",
    category: "API_KEY",
    description: "Cloudflare API Token",
    regex: /(?:CF_API_TOKEN|CLOUDFLARE_API_TOKEN|cloudflare_api_token)\s*[=:]\s*['"]?([A-Za-z0-9_-]{40})['"]?/,
    severity: "CRITICAL"
  },
  {
    id: "datadog-api-key",
    category: "API_KEY",
    description: "Datadog API Key",
    regex: /(?:DD_API_KEY|DATADOG_API_KEY|datadog_api_key)\s*[=:]\s*['"]?([a-f0-9]{32})['"]?/,
    severity: "HIGH"
  },
  {
    id: "hashicorp-vault-token",
    category: "API_KEY",
    description: "HashiCorp Vault Token (hvs.)",
    regex: /\b(hvs\.[A-Za-z0-9_-]{24,})\b/,
    severity: "CRITICAL"
  },
  {
    id: "linear-api-key",
    category: "API_KEY",
    description: "Linear API Key (lin_api_)",
    regex: /\b(lin_api_[A-Za-z0-9]{40})\b/,
    severity: "HIGH"
  },
  {
    id: "planetscale-password",
    category: "API_KEY",
    description: "PlanetScale Database Password (pscale_pw_)",
    regex: /\b(pscale_pw_[A-Za-z0-9_-]{32,})\b/,
    severity: "CRITICAL"
  },
  {
    id: "sentry-dsn",
    category: "API_KEY",
    description: "Sentry DSN (contains auth key)",
    regex: /https:\/\/[a-f0-9]{32}@[a-z0-9.]+\.ingest\.sentry\.io\/\d+/,
    severity: "MEDIUM"
  },
  // ═══════════════════════════════════════════════════════════════
  // PRIVATE KEYS & CERTIFICATES
  // ═══════════════════════════════════════════════════════════════
  {
    id: "ssh-private-key",
    category: "PRIVATE_KEY",
    description: "SSH / RSA / OpenSSL Private Key",
    regex: /-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----/,
    severity: "CRITICAL"
  },
  {
    id: "pkcs8-private-key",
    category: "PRIVATE_KEY",
    description: "PKCS#8 Encrypted Private Key",
    regex: /-----BEGIN ENCRYPTED PRIVATE KEY-----/,
    severity: "CRITICAL"
  },
  {
    id: "pgp-private-key",
    category: "PRIVATE_KEY",
    description: "PGP Private Key Block",
    regex: /-----BEGIN PGP PRIVATE KEY BLOCK-----/,
    severity: "CRITICAL"
  },
  // ═══════════════════════════════════════════════════════════════
  // CREDENTIALS & CONNECTIONS
  // ═══════════════════════════════════════════════════════════════
  {
    id: "db-connection-string",
    category: "CREDENTIAL",
    description: "Database Connection String with Password",
    regex: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[a-zA-Z0-9_-]+:[^@\s]+@[a-zA-Z0-9.-]+/,
    severity: "HIGH"
  },
  {
    id: "password-assignment",
    category: "CREDENTIAL",
    description: "Hardcoded Password in Variable Assignment",
    regex: /(?:password|passwd|pwd|secret)\s*[=:]\s*['"][^'"]{4,}['"]/i,
    severity: "HIGH"
  },
  {
    id: "jwt-hardcoded",
    category: "CREDENTIAL",
    description: "Hardcoded JWT Secret in Code",
    regex: /(?:jwt[_-]?secret|JWT_SECRET)\s*[=:]\s*['"][^'"]{8,}['"]/i,
    severity: "HIGH"
  },
  // ═══════════════════════════════════════════════════════════════
  // DANGEROUS CODE PATTERNS
  // ═══════════════════════════════════════════════════════════════
  {
    id: "dangerous-eval",
    category: "DANGEROUS_CODE",
    description: "Dynamic Code Execution (eval)",
    regex: /\beval\s*\([^\)]+\)/,
    severity: "MEDIUM"
  }
];
var SENSITIVE_FILENAMES = [
  ".env",
  ".env.local",
  ".env.production",
  ".env.staging",
  ".env.development",
  "id_rsa",
  "id_ed25519",
  "id_ecdsa",
  "credentials.json",
  "serviceAccountKey.json",
  ".npmrc",
  ".pypirc",
  ".htpasswd",
  "wp-config.php",
  "application.yml",
  "secrets.yml",
  "vault.json",
  "docker-compose.override.yml"
];
var IGNORED_DIRS = /* @__PURE__ */ new Set([
  "node_modules",
  ".git",
  ".next",
  "dist",
  "build",
  "bin",
  "coverage",
  ".turbo",
  ".cache",
  ".vercel",
  ".chimeraguard",
  ".obsidiansec",
  ".obsidiansec_test_cache"
]);
var IGNORED_EXTENSIONS = /* @__PURE__ */ new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".mp4",
  ".mp3",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".map",
  ".lock"
]);
function redactSecret(match) {
  if (match.length <= 8) return "********";
  return match.slice(0, 4) + "..." + match.slice(-4);
}
function scanDirectoryForSecrets(targetDir, maxFiles = 1e3, options) {
  const startTime = Date.now();
  const findings = [];
  let filesCount = 0;
  const custom = options?.customPatterns || loadCustomSecurityRules(targetDir);
  const activePatterns = custom.length > 0 ? mergeSecretPatterns(SECRET_PATTERNS, custom) : SECRET_PATTERNS;
  function walk(currentDir, depth = 0) {
    if (depth > 6 || filesCount >= maxFiles) return;
    let entries = [];
    try {
      entries = fs3.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const fullPath = path3.join(currentDir, entry.name);
      const relPath = path3.relative(targetDir, fullPath).replace(/\\/g, "/");
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name) && !entry.name.startsWith(".gemini")) {
          walk(fullPath, depth + 1);
        }
      } else if (entry.isFile()) {
        const ext = path3.extname(entry.name).toLowerCase();
        if (IGNORED_EXTENSIONS.has(ext)) continue;
        filesCount++;
        const lowerEntryName = entry.name.toLowerCase();
        if (SENSITIVE_FILENAMES.some((sf) => sf.toLowerCase() === lowerEntryName)) {
          findings.push({
            ruleId: "sensitive-file-exposed",
            category: "SENSITIVE_FILE",
            description: `Sensitive credentials or environment file exposed: ${entry.name}`,
            filePath: relPath,
            lineNumber: 1,
            snippet: `Sensitive file detected on disk: ${entry.name}`,
            severity: entry.name.includes(".env") ? "HIGH" : "CRITICAL"
          });
        }
        try {
          const stat = fs3.statSync(fullPath);
          if (stat.size > 1024 * 500) continue;
          const content = fs3.readFileSync(fullPath, "utf-8");
          const lines = content.split(/\r?\n/);
          const isMarkdown = ext === ".md";
          for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (/^\s*(?:regex|pattern)\s*:\s*\//.test(line)) continue;
            for (const pattern of activePatterns) {
              if (isMarkdown && (pattern.id === "password-assignment" || pattern.id === "jwt-hardcoded" || pattern.id === "dangerous-eval")) {
                continue;
              }
              const match = line.match(pattern.regex);
              if (match) {
                const rawMatch = match[1] || match[0];
                const cleanSnippet = line.replace(rawMatch, redactSecret(rawMatch)).trim();
                findings.push({
                  ruleId: pattern.id,
                  category: pattern.category,
                  description: pattern.description,
                  filePath: relPath,
                  lineNumber: i + 1,
                  snippet: cleanSnippet.slice(0, 140),
                  severity: pattern.severity
                });
              }
            }
          }
        } catch {
        }
      }
    }
  }
  walk(targetDir, 0);
  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const mediumCount = findings.filter((f) => f.severity === "MEDIUM").length;
  return {
    directory: targetDir,
    totalFilesScanned: filesCount,
    findings,
    criticalCount,
    highCount,
    mediumCount,
    isClean: findings.length === 0,
    scanDurationMs: Date.now() - startTime
  };
}

// src/lib/security/jwt-token-analyzer.ts
function base64UrlDecode(str) {
  let base64 = str.replace(/-/g, "+").replace(/_/g, "/");
  while (base64.length % 4) {
    base64 += "=";
  }
  return Buffer.from(base64, "base64").toString("utf-8");
}
function auditJwtToken(tokenStr) {
  const clean = tokenStr.trim();
  const parts = clean.split(".");
  if (parts.length !== 3) {
    return {
      rawToken: clean,
      isValidStructure: false,
      header: {},
      payload: {},
      signaturePresent: false,
      algorithm: "UNKNOWN",
      isExpired: false,
      hasExpiration: false,
      issues: [{ severity: "CRITICAL", message: "Formato de token JWT inv\xE1lido. Deve conter 3 partes separadas por ponto (Header.Payload.Signature)." }],
      securityScore: 0,
      status: "CRITICAL"
    };
  }
  const [headerPart, payloadPart, signaturePart] = parts;
  let header = {};
  let payload = {};
  try {
    header = JSON.parse(base64UrlDecode(headerPart));
  } catch {
    return {
      rawToken: clean,
      isValidStructure: false,
      header: {},
      payload: {},
      signaturePresent: !!signaturePart,
      algorithm: "UNKNOWN",
      isExpired: false,
      hasExpiration: false,
      issues: [{ severity: "CRITICAL", message: "Falha ao decodificar o cabe\xE7alho Base64URL do JWT." }],
      securityScore: 0,
      status: "CRITICAL"
    };
  }
  try {
    payload = JSON.parse(base64UrlDecode(payloadPart));
  } catch {
    return {
      rawToken: clean,
      isValidStructure: false,
      header,
      payload: {},
      signaturePresent: !!signaturePart,
      algorithm: header.alg || "UNKNOWN",
      isExpired: false,
      hasExpiration: false,
      issues: [{ severity: "CRITICAL", message: "Falha ao decodificar o payload Base64URL do JWT." }],
      securityScore: 0,
      status: "CRITICAL"
    };
  }
  const issues = [];
  const algorithm = String(header.alg || "none").toUpperCase();
  const signaturePresent = signaturePart.length > 0;
  if (algorithm === "NONE" || !signaturePresent) {
    issues.push({
      severity: "CRITICAL",
      message: "Vulnerabilidade Cr\xEDtica 'alg: none': Token sem assinatura criptogr\xE1fica, permitindo forja irrestrita de identidade."
    });
  }
  if (algorithm === "HS256") {
    issues.push({
      severity: "LOW",
      message: "Algoritmo sim\xE9trico HS256: Requer segredo com no m\xEDnimo 256 bits de entropia. Prefira algoritmos assim\xE9tricos (RS256/ES256/EdDSA)."
    });
  }
  const nowInSeconds = Math.floor(Date.now() / 1e3);
  let isExpired = false;
  let expiresInSeconds;
  const hasExpiration = typeof payload.exp === "number";
  if (!hasExpiration) {
    issues.push({
      severity: "HIGH",
      message: "Aus\xEAncia do claim 'exp' (Token Infinito): Tokens sem expira\xE7\xE3o permanecem v\xE1lidos permanentemente se vazados."
    });
  } else {
    expiresInSeconds = payload.exp - nowInSeconds;
    if (expiresInSeconds <= 0) {
      isExpired = true;
      issues.push({
        severity: "MEDIUM",
        message: `Token expirado h\xE1 ${Math.abs(expiresInSeconds)} segundos.`
      });
    }
  }
  const sensitiveKeys = ["password", "senha", "credit_card", "secret", "cvv", "cpf", "ssn"];
  for (const k of Object.keys(payload)) {
    if (sensitiveKeys.some((s) => k.toLowerCase().includes(s))) {
      issues.push({
        severity: "HIGH",
        message: `Vazamento de PII/Segredo no payload: O claim '${k}' est\xE1 exposto em texto claro (JWT n\xE3o \xE9 criptografado, apenas assinado).`
      });
    }
  }
  let score = 100;
  for (const iss of issues) {
    if (iss.severity === "CRITICAL") score -= 60;
    else if (iss.severity === "HIGH") score -= 25;
    else if (iss.severity === "MEDIUM") score -= 15;
    else if (iss.severity === "LOW") score -= 5;
  }
  score = Math.max(0, score);
  let status = "CRITICAL";
  if (score >= 80) status = "SECURE";
  else if (score >= 50) status = "WARNING";
  return {
    rawToken: clean,
    isValidStructure: true,
    header,
    payload,
    signaturePresent,
    algorithm,
    isExpired,
    expiresInSeconds,
    hasExpiration,
    issues,
    securityScore: score,
    status
  };
}

// src/lib/security/subdomain-recon-analyzer.ts
async function discoverSubdomains(domainInput) {
  const startTime = Date.now();
  const cleanDomain = domainInput.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0].trim().toLowerCase();
  if (!cleanDomain) {
    return {
      domain: "",
      totalFound: 0,
      subdomains: [],
      durationMs: 0,
      source: "crt.sh",
      status: "ERROR",
      error: "Dom\xEDnio inv\xE1lido fornecido."
    };
  }
  const url = `https://crt.sh/?q=%.${encodeURIComponent(cleanDomain)}&output=json`;
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6e3);
    const res = await fetch(url, {
      signal: controller.signal,
      headers: {
        "User-Agent": "ObsidianSec-PassiveRecon/1.1 (+https://obsidiansec.dev)",
        Accept: "application/json"
      }
    });
    clearTimeout(timeout);
    if (!res.ok) {
      return {
        domain: cleanDomain,
        totalFound: 0,
        subdomains: [],
        durationMs: Date.now() - startTime,
        source: "crt.sh",
        status: "ERROR",
        error: `Servi\xE7o de Certificate Transparency retornou HTTP ${res.status}.`
      };
    }
    const data = await res.json();
    if (!Array.isArray(data)) {
      return {
        domain: cleanDomain,
        totalFound: 0,
        subdomains: [],
        durationMs: Date.now() - startTime,
        source: "crt.sh",
        status: "EMPTY"
      };
    }
    const uniqueSubs = /* @__PURE__ */ new Set();
    for (const entry of data) {
      const nameValue = String(entry.name_value || "");
      const lines = nameValue.split("\n");
      for (const line of lines) {
        const sub = line.trim().toLowerCase();
        if (sub && sub.endsWith(cleanDomain) && !sub.includes("@")) {
          const normalized = sub.startsWith("*.") ? sub.slice(2) : sub;
          if (normalized) uniqueSubs.add(normalized);
        }
      }
    }
    const sortedSubs = Array.from(uniqueSubs).sort((a, b) => a.localeCompare(b));
    return {
      domain: cleanDomain,
      totalFound: sortedSubs.length,
      subdomains: sortedSubs,
      durationMs: Date.now() - startTime,
      source: "Certificate Transparency Logs (crt.sh)",
      status: sortedSubs.length > 0 ? "SUCCESS" : "EMPTY"
    };
  } catch (err) {
    return {
      domain: cleanDomain,
      totalFound: 0,
      subdomains: [],
      durationMs: Date.now() - startTime,
      source: "crt.sh",
      status: "ERROR",
      error: err.message?.includes("abort") ? "Tempo limite esgotado ao consultar logs p\xFAblicos de certificados." : `Erro na consulta de subdom\xEDnios: ${err.message || "Falha de rede"}`
    };
  }
}

// src/lib/security/waf-detector-analyzer.ts
var WAF_SIGNATURES = [
  {
    id: "cloudflare",
    name: "Cloudflare Web Application Firewall",
    vendor: "Cloudflare, Inc.",
    headerMatches: [
      { name: "server", valuePattern: /cloudflare/i },
      { name: "cf-ray" },
      { name: "cf-cache-status" }
    ],
    cookieMatches: [/_cfuvid/i, /cf_clearance/i, /__cfduid/i],
    bodyMatches: [/Attention Required! \| Cloudflare/i, /CLOUDFLARE_ERROR_500S_BOX/i, /Cloudflare Ray ID/i]
  },
  {
    id: "aws-waf",
    name: "AWS WAF / Amazon CloudFront Shield",
    vendor: "Amazon Web Services (AWS)",
    headerMatches: [
      { name: "x-amzn-requestid" },
      { name: "x-amz-cf-id" },
      { name: "x-amzn-errortype", valuePattern: /waf/i }
    ],
    cookieMatches: [/aws-waf-token/i, /AWSALB/i, /AWSALBCORS/i],
    bodyMatches: [/Request blocked by AWS WAF/i, /<title>AWS WAF/i, /The request could not be satisfied/i]
  },
  {
    id: "modsecurity",
    name: "ModSecurity (Trustwave / OWASP Core Rule Set)",
    vendor: "OWASP / Trustwave",
    headerMatches: [
      { name: "server", valuePattern: /mod_security|modsecurity/i },
      { name: "x-mod-security" }
    ],
    bodyMatches: [/This error was generated by Mod_Security/i, /OWASP_CRS/i, /blocked by ModSecurity/i],
    statusCodes: [403, 406, 501]
  },
  {
    id: "imperva",
    name: "Imperva Incapsula WAF",
    vendor: "Imperva, Inc.",
    headerMatches: [
      { name: "x-cdn", valuePattern: /incapsula|imperva/i },
      { name: "x-iinfo" }
    ],
    cookieMatches: [/incap_ses_/i, /visid_incap_/i, /nlbi_/i, /___utmvc/i],
    bodyMatches: [/Request unsuccessful\. Incapsula incident ID/i, /_Incapsula_Resource/i]
  },
  {
    id: "akamai",
    name: "Akamai Kona Site Defender / App Protector",
    vendor: "Akamai Technologies",
    headerMatches: [
      { name: "server", valuePattern: /AkamaiGHost|Ghost/i },
      { name: "x-akamai-transformed" },
      { name: "x-akamai-request-id" }
    ],
    cookieMatches: [/ak_bmsc/i, /bm_sz/i, /bm_sv/i],
    bodyMatches: [/Access Denied - Akamai/i, /Reference&#32;&#35;/i, /AkamaiGHost/i]
  },
  {
    id: "azure-waf",
    name: "Microsoft Azure Front Door / Application Gateway WAF",
    vendor: "Microsoft Corporation",
    headerMatches: [
      { name: "x-azure-ref" },
      { name: "x-azure-fdid" },
      { name: "server", valuePattern: /Microsoft-Azure-Application-Gateway/i }
    ],
    cookieMatches: [/ApplicationGatewayAffinity/i],
    bodyMatches: [/Azure Front Door/i, /The request is blocked\. Azure Front Door/i]
  },
  {
    id: "sucuri",
    name: "Sucuri CloudProxy WAF",
    vendor: "Sucuri (GoDaddy)",
    headerMatches: [
      { name: "server", valuePattern: /sucuri/i },
      { name: "x-sucuri-id" },
      { name: "x-sucuri-cache" }
    ],
    cookieMatches: [/sucuri_cloudproxy/i],
    bodyMatches: [/Access Denied - Sucuri Website Firewall/i, /Questions\? cloudproxy@sucuri\.net/i]
  },
  {
    id: "f5-bigip",
    name: "F5 BIG-IP Application Security Manager (ASM)",
    vendor: "F5 Networks",
    headerMatches: [
      { name: "server", valuePattern: /BigIP|BIG-IP/i },
      { name: "x-cnection" }
    ],
    cookieMatches: [/BIGipServer/i, /TS[a-zA-Z0-9]{6,}/i],
    bodyMatches: [/The requested URL was rejected\. Please consult with your administrator/i]
  },
  {
    id: "fastly",
    name: "Fastly CDN & Edge Cloud WAF",
    vendor: "Fastly, Inc.",
    headerMatches: [
      { name: "x-fastly-request-id" },
      { name: "server", valuePattern: /Fastly/i },
      { name: "x-served-by", valuePattern: /cache-/i }
    ],
    bodyMatches: [/Fastly error: unknown domain/i]
  },
  {
    id: "barracuda",
    name: "Barracuda Web Application Firewall",
    vendor: "Barracuda Networks",
    headerMatches: [
      { name: "server", valuePattern: /Barracuda/i }
    ],
    cookieMatches: [/barra_counter_session/i],
    bodyMatches: [/Barracuda Web Application Firewall/i]
  },
  {
    id: "fortinet-fortiweb",
    name: "Fortinet FortiWeb WAF",
    vendor: "Fortinet",
    headerMatches: [
      { name: "server", valuePattern: /FortiWeb/i }
    ],
    cookieMatches: [/FORTIWAFSID/i, /cookiesession1/i],
    bodyMatches: [/FortiWeb Web Application Firewall/i, /fgd_icon/i]
  },
  {
    id: "citrix-netscaler",
    name: "Citrix NetScaler AppFirewall",
    vendor: "Citrix / Cloud Software Group",
    headerMatches: [
      { name: "via", valuePattern: /NS-CACHE/i },
      { name: "x-nsprotect" },
      { name: "server", valuePattern: /NetScaler/i }
    ],
    cookieMatches: [/ns_af/i, /citrix_ns_id/i, /NSC_/i],
    bodyMatches: [/NS Transaction/i]
  },
  {
    id: "radware",
    name: "Radware AppWall / DefensePro",
    vendor: "Radware",
    headerMatches: [
      { name: "x-sl-compstate" },
      { name: "server", valuePattern: /Radware/i }
    ],
    bodyMatches: [/Radware Unauthorized Activity/i, /Your transaction ID/i]
  },
  {
    id: "denyall",
    name: "DenyAll Web Application Firewall",
    vendor: "Rohde & Schwarz",
    headerMatches: [
      { name: "server", valuePattern: /DenyAll/i }
    ],
    cookieMatches: [/sessioncookie/i],
    bodyMatches: [/Condition Intercepted/i]
  },
  {
    id: "stackpath",
    name: "StackPath Edge WAF",
    vendor: "StackPath",
    headerMatches: [
      { name: "x-sp-waf" },
      { name: "server", valuePattern: /StackPath/i },
      { name: "x-sp-url" }
    ],
    bodyMatches: [/StackPath Firewall/i, /You performed an action that triggered this service/i]
  },
  {
    id: "wallarm",
    name: "Wallarm Cloud WAF / WAAP",
    vendor: "Wallarm Inc.",
    headerMatches: [
      { name: "server", valuePattern: /wallarm/i },
      { name: "x-wallarm-waf-check" }
    ],
    bodyMatches: [/Wallarm blocked/i]
  },
  {
    id: "wordfence",
    name: "Wordfence WordPress Firewall",
    vendor: "Defiant Inc.",
    bodyMatches: [/Generated by Wordfence/i, /Your access to this site has been limited by the site owner/i, /wfwaf-/i]
  },
  {
    id: "sonicwall",
    name: "SonicWall Web Application Firewall",
    vendor: "SonicWall",
    headerMatches: [
      { name: "server", valuePattern: /SonicWALL/i }
    ],
    bodyMatches: [/This request is blocked by the SonicWall/i, /Web Site Blocked/i, /nsa_banner/i]
  },
  {
    id: "paloalto-prisma",
    name: "Palo Alto Prisma Cloud WAAS",
    vendor: "Palo Alto Networks",
    headerMatches: [
      { name: "server", valuePattern: /PanW/i },
      { name: "x-pan-vss" }
    ],
    bodyMatches: [/Access has been blocked by Prisma/i]
  },
  {
    id: "vercel-edge",
    name: "Vercel Edge Firewall",
    vendor: "Vercel",
    headerMatches: [
      { name: "server", valuePattern: /Vercel/i },
      { name: "x-vercel-id" },
      { name: "x-vercel-cache" }
    ]
  },
  {
    id: "reblaze",
    name: "Reblaze Cloud WAF",
    vendor: "Reblaze Technologies",
    headerMatches: [
      { name: "server", valuePattern: /Reblaze/i },
      { name: "rbzid" }
    ],
    cookieMatches: [/rbzid/i, /rbzsessionid/i],
    bodyMatches: [/Access Denied \(Reblaze\)/i]
  },
  {
    id: "alibaba-waf",
    name: "Alibaba Cloud WAF (Tengine)",
    vendor: "Alibaba Cloud",
    headerMatches: [
      { name: "server", valuePattern: /Tengine/i },
      { name: "eagleid" }
    ],
    cookieMatches: [/aliyungf_tc/i],
    bodyMatches: [/errors\.aliyun\.com/i, /Aliyun Web Application Firewall/i]
  }
];
async function detectWaf(targetUrl) {
  const startTime = Date.now();
  let url = targetUrl.trim();
  if (!url.startsWith("http://") && !url.startsWith("https://")) {
    url = `https://${url}`;
  }
  const indicators = [];
  let detectedWaf = null;
  let phase = "NONE";
  let confidence = "NONE";
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4e3);
    const baselineRes = await fetch(url, {
      method: "GET",
      signal: controller.signal,
      redirect: "follow",
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ChimeraGuard/1.2",
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
      }
    });
    clearTimeout(timeout);
    const headers = baselineRes.headers;
    const rawSetCookies = [];
    if (typeof headers.getSetCookie === "function") {
      rawSetCookies.push(...headers.getSetCookie());
    } else {
      const sc = headers.get("set-cookie");
      if (sc) rawSetCookies.push(sc);
    }
    const cookieStr = rawSetCookies.join("; ");
    for (const waf of WAF_SIGNATURES) {
      if (waf.headerMatches) {
        for (const hm of waf.headerMatches) {
          const val = headers.get(hm.name);
          if (val !== null) {
            if (!hm.valuePattern || hm.valuePattern.test(val)) {
              indicators.push(`Cabe\xE7alho identificador: '${hm.name}: ${val.slice(0, 50)}'`);
              detectedWaf = waf;
              confidence = "HIGH";
              phase = "PASSIVE";
            }
          }
        }
      }
      if (waf.cookieMatches) {
        for (const cm of waf.cookieMatches) {
          if (cm.test(cookieStr)) {
            indicators.push(`Cookie exclusivo de WAF: padr\xE3o '${cm.source}'`);
            detectedWaf = waf;
            confidence = "HIGH";
            phase = "PASSIVE";
          }
        }
      }
    }
  } catch (err) {
    indicators.push(`Aviso na inspe\xE7\xE3o passiva: ${err.message}`);
  }
  if (!detectedWaf) {
    try {
      const parsed = new URL(url);
      parsed.searchParams.set("chimera_waf_probe", "<script>alert('chimeraguard_probe')</script>");
      const probeController = new AbortController();
      const probeTimeout = setTimeout(() => probeController.abort(), 4e3);
      const probeRes = await fetch(parsed.toString(), {
        method: "GET",
        signal: probeController.signal,
        headers: {
          "User-Agent": "ChimeraGuard-WAF-Probe/1.2 (+https://chimera-guard.vercel.app)"
        }
      });
      clearTimeout(probeTimeout);
      const status = probeRes.status;
      const body = await probeRes.text();
      const headers = probeRes.headers;
      if (status === 403 || status === 406 || status === 429 || status === 501) {
        for (const waf of WAF_SIGNATURES) {
          if (waf.bodyMatches) {
            for (const bm of waf.bodyMatches) {
              if (bm.test(body)) {
                indicators.push(`Padr\xE3o de bloqueio de WAF detectado no corpo da resposta: '${bm.source}'`);
                detectedWaf = waf;
                confidence = "HIGH";
                phase = "ACTIVE_PROBE";
                break;
              }
            }
          }
        }
        if (!detectedWaf) {
          detectedWaf = {
            id: "generic-waf",
            name: "Firewall / WAF Gen\xE9rico (Bloqueio Detectado)",
            vendor: "Desconhecido / Provedor Customizado"
          };
          indicators.push(`A requisi\xE7\xE3o de teste retornou HTTP ${status} (Bloqueio de ataque sint\xE9tico).`);
          confidence = "MEDIUM";
          phase = "ACTIVE_PROBE";
        }
      }
    } catch {
    }
  }
  const isDetected = detectedWaf !== null;
  const wafName = detectedWaf ? detectedWaf.name : "Nenhum WAF Detectado (Exposi\xE7\xE3o Direta ao Servidor)";
  const vendor = detectedWaf ? detectedWaf.vendor : "Servidor Web Convencional";
  let recommendation = "WAF ativo e monitorando requisi\xE7\xF5es de borda.";
  if (!isDetected) {
    recommendation = "Recomendado colocar a aplica\xE7\xE3o atr\xE1s de um WAF (ex: Cloudflare WAF, AWS WAF ou ModSecurity) para mitigar ataques automatizados de inje\xE7\xE3o SQL, XSS e botnets.";
  }
  return {
    targetUrl: url,
    detected: isDetected,
    wafName,
    vendor,
    confidence,
    detectionPhase: phase,
    indicators,
    recommendation,
    durationMs: Date.now() - startTime
  };
}

// src/lib/security/tcp-port-scanner.ts
import net from "node:net";
var CRITICAL_PORTS = [
  // ═══════════════════════════════════════════════════════════════
  // REMOTE ACCESS
  // ═══════════════════════════════════════════════════════════════
  { port: 21, service: "FTP (File Transfer Protocol)", category: "REMOTE_ACCESS", riskLevel: "HIGH", exposureRisk: "Credenciais e arquivos transmitidos em texto claro sem criptografia.", mitigation: "Desativar FTP e utilizar SFTP (porta 22) ou FTPS com TLS." },
  { port: 22, service: "SSH (Secure Shell)", category: "REMOTE_ACCESS", riskLevel: "MEDIUM", exposureRisk: "Alvo cont\xEDnuo de botnets de for\xE7a bruta e varreduras automatizadas.", mitigation: "Desabilitar autentica\xE7\xE3o por senha e restringir a IPs confi\xE1veis ou VPN." },
  { port: 135, service: "MS-RPC / DCOM (Windows)", category: "REMOTE_ACCESS", riskLevel: "HIGH", exposureRisk: "Vetor de ataques WMI e DCOM para movimenta\xE7\xE3o lateral em redes Windows.", mitigation: "Bloquear na borda de rede e restringir a dom\xEDnios AD internos." },
  { port: 139, service: "NetBIOS Session Service", category: "REMOTE_ACCESS", riskLevel: "CRITICAL", exposureRisk: "Enumera\xE7\xE3o de compartilhamentos, usu\xE1rios e vulnerabilidades EternalBlue (MS17-010).", mitigation: "Desativar NetBIOS over TCP/IP e bloquear portas 137-139 na borda." },
  { port: 389, service: "LDAP (Lightweight Directory Access)", category: "REMOTE_ACCESS", riskLevel: "CRITICAL", exposureRisk: "Enumera\xE7\xE3o de usu\xE1rios do Active Directory e ataques de credential stuffing.", mitigation: "Utilizar LDAPS (636) com TLS e restringir a rede interna." },
  { port: 445, service: "SMB/CIFS (Server Message Block)", category: "REMOTE_ACCESS", riskLevel: "CRITICAL", exposureRisk: "Vetor de ransomware WannaCry/NotPetya e movimenta\xE7\xE3o lateral.", mitigation: "Bloquear SMB na borda da internet e aplicar patches de seguran\xE7a." },
  { port: 636, service: "LDAPS (LDAP over TLS)", category: "REMOTE_ACCESS", riskLevel: "MEDIUM", exposureRisk: "Diret\xF3rio corporativo exposto, mesmo com TLS, permite enumera\xE7\xE3o.", mitigation: "Restringir a VPN ou rede corporativa interna." },
  { port: 2049, service: "NFS (Network File System)", category: "REMOTE_ACCESS", riskLevel: "CRITICAL", exposureRisk: "Montagem remota de volumes sem autentica\xE7\xE3o pode expor todo o filesystem.", mitigation: "Restringir exports do NFS a IPs espec\xEDficos com Kerberos." },
  { port: 3389, service: "RDP (Windows Remote Desktop)", category: "REMOTE_ACCESS", riskLevel: "CRITICAL", exposureRisk: "Vetor #1 de acesso inicial para grupos de ransomware corporativo.", mitigation: "Bloquear na borda da nuvem e utilizar VPN com MFA ou Azure Bastion." },
  { port: 5900, service: "VNC Remote Desktop", category: "REMOTE_ACCESS", riskLevel: "CRITICAL", exposureRisk: "Controle remoto total da m\xE1quina, frequentemente sem criptografia.", mitigation: "Desativar VNC ou tunear via SSH/VPN com senha forte." },
  // ═══════════════════════════════════════════════════════════════
  // LEGACY INSECURE
  // ═══════════════════════════════════════════════════════════════
  { port: 23, service: "Telnet (Terminal Remoto Legado)", category: "LEGACY_INSECURE", riskLevel: "CRITICAL", exposureRisk: "Protocolo inseguro sem criptografia. Vetor de botnets IoT (Mirai).", mitigation: "Desativar imediatamente o servi\xE7o Telnet e migrar para SSH." },
  { port: 25, service: "SMTP (Simple Mail Transfer Protocol)", category: "LEGACY_INSECURE", riskLevel: "HIGH", exposureRisk: "Open relay pode ser explorado para envio de spam e phishing em massa.", mitigation: "Restringir a redes internas ou utilizar servi\xE7o de email gerenciado (SES, SendGrid)." },
  { port: 110, service: "POP3 (Post Office Protocol)", category: "LEGACY_INSECURE", riskLevel: "HIGH", exposureRisk: "Protocolo legado que transmite credenciais em texto claro.", mitigation: "Migrar para POP3S (porta 995) ou IMAPS (porta 993)." },
  { port: 111, service: "RPCBind / SunRPC", category: "LEGACY_INSECURE", riskLevel: "CRITICAL", exposureRisk: "Enumera\xE7\xE3o de servi\xE7os NFS/NIS e execu\xE7\xE3o remota via RPC exploits.", mitigation: "Desativar RPCBind na borda e bloquear no firewall." },
  { port: 143, service: "IMAP (Internet Message Access)", category: "LEGACY_INSECURE", riskLevel: "HIGH", exposureRisk: "Credenciais de email transmitidas sem criptografia.", mitigation: "Migrar para IMAPS (porta 993) com TLS obrigat\xF3rio." },
  // ═══════════════════════════════════════════════════════════════
  // WEB
  // ═══════════════════════════════════════════════════════════════
  { port: 53, service: "DNS (Domain Name System)", category: "WEB", riskLevel: "MEDIUM", exposureRisk: "Servidor DNS exposto pode sofrer ataques de amplifica\xE7\xE3o DDoS e cache poisoning.", mitigation: "Restringir consultas recursivas e habilitar DNSSEC." },
  { port: 80, service: "HTTP (Web Server)", category: "WEB", riskLevel: "INFO", exposureRisk: "Porta web padr\xE3o (deve redirecionar para HTTPS).", mitigation: "Configurar redirecionamento 301 permanente para HTTPS com HSTS." },
  { port: 443, service: "HTTPS (Web Seguro)", category: "WEB", riskLevel: "INFO", exposureRisk: "Porta web segura padr\xE3o.", mitigation: "Manter certificados TLS atualizados e habilitar HTTP/2 e TLS 1.3." },
  { port: 993, service: "IMAPS (IMAP Secure)", category: "WEB", riskLevel: "INFO", exposureRisk: "Servi\xE7o de email seguro (porta padr\xE3o).", mitigation: "Manter certificados TLS atualizados." },
  { port: 995, service: "POP3S (POP3 Secure)", category: "WEB", riskLevel: "INFO", exposureRisk: "Servi\xE7o de email seguro (porta padr\xE3o).", mitigation: "Manter certificados TLS atualizados." },
  { port: 4443, service: "HTTPS Alternativo", category: "WEB", riskLevel: "MEDIUM", exposureRisk: "Porta alternativa usada por pain\xE9is de administra\xE7\xE3o web.", mitigation: "Proteger com autentica\xE7\xE3o forte e certificado TLS v\xE1lido." },
  { port: 5e3, service: "Docker Registry / Flask Dev", category: "WEB", riskLevel: "HIGH", exposureRisk: "Docker Registry sem auth permite push/pull de imagens maliciosas.", mitigation: "Habilitar autentica\xE7\xE3o TLS m\xFAtua e restringir acesso." },
  { port: 5601, service: "Kibana Dashboard", category: "WEB", riskLevel: "HIGH", exposureRisk: "Dashboard Kibana exposto revela dados indexados no Elasticsearch.", mitigation: "Proteger com X-Pack Security ou proxy reverso com autentica\xE7\xE3o." },
  { port: 6443, service: "Kubernetes API Server", category: "WEB", riskLevel: "CRITICAL", exposureRisk: "Acesso ao Kubernetes API permite controle total do cluster e containers.", mitigation: "Restringir com RBAC, network policies e API server privado." },
  { port: 8080, service: "HTTP-Alt / Proxy / Dev Server", category: "WEB", riskLevel: "MEDIUM", exposureRisk: "Porta frequentemente usada para pain\xE9is de administra\xE7\xE3o (Tomcat, Jenkins) ou dev.", mitigation: "Proteger com autentica\xE7\xE3o forte e n\xE3o expor ambientes de desenvolvimento." },
  { port: 8443, service: "HTTPS-Alt / Admin Panel", category: "WEB", riskLevel: "MEDIUM", exposureRisk: "Porta alternativa HTTPS usada por pain\xE9is de gerenciamento.", mitigation: "Proteger com autentica\xE7\xE3o MFA e certificado TLS v\xE1lido." },
  { port: 9090, service: "Prometheus / Cockpit Admin", category: "WEB", riskLevel: "HIGH", exposureRisk: "Prometheus exposto revela m\xE9tricas internas e topologia de infraestrutura.", mitigation: "Restringir a rede interna e habilitar autentica\xE7\xE3o." },
  { port: 15672, service: "RabbitMQ Management Console", category: "WEB", riskLevel: "HIGH", exposureRisk: "Console de gerenciamento de filas exposto com credenciais padr\xE3o (guest/guest).", mitigation: "Alterar credenciais padr\xE3o e restringir a rede interna." },
  // ═══════════════════════════════════════════════════════════════
  // DATABASES
  // ═══════════════════════════════════════════════════════════════
  { port: 1433, service: "Microsoft SQL Server", category: "DATABASE", riskLevel: "CRITICAL", exposureRisk: "Banco de dados corporativo exposto a ataques de for\xE7a bruta e SQLi remoto.", mitigation: "Isolar em subnet privada e habilitar Always Encrypted." },
  { port: 1521, service: "Oracle Database TNS Listener", category: "DATABASE", riskLevel: "CRITICAL", exposureRisk: "Banco de dados Oracle exposto permite TNS poisoning e enumera\xE7\xE3o de SIDs.", mitigation: "Habilitar Oracle Net Encryption e restringir a rede interna." },
  { port: 2181, service: "Apache ZooKeeper", category: "DATABASE", riskLevel: "HIGH", exposureRisk: "Acesso ao cluster ZooKeeper permite manipula\xE7\xE3o de configura\xE7\xF5es distribu\xEDdas.", mitigation: "Habilitar autentica\xE7\xE3o SASL e isolar em rede privada." },
  { port: 3306, service: "MySQL / MariaDB Database", category: "DATABASE", riskLevel: "HIGH", exposureRisk: "Banco de dados exposto a ataques de for\xE7a bruta contra usu\xE1rio root.", mitigation: "Vincular a 127.0.0.1 ou rede privada interna (VPC Security Group)." },
  { port: 5432, service: "PostgreSQL Database", category: "DATABASE", riskLevel: "HIGH", exposureRisk: "Banco de dados relacional exposto \xE0 internet p\xFAblica.", mitigation: "Configurar pg_hba.conf para rejeitar conex\xF5es externas e isolar em subnet privada." },
  { port: 6379, service: "Redis Cache & Database", category: "DATABASE", riskLevel: "CRITICAL", exposureRisk: "RCE e exfiltra\xE7\xE3o total de dados via grava\xE7\xE3o de chaves SSH ou dump de mem\xF3ria.", mitigation: "Nunca expor na internet! Habilitar autentica\xE7\xE3o forte e isolar em rede local." },
  { port: 9200, service: "Elasticsearch REST API", category: "DATABASE", riskLevel: "CRITICAL", exposureRisk: "Acesso unauthenticated a logs, dados de clientes e clusters de busca.", mitigation: "Ativar X-Pack Security com TLS e restringir o acesso apenas a backends autorizados." },
  { port: 11211, service: "Memcached", category: "DATABASE", riskLevel: "CRITICAL", exposureRisk: "Amplifica\xE7\xE3o DDoS massiva e exfiltra\xE7\xE3o de dados de cache em mem\xF3ria.", mitigation: "Nunca expor na internet! Vincular a 127.0.0.1 e usar SASL auth." },
  { port: 27017, service: "MongoDB NoSQL Database", category: "DATABASE", riskLevel: "CRITICAL", exposureRisk: "Alvo priorit\xE1rio de ataques automatizados de ransomware de banco de dados.", mitigation: "Ativar autentica\xE7\xE3o SCRAM-SHA-256 e fechar portas no Security Group da nuvem." }
];
function checkTcpPort(host, portDef, timeoutMs = 1500) {
  const start = Date.now();
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let isResolved = false;
    const finalize = (status) => {
      if (isResolved) return;
      isResolved = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve({
        port: portDef.port,
        service: portDef.service,
        category: portDef.category,
        riskLevel: portDef.riskLevel,
        status,
        responseTimeMs: Date.now() - start,
        exposureRisk: portDef.exposureRisk,
        mitigation: portDef.mitigation
      });
    };
    socket.setTimeout(timeoutMs);
    socket.once("connect", () => finalize("OPEN"));
    socket.once("timeout", () => finalize("FILTERED"));
    socket.once("error", (err) => {
      if (err.code === "ECONNREFUSED") finalize("CLOSED");
      else finalize("FILTERED");
    });
    try {
      socket.connect(portDef.port, host);
    } catch {
      finalize("FILTERED");
    }
  });
}
async function scanHostCriticalPorts(hostInput, timeoutMs = 1500) {
  const startTime = Date.now();
  const cleanHost = hostInput.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0].trim();
  const checks = CRITICAL_PORTS.map((p) => checkTcpPort(cleanHost, p, timeoutMs));
  const results = await Promise.all(checks);
  const openCount = results.filter((r) => r.status === "OPEN").length;
  const filteredCount = results.filter((r) => r.status === "FILTERED").length;
  const closedCount = results.filter((r) => r.status === "CLOSED").length;
  const criticalExposures = results.filter(
    (r) => r.status === "OPEN" && (r.riskLevel === "CRITICAL" || r.riskLevel === "HIGH")
  );
  let overallVerdict = "SECURE";
  if (criticalExposures.some((r) => r.riskLevel === "CRITICAL")) {
    overallVerdict = "CRITICAL";
  } else if (criticalExposures.length > 0) {
    overallVerdict = "WARNING";
  }
  return {
    targetHost: cleanHost,
    totalScanned: results.length,
    openCount,
    filteredCount,
    closedCount,
    criticalExposuresCount: criticalExposures.length,
    results,
    overallVerdict,
    durationMs: Date.now() - startTime
  };
}

// src/lib/config/obsidian-config.ts
import fs4 from "node:fs";
import path4 from "node:path";
var DEFAULT_OBSIDIAN_CONFIG = {
  version: "2.0.0",
  scope: {
    allowlist: [],
    blocklist: ["*.gov.br", "*.mil.br", "*.jus.br"],
    strictMode: false
  },
  ai: {
    enabled: false,
    provider: "offline",
    maxRequestsPerHour: 10,
    cacheTtlHours: 72
  },
  threatIntel: {
    autoRefreshHours: 24,
    failOnSeverity: "HIGH"
  }
};
function loadObsidianConfig(customPath) {
  const defaultFile = fs4.existsSync(path4.resolve(process.cwd(), "chimeraguard.config.json")) ? path4.resolve(process.cwd(), "chimeraguard.config.json") : path4.resolve(process.cwd(), "obsidiansec.config.json");
  const configPath = customPath || defaultFile;
  try {
    if (fs4.existsSync(configPath)) {
      const raw = fs4.readFileSync(configPath, "utf-8");
      const parsed = JSON.parse(raw);
      return {
        version: parsed.version || DEFAULT_OBSIDIAN_CONFIG.version,
        scope: {
          ...DEFAULT_OBSIDIAN_CONFIG.scope,
          ...parsed.scope || {}
        },
        ai: {
          ...DEFAULT_OBSIDIAN_CONFIG.ai,
          ...parsed.ai || {}
        },
        threatIntel: {
          ...DEFAULT_OBSIDIAN_CONFIG.threatIntel,
          ...parsed.threatIntel || {}
        }
      };
    }
  } catch (err) {
    console.warn(`[CONFIG] Aviso: N\xE3o foi poss\xEDvel ler ${configPath}. Usando configura\xE7\xE3o padr\xE3o segura.`);
  }
  return { ...DEFAULT_OBSIDIAN_CONFIG };
}
function generateDefaultConfigFile(targetDir = process.cwd()) {
  const targetPath = path4.resolve(targetDir, "chimeraguard.config.json");
  const template = {
    "$schema": "https://obsidiansec.dev/schema.json",
    "version": "1.2.2",
    "scope": {
      "strictMode": false,
      "allowlist": [
        "localhost",
        "127.0.0.1",
        "staging.yourdomain.com",
        "*.yourdomain.com"
      ],
      "blocklist": [
        "*.gov.br",
        "*.mil.br",
        "*.jus.br"
      ]
    },
    "ai": {
      "enabled": false,
      "provider": "offline",
      "maxRequestsPerHour": 10,
      "cacheTtlHours": 72
    }
  };
  fs4.writeFileSync(targetPath, JSON.stringify(template, null, 2), "utf-8");
  return targetPath;
}

// src/lib/security/scope-guard.ts
var authorizationWarned = false;
function isLocalOrPrivateHost(host) {
  if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "0.0.0.0") return true;
  if (/^10\./.test(host)) return true;
  if (/^192\.168\./.test(host)) return true;
  if (/^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(host)) return true;
  if (host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".test")) return true;
  return false;
}
function normalizeTargetToHost(target) {
  if (!target || typeof target !== "string") return "";
  let clean = target.trim().toLowerCase();
  if (clean.startsWith("http://")) clean = clean.slice(7);
  if (clean.startsWith("https://")) clean = clean.slice(8);
  clean = clean.split("/")[0].split("?")[0].split("#")[0];
  clean = clean.split(":")[0];
  return clean;
}
function matchesHostPattern(host, pattern) {
  if (!host || !pattern) return false;
  const h = host.toLowerCase().trim();
  const p = pattern.toLowerCase().trim();
  if (h === p) return true;
  if (p.startsWith("*.")) {
    const baseDomain = p.slice(2);
    return h === baseDomain || h.endsWith("." + baseDomain);
  }
  if (p.includes("*")) {
    const regex = new RegExp("^" + p.replace(/\./g, "\\.").replace(/\*/g, ".*") + "$");
    return regex.test(h);
  }
  return false;
}
function validateTargetScope(target, config = DEFAULT_OBSIDIAN_CONFIG) {
  const host = normalizeTargetToHost(target);
  if (!host) {
    return {
      allowed: false,
      target,
      normalizedHost: "",
      errorCode: "INVALID_TARGET",
      reason: "Alvo inv\xE1lido ou n\xE3o foi poss\xEDvel extrair o hostname."
    };
  }
  const blocklist = config.scope.blocklist || [];
  for (const blockPattern of blocklist) {
    if (matchesHostPattern(host, blockPattern)) {
      return {
        allowed: false,
        target,
        normalizedHost: host,
        matchedRule: blockPattern,
        errorCode: "SCOPE_BLOCKED",
        reason: `Alvo '${host}' bloqueado pela regra de exclus\xE3o: '${blockPattern}'.`
      };
    }
  }
  const allowlist = config.scope.allowlist || [];
  const strictMode = config.scope.strictMode;
  if (strictMode || allowlist.length > 0) {
    let matchedAllowRule;
    for (const allowPattern of allowlist) {
      if (matchesHostPattern(host, allowPattern)) {
        matchedAllowRule = allowPattern;
        break;
      }
    }
    if (!matchedAllowRule) {
      return {
        allowed: false,
        target,
        normalizedHost: host,
        errorCode: "SCOPE_NOT_IN_ALLOWLIST",
        reason: `Alvo '${host}' n\xE3o consta na lista de escopos autorizados (allowlist) em obsidiansec.config.json.`
      };
    }
    return {
      allowed: true,
      target,
      normalizedHost: host,
      matchedRule: matchedAllowRule,
      reason: `Alvo autorizado pela regra de escopo: '${matchedAllowRule}'.`
    };
  }
  if (!authorizationWarned && !isLocalOrPrivateHost(host)) {
    authorizationWarned = true;
    try {
      console.error(
        "\x1B[33m[AVISO DE AUTORIZA\xC7\xC3O]\x1B[0m ChimeraGuard far\xE1 varredura ATIVA em \x1B[1m" + host + "\x1B[0m.\n  Execute apenas contra alvos que voc\xEA possui ou tem autoriza\xE7\xE3o por escrito para testar.\n  Restrinja o per\xEDmetro em chimeraguard.config.json (scope.allowlist / strictMode). Veja SECURITY.md.\n"
      );
    } catch {
    }
  }
  return {
    allowed: true,
    target,
    normalizedHost: host,
    reason: "Alvo dentro do escopo geral (permissivo por padr\xE3o)."
  };
}

// src/lib/security/ssl-tls-analyzer.ts
import tls from "node:tls";
import net2 from "node:net";
import { URL as URL2 } from "node:url";
async function analyzeSslTls(targetUrl, options) {
  const startTime = Date.now();
  const timeoutMs = options?.timeoutMs ?? 5e3;
  let url = targetUrl.trim();
  if (!url.startsWith("http://") && !url.startsWith("https://")) url = `https://${url}`;
  const parsed = new URL2(url);
  const hostname = parsed.hostname;
  const port = parseInt(parsed.port) || 443;
  const issues = [];
  return new Promise((resolve) => {
    let resolved = false;
    const finalize = (report) => {
      if (resolved) return;
      resolved = true;
      clearTimeout(timeout);
      resolve(report);
    };
    const timeout = setTimeout(() => {
      if (socket) socket.destroy();
      finalize({
        targetUrl: url,
        valid: false,
        issuer: "N/A",
        subject: "N/A",
        subjectAltNames: [],
        validFrom: "N/A",
        validTo: "N/A",
        daysUntilExpiry: -1,
        isExpired: true,
        isExpiringSoon: true,
        serialNumber: "N/A",
        fingerprint256: "N/A",
        protocol: "N/A",
        signatureAlgorithm: "N/A",
        isSelfSigned: false,
        grade: "F",
        issues: [{ severity: "CRITICAL", message: "Connection timed out \u2014 unable to establish TLS handshake." }],
        durationMs: Date.now() - startTime
      });
    }, timeoutMs);
    const isIp = net2.isIP(hostname) !== 0;
    const connectOptions = {
      host: hostname,
      port,
      rejectUnauthorized: false,
      ...isIp ? {} : { servername: hostname }
    };
    let socket;
    try {
      socket = tls.connect(connectOptions, () => {
        const cert = socket.getPeerCertificate(true);
        const protocol = socket.getProtocol() || "unknown";
        const authorized = socket.authorized;
        const validFrom = cert.valid_from || "N/A";
        const validTo = cert.valid_to || "N/A";
        const validToDate = new Date(validTo);
        const now = /* @__PURE__ */ new Date();
        const daysUntilExpiry = Math.floor((validToDate.getTime() - now.getTime()) / (1e3 * 60 * 60 * 24));
        const isExpired = daysUntilExpiry < 0;
        const isExpiringSoon = daysUntilExpiry >= 0 && daysUntilExpiry <= 30;
        const issuerCN = cert.issuer?.CN || cert.issuer?.O || "Unknown";
        const subjectCN = cert.subject?.CN || "Unknown";
        const isSelfSigned = issuerCN === subjectCN && (!cert.issuer?.O || cert.issuer?.O === cert.subject?.O);
        const san = cert.subjectaltname ? cert.subjectaltname.split(", ").map((s) => s.replace("DNS:", "")) : [];
        const sigAlg = cert.sigalg || "unknown";
        const serial = cert.serialNumber || "N/A";
        const fp256 = cert.fingerprint256 || "N/A";
        if (isExpired) issues.push({ severity: "CRITICAL", message: `Certificate expired ${Math.abs(daysUntilExpiry)} days ago.` });
        else if (isExpiringSoon) issues.push({ severity: "HIGH", message: `Certificate expires in ${daysUntilExpiry} days \u2014 renewal required.` });
        if (isSelfSigned) issues.push({ severity: "HIGH", message: "Self-signed certificate detected \u2014 not trusted by browsers." });
        if (!authorized && !isSelfSigned && !isExpired) issues.push({ severity: "MEDIUM", message: "Certificate chain validation failed." });
        if (protocol === "TLSv1" || protocol === "TLSv1.1") {
          issues.push({ severity: "CRITICAL", message: `Deprecated protocol ${protocol} in use \u2014 vulnerable to POODLE/BEAST.` });
        }
        if (sigAlg && (sigAlg.includes("sha1") || sigAlg.includes("md5"))) {
          issues.push({ severity: "HIGH", message: `Weak signature algorithm: ${sigAlg}. Migrate to SHA-256+.` });
        }
        if (san.length === 0) issues.push({ severity: "LOW", message: "No Subject Alternative Names (SAN) found." });
        let grade = "A+";
        if (isExpired) grade = "F";
        else if (isSelfSigned) grade = "F";
        else if (protocol === "TLSv1" || protocol === "TLSv1.1") grade = "C";
        else if (isExpiringSoon) grade = "C";
        else if (daysUntilExpiry < 90) grade = "A";
        else if (issues.some((i) => i.severity === "HIGH")) grade = "B";
        const issuerStr = Array.isArray(issuerCN) ? issuerCN.join(", ") : issuerCN;
        const subjectStr = Array.isArray(subjectCN) ? subjectCN.join(", ") : subjectCN;
        socket.destroy();
        finalize({
          targetUrl: url,
          valid: !isExpired && authorized,
          issuer: issuerStr,
          subject: subjectStr,
          subjectAltNames: san,
          validFrom,
          validTo,
          daysUntilExpiry,
          isExpired,
          isExpiringSoon,
          serialNumber: serial,
          fingerprint256: fp256,
          protocol,
          signatureAlgorithm: sigAlg,
          isSelfSigned,
          grade,
          issues,
          durationMs: Date.now() - startTime
        });
      });
      socket.on("error", (err) => {
        finalize({
          targetUrl: url,
          valid: false,
          issuer: "N/A",
          subject: "N/A",
          subjectAltNames: [],
          validFrom: "N/A",
          validTo: "N/A",
          daysUntilExpiry: -1,
          isExpired: true,
          isExpiringSoon: true,
          serialNumber: "N/A",
          fingerprint256: "N/A",
          protocol: "N/A",
          signatureAlgorithm: "N/A",
          isSelfSigned: false,
          grade: "F",
          issues: [{ severity: "CRITICAL", message: `TLS connection failed: ${err.message}` }],
          durationMs: Date.now() - startTime
        });
      });
    } catch (err) {
      finalize({
        targetUrl: url,
        valid: false,
        issuer: "N/A",
        subject: "N/A",
        subjectAltNames: [],
        validFrom: "N/A",
        validTo: "N/A",
        daysUntilExpiry: -1,
        isExpired: true,
        isExpiringSoon: true,
        serialNumber: "N/A",
        fingerprint256: "N/A",
        protocol: "N/A",
        signatureAlgorithm: "N/A",
        isSelfSigned: false,
        grade: "F",
        issues: [{ severity: "CRITICAL", message: `TLS initialization failed: ${err.message}` }],
        durationMs: Date.now() - startTime
      });
    }
  });
}

// src/lib/security/tech-fingerprint-analyzer.ts
var FINGERPRINT_RULES = [
  // Servers
  { name: "Nginx", category: "SERVER", headerCheck: { name: "server", pattern: /nginx/i }, confidence: "HIGH" },
  { name: "Apache", category: "SERVER", headerCheck: { name: "server", pattern: /Apache/i }, confidence: "HIGH" },
  { name: "Microsoft IIS", category: "SERVER", headerCheck: { name: "server", pattern: /Microsoft-IIS/i }, confidence: "HIGH" },
  { name: "Caddy", category: "SERVER", headerCheck: { name: "server", pattern: /Caddy/i }, confidence: "HIGH" },
  { name: "LiteSpeed", category: "SERVER", headerCheck: { name: "server", pattern: /LiteSpeed/i }, confidence: "HIGH" },
  { name: "Express.js", category: "SERVER", headerCheck: { name: "x-powered-by", pattern: /Express/i }, confidence: "HIGH" },
  // CDNs
  { name: "Cloudflare CDN", category: "CDN", headerCheck: { name: "cf-ray" }, confidence: "HIGH" },
  { name: "Fastly CDN", category: "CDN", headerCheck: { name: "x-fastly-request-id" }, confidence: "HIGH" },
  { name: "Akamai CDN", category: "CDN", headerCheck: { name: "x-akamai-transformed" }, confidence: "HIGH" },
  { name: "AWS CloudFront", category: "CDN", headerCheck: { name: "x-amz-cf-id" }, confidence: "HIGH" },
  { name: "Vercel Edge Network", category: "CDN", headerCheck: { name: "x-vercel-id" }, confidence: "HIGH" },
  { name: "Netlify", category: "CDN", headerCheck: { name: "x-nf-request-id" }, confidence: "HIGH" },
  // Frameworks (HTML body)
  { name: "Next.js", category: "FRAMEWORK", bodyPattern: /__NEXT_DATA__|_next\/static/i, confidence: "HIGH" },
  { name: "React", category: "JS_LIBRARY", bodyPattern: /data-reactroot|__react|react-root|reactDOM/i, confidence: "HIGH" },
  { name: "Vue.js", category: "JS_LIBRARY", bodyPattern: /__VUE__|v-app|vue-app|vue\.min\.js|vue\.js/i, confidence: "HIGH" },
  { name: "Nuxt.js", category: "FRAMEWORK", bodyPattern: /__NUXT__|_nuxt\//i, confidence: "HIGH" },
  { name: "Angular", category: "FRAMEWORK", bodyPattern: /ng-app|ng-version|angular\.min\.js|angular\.js/i, confidence: "HIGH" },
  { name: "Svelte", category: "FRAMEWORK", bodyPattern: /svelte-|__svelte/i, confidence: "MEDIUM" },
  { name: "Gatsby", category: "FRAMEWORK", bodyPattern: /gatsby-/i, confidence: "MEDIUM" },
  { name: "Remix", category: "FRAMEWORK", bodyPattern: /__remix|remix-run/i, confidence: "MEDIUM" },
  // CMS
  { name: "WordPress", category: "CMS", bodyPattern: /wp-content|wp-includes|wp-json/i, confidence: "HIGH" },
  { name: "Drupal", category: "CMS", bodyPattern: /Drupal\.settings|drupal\.js|sites\/default/i, confidence: "HIGH" },
  { name: "Joomla", category: "CMS", bodyPattern: /\/media\/system\/js\/|com_content|Joomla!/i, confidence: "HIGH" },
  { name: "Ghost CMS", category: "CMS", bodyPattern: /ghost-url|ghost\.js/i, confidence: "HIGH" },
  { name: "Shopify", category: "CMS", bodyPattern: /cdn\.shopify\.com|Shopify\.theme/i, confidence: "HIGH" },
  { name: "Squarespace", category: "CMS", bodyPattern: /squarespace\.com|sqsp/i, confidence: "HIGH" },
  { name: "Wix", category: "CMS", bodyPattern: /wix\.com|_wixCIDX/i, confidence: "HIGH" },
  // Backend Languages
  { name: "PHP", category: "LANGUAGE", headerCheck: { name: "x-powered-by", pattern: /PHP/i }, confidence: "HIGH" },
  { name: "ASP.NET", category: "LANGUAGE", headerCheck: { name: "x-powered-by", pattern: /ASP\.NET/i }, confidence: "HIGH" },
  { name: "Django", category: "FRAMEWORK", bodyPattern: /csrfmiddlewaretoken/i, confidence: "MEDIUM" },
  { name: "Ruby on Rails", category: "FRAMEWORK", headerCheck: { name: "x-request-id" }, bodyPattern: /csrf-token.*authenticity_token/i, confidence: "LOW" },
  { name: "Laravel", category: "FRAMEWORK", cookiePattern: /laravel_session|XSRF-TOKEN/i, confidence: "MEDIUM" },
  // JS Libraries
  { name: "jQuery", category: "JS_LIBRARY", bodyPattern: /jquery\.min\.js|jquery\.js|jquery-\d/i, confidence: "HIGH" },
  { name: "Lodash", category: "JS_LIBRARY", bodyPattern: /lodash\.min\.js|lodash\.js/i, confidence: "MEDIUM" },
  { name: "Moment.js", category: "JS_LIBRARY", bodyPattern: /moment\.min\.js|moment\.js/i, confidence: "MEDIUM" },
  // CSS Frameworks
  { name: "Tailwind CSS", category: "CSS_FRAMEWORK", bodyPattern: /tailwindcss|tailwind\.min\.css/i, confidence: "HIGH" },
  { name: "Bootstrap", category: "CSS_FRAMEWORK", bodyPattern: /bootstrap\.min\.css|bootstrap\.min\.js|bootstrap\.css/i, confidence: "HIGH" },
  { name: "Bulma", category: "CSS_FRAMEWORK", bodyPattern: /bulma\.min\.css|bulma\.css/i, confidence: "HIGH" },
  // Analytics
  { name: "Google Analytics", category: "ANALYTICS", bodyPattern: /google-analytics\.com|googletagmanager\.com|gtag\(/i, confidence: "HIGH" },
  { name: "Google Tag Manager", category: "ANALYTICS", bodyPattern: /googletagmanager\.com\/gtm\.js/i, confidence: "HIGH" },
  { name: "Matomo / Piwik", category: "ANALYTICS", bodyPattern: /matomo\.js|piwik\.js/i, confidence: "HIGH" },
  { name: "Plausible Analytics", category: "ANALYTICS", bodyPattern: /plausible\.io/i, confidence: "HIGH" },
  { name: "Hotjar", category: "ANALYTICS", bodyPattern: /hotjar\.com|_hjSettings/i, confidence: "HIGH" },
  { name: "Microsoft Clarity", category: "ANALYTICS", bodyPattern: /clarity\.ms/i, confidence: "HIGH" },
  // Security
  { name: "reCAPTCHA", category: "SECURITY", bodyPattern: /google\.com\/recaptcha|grecaptcha/i, confidence: "HIGH" },
  { name: "hCaptcha", category: "SECURITY", bodyPattern: /hcaptcha\.com|h-captcha/i, confidence: "HIGH" },
  { name: "Cloudflare Turnstile", category: "SECURITY", bodyPattern: /challenges\.cloudflare\.com\/turnstile/i, confidence: "HIGH" }
];
async function fingerprintTechStack(targetUrl) {
  const startTime = Date.now();
  let url = targetUrl.trim();
  if (!url.startsWith("http://") && !url.startsWith("https://")) url = `https://${url}`;
  const detections = [];
  const detectedNames = /* @__PURE__ */ new Set();
  let serverHeader = "Unknown";
  let poweredBy = "N/A";
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 4e3);
    const res = await fetch(url, {
      method: "GET",
      signal: controller.signal,
      redirect: "follow",
      headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ObsidianSec/1.2.2" }
    });
    clearTimeout(timeout);
    const headers = res.headers;
    const body = await res.text();
    serverHeader = headers.get("server") || "Unknown";
    poweredBy = headers.get("x-powered-by") || "N/A";
    const rawSetCookies = [];
    if (typeof headers.getSetCookie === "function") {
      rawSetCookies.push(...headers.getSetCookie());
    } else {
      const sc = headers.get("set-cookie");
      if (sc) rawSetCookies.push(sc);
    }
    const cookieStr = rawSetCookies.join("; ");
    for (const rule of FINGERPRINT_RULES) {
      if (detectedNames.has(rule.name)) continue;
      let matched = false;
      let evidence = "";
      if (rule.headerCheck) {
        const val = headers.get(rule.headerCheck.name);
        if (val !== null) {
          if (!rule.headerCheck.pattern || rule.headerCheck.pattern.test(val)) {
            matched = true;
            evidence = `Header: ${rule.headerCheck.name}: ${val.slice(0, 60)}`;
          }
        }
      }
      if (!matched && rule.bodyPattern) {
        const bodyMatch = body.match(rule.bodyPattern);
        if (bodyMatch) {
          matched = true;
          evidence = `HTML pattern: ${bodyMatch[0].slice(0, 50)}`;
        }
      }
      if (!matched && rule.cookiePattern && rule.cookiePattern.test(cookieStr)) {
        matched = true;
        evidence = `Cookie pattern: ${rule.cookiePattern.source}`;
      }
      if (matched) {
        detectedNames.add(rule.name);
        detections.push({
          name: rule.name,
          category: rule.category,
          confidence: rule.confidence,
          evidence
        });
      }
    }
  } catch (err) {
    detections.push({
      name: "Connection Error",
      category: "SERVER",
      confidence: "LOW",
      evidence: `Failed to connect: ${err.message}`
    });
  }
  return {
    targetUrl: url,
    detections,
    totalDetected: detections.length,
    serverHeader,
    poweredBy,
    durationMs: Date.now() - startTime
  };
}

// src/lib/security/http-method-analyzer.ts
var METHOD_DEFINITIONS = [
  { method: "GET", risky: false, riskLevel: "INFO", description: "Standard read method (expected to be enabled)." },
  { method: "POST", risky: false, riskLevel: "INFO", description: "Standard write method (expected to be enabled)." },
  { method: "HEAD", risky: false, riskLevel: "INFO", description: "Metadata-only request (expected to be enabled)." },
  { method: "OPTIONS", risky: false, riskLevel: "INFO", description: "CORS preflight / method discovery (may reveal allowed methods)." },
  { method: "PUT", risky: true, riskLevel: "HIGH", description: "File upload without auth \u2014 may allow arbitrary file writes on server." },
  { method: "DELETE", risky: true, riskLevel: "HIGH", description: "Resource deletion without auth \u2014 may allow removing server files." },
  { method: "PATCH", risky: false, riskLevel: "LOW", description: "Partial resource update (typically behind auth, low risk)." },
  { method: "TRACE", risky: true, riskLevel: "CRITICAL", description: "Cross-Site Tracing (XST) attack vector \u2014 reflects cookies and auth headers." }
];
async function testMethod(url, method, timeout) {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    const res = await fetch(url, {
      method,
      signal: controller.signal,
      redirect: "manual",
      headers: { "User-Agent": "ChimeraGuard-Method-Probe/1.2.2" }
    });
    clearTimeout(timer);
    return { statusCode: res.status, error: false };
  } catch {
    return { statusCode: 0, error: true };
  }
}
async function analyzeHttpMethods(targetUrl) {
  const startTime = Date.now();
  let url = targetUrl.trim();
  if (!url.startsWith("http://") && !url.startsWith("https://")) url = `https://${url}`;
  const results = [];
  const allowedMethods = [];
  const riskyMethods = [];
  const tests = METHOD_DEFINITIONS.map(async (def) => {
    const { statusCode, error } = await testMethod(url, def.method, 3e3);
    const isMethodNotAllowed = statusCode === 405 || statusCode === 501 || error;
    const allowed = !isMethodNotAllowed;
    if (allowed) allowedMethods.push(def.method);
    if (allowed && def.risky) riskyMethods.push(def.method);
    results.push({
      method: def.method,
      statusCode,
      allowed,
      risky: def.risky && allowed,
      riskLevel: def.risky && allowed ? def.riskLevel : "INFO",
      description: def.description
    });
  });
  await Promise.all(tests);
  const riskOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  results.sort((a, b) => riskOrder[a.riskLevel] - riskOrder[b.riskLevel]);
  let overallStatus = "SECURE";
  if (riskyMethods.includes("TRACE")) overallStatus = "CRITICAL";
  else if (riskyMethods.length > 0) overallStatus = "WARNING";
  return {
    targetUrl: url,
    allowedMethods,
    riskyMethods,
    results,
    overallStatus,
    durationMs: Date.now() - startTime
  };
}

// src/lib/security/open-redirect-analyzer.ts
var REDIRECT_PARAMS = [
  "url",
  "redirect",
  "redirect_url",
  "redirect_uri",
  "next",
  "return",
  "return_to",
  "returnTo",
  "dest",
  "destination",
  "redir",
  "continue",
  "forward",
  "go",
  "target",
  "out",
  "view",
  "login_url",
  "callback",
  "return_url",
  "checkout_url"
];
var EVIL_DOMAIN = "https://evil.chimeraguard-test.com";
async function testRedirectParam(baseUrl, param) {
  const payload = `${baseUrl}${baseUrl.includes("?") ? "&" : "?"}${param}=${encodeURIComponent(EVIL_DOMAIN)}`;
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 3e3);
    const res = await fetch(payload, {
      method: "GET",
      signal: controller.signal,
      redirect: "manual",
      headers: { "User-Agent": "ChimeraGuard-Redirect-Probe/1.2.2" }
    });
    clearTimeout(timeout);
    const statusCode = res.status;
    const location = res.headers.get("location") || "";
    const isRedirect = statusCode >= 300 && statusCode < 400;
    let isOpenRedirect = false;
    if (isRedirect && location) {
      try {
        const targetHost = new URL(location).hostname;
        const baseHost = new URL(baseUrl).hostname;
        isOpenRedirect = targetHost !== baseHost && location.includes("evil.chimeraguard-test.com");
      } catch {
        isOpenRedirect = location.includes("evil.chimeraguard-test.com");
      }
    }
    return {
      parameter: param,
      payload,
      statusCode,
      redirected: isRedirect,
      redirectedTo: location.slice(0, 200),
      isOpenRedirect,
      riskLevel: isOpenRedirect ? "CRITICAL" : "INFO"
    };
  } catch {
    return {
      parameter: param,
      payload,
      statusCode: 0,
      redirected: false,
      redirectedTo: "",
      isOpenRedirect: false,
      riskLevel: "INFO"
    };
  }
}
async function detectOpenRedirects(targetUrl) {
  const startTime = Date.now();
  let url = targetUrl.trim();
  if (!url.startsWith("http://") && !url.startsWith("https://")) url = `https://${url}`;
  const tests = REDIRECT_PARAMS.map((param) => testRedirectParam(url, param));
  const results = await Promise.all(tests);
  const vulnerableCount = results.filter((r) => r.isOpenRedirect).length;
  let overallStatus = "SECURE";
  if (vulnerableCount > 0) overallStatus = "VULNERABLE";
  else if (results.some((r) => r.redirected)) overallStatus = "WARNING";
  return {
    targetUrl: url,
    totalTested: results.length,
    vulnerableCount,
    results: results.filter((r) => r.isOpenRedirect || r.redirected),
    overallStatus,
    durationMs: Date.now() - startTime
  };
}

// src/lib/security/sarif-formatter.ts
function mapSeverityToSarifLevel(severity) {
  switch (severity) {
    case "CRITICAL":
    case "HIGH":
      return "error";
    case "MEDIUM":
      return "warning";
    case "LOW":
    default:
      return "note";
  }
}
function convertSecretReportToSarif(report, version = "1.4.1") {
  const ruleMap = /* @__PURE__ */ new Map();
  const results = [];
  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    if (!ruleMap.has(finding.ruleId)) {
      ruleMap.set(finding.ruleId, {
        id: finding.ruleId,
        name: finding.category,
        shortDescription: {
          text: finding.description
        },
        defaultConfiguration: {
          level
        },
        helpUri: "https://chimera-guard.vercel.app/docs/rules/" + finding.ruleId
      });
    }
    results.push({
      ruleId: finding.ruleId,
      level,
      message: {
        text: `${finding.description} detected in ${finding.filePath}:${finding.lineNumber}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.filePath.replace(/\\/g, "/")
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: {
                text: finding.snippet
              }
            }
          }
        }
      ]
    });
  }
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values())
          }
        },
        results
      }
    ]
  };
}
function convertDependencyReportToSarif(report, version = "2.0.0") {
  const ruleMap = /* @__PURE__ */ new Map();
  const results = [];
  for (const vuln of report.vulnerabilities) {
    const level = mapSeverityToSarifLevel(vuln.severity);
    if (!ruleMap.has(vuln.id)) {
      ruleMap.set(vuln.id, {
        id: vuln.id,
        name: vuln.isMalicious ? "MALICIOUS_PACKAGE" : "DEPENDENCY_VULNERABILITY",
        shortDescription: {
          text: vuln.summary.slice(0, 140)
        },
        defaultConfiguration: { level },
        helpUri: `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`
      });
    }
    const badges = [];
    if (vuln.isMalicious) badges.push("[MALICIOUS]");
    if (vuln.inCisaKev) badges.push("[CISA KEV]");
    const cveText = vuln.cveIds.length > 0 ? ` (${vuln.cveIds.join(", ")})` : "";
    const fixText = vuln.fixedVersion ? ` | Fix: >= ${vuln.fixedVersion}` : "";
    results.push({
      ruleId: vuln.id,
      level,
      message: {
        text: `${badges.join(" ")} ${vuln.packageName}@${vuln.installedVersion}${cveText}: ${vuln.summary}${fixText}`.trim()
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: vuln.sourceFile.replace(/\\/g, "/")
            },
            region: {
              startLine: 1
            }
          }
        }
      ]
    });
  }
  for (const finding of report.supplyChainFindings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: finding.category,
        shortDescription: {
          text: finding.title
        },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${finding.id}`
      });
    }
    const severityRankLevel = level;
    results.push({
      ruleId: finding.id,
      level: severityRankLevel,
      message: {
        text: `${finding.title} \u2014 ${finding.evidence}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.filePath.replace(/\\/g, "/")
            },
            region: {
              startLine: 1,
              snippet: {
                text: finding.evidence
              }
            }
          }
        }
      ]
    });
  }
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values())
          }
        },
        results
      }
    ]
  };
}
function convertInfraReportToSarif(report, version = "2.0.0") {
  const ruleMap = /* @__PURE__ */ new Map();
  const results = [];
  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: finding.category,
        shortDescription: { text: finding.title },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${finding.id}`
      });
    }
    results.push({
      ruleId: finding.id,
      level,
      message: {
        text: `${finding.title} (${finding.cwe}) \u2014 ${finding.evidence}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.filePath.replace(/\\/g, "/")
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: { text: finding.evidence }
            }
          }
        }
      ]
    });
  }
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values())
          }
        },
        results
      }
    ]
  };
}
function convertSquadReportToSarif(report, version = "2.0.0") {
  const ruleMap = /* @__PURE__ */ new Map();
  const results = [];
  for (const finding of report.findings) {
    const level = finding.severity === "CRITICAL" || finding.severity === "HIGH" ? "error" : finding.severity === "MEDIUM" ? "warning" : "note";
    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: `${finding.agent.toUpperCase()}_${finding.category}`,
        shortDescription: { text: finding.title },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${encodeURIComponent(finding.id)}`
      });
    }
    results.push({
      ruleId: finding.id,
      level,
      message: {
        text: `[${finding.agent.toUpperCase()}] ${finding.title} \u2014 ${finding.evidence}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.fileOrTarget.replace(/\\/g, "/")
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: { text: finding.evidence }
            }
          }
        }
      ]
    });
  }
  for (const chain of report.correlatedRisks) {
    if (!ruleMap.has(chain.id)) {
      ruleMap.set(chain.id, {
        id: chain.id,
        name: "CORRELATED_ATTACK_CHAIN",
        shortDescription: { text: chain.title },
        defaultConfiguration: { level: "error" },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${chain.id}`
      });
    }
    results.push({
      ruleId: chain.id,
      level: "error",
      message: {
        text: `[CORRELATED CHAIN: ${chain.involvedAgents.join(" + ")}] ${chain.title} \u2014 ${chain.explanation}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: "." },
            region: { startLine: 1 }
          }
        }
      ]
    });
  }
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values())
          }
        },
        results
      }
    ]
  };
}
function convertAdaptersReportToSarif(report, version = "2.0.0") {
  const ruleMap = /* @__PURE__ */ new Map();
  const results = [];
  for (const finding of report.findings) {
    const level = finding.severity === "CRITICAL" || finding.severity === "HIGH" ? "error" : finding.severity === "MEDIUM" ? "warning" : "note";
    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: finding.category,
        shortDescription: { text: finding.title },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${encodeURIComponent(finding.id)}`
      });
    }
    results.push({
      ruleId: finding.id,
      level,
      message: {
        text: `[${finding.category}] ${finding.title} \u2014 ${finding.evidence}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.fileOrTarget.replace(/\\/g, "/")
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: { text: finding.evidence }
            }
          }
        }
      ]
    });
  }
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values())
          }
        },
        results
      }
    ]
  };
}
function convertRepoTrustReportToSarif(report, version = "2.0.0") {
  const ruleMap = /* @__PURE__ */ new Map();
  const results = [];
  for (const finding of report.findings) {
    const level = mapSeverityToSarifLevel(finding.severity);
    if (!ruleMap.has(finding.id)) {
      ruleMap.set(finding.id, {
        id: finding.id,
        name: finding.category,
        shortDescription: { text: finding.title },
        defaultConfiguration: { level },
        helpUri: `https://chimera-guard.vercel.app/docs/rules/${encodeURIComponent(finding.id)}`
      });
    }
    results.push({
      ruleId: finding.id,
      level,
      message: {
        text: `[TRUST/${finding.category}] ${finding.title} (${finding.cwe}) \u2014 ${finding.evidence}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: finding.filePath.replace(/\\/g, "/")
            },
            region: {
              startLine: finding.lineNumber || 1,
              snippet: { text: finding.evidence }
            }
          }
        }
      ]
    });
  }
  return {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ChimeraGuard",
            version,
            informationUri: "https://chimera-guard.vercel.app",
            rules: Array.from(ruleMap.values())
          }
        },
        results
      }
    ]
  };
}

// src/lib/security/html-report-generator.ts
function generateHtmlSecurityReport(report, score, grade) {
  const gradeColor = grade === "A+" || grade === "A" ? "#10b981" : grade === "B" ? "#eab308" : grade === "C" ? "#f97316" : "#ef4444";
  const dateStr = (/* @__PURE__ */ new Date()).toLocaleString("en-US", {
    dateStyle: "full",
    timeStyle: "medium"
  });
  const headers = [
    {
      name: "Content-Security-Policy (CSP)",
      present: report.securityHeaders.csp.present,
      value: report.securityHeaders.csp.value,
      desc: "XSS & code injection defense"
    },
    {
      name: "Strict-Transport-Security (HSTS)",
      present: report.securityHeaders.hsts.present,
      value: report.securityHeaders.hsts.value,
      desc: "Forces HTTPS encryption (RFC 6797)"
    },
    {
      name: "X-Frame-Options",
      present: report.securityHeaders.xFrameOptions.present,
      value: report.securityHeaders.xFrameOptions.value,
      desc: "Zero-clickjacking defense"
    },
    {
      name: "X-Content-Type-Options",
      present: report.securityHeaders.xContentTypeOptions.present,
      value: report.securityHeaders.xContentTypeOptions.value,
      desc: "MIME sniffing protection (nosniff)"
    },
    {
      name: "Permissions-Policy",
      present: report.securityHeaders.permissionsPolicy.present,
      value: report.securityHeaders.permissionsPolicy.value,
      desc: "Camera, microphone & geolocation lockdown"
    },
    {
      name: "Referrer-Policy",
      present: report.securityHeaders.referrerPolicy.present,
      value: report.securityHeaders.referrerPolicy.value,
      desc: "URL credential leakage prevention"
    }
  ];
  const headerRows = headers.map((h) => {
    const statusBadge = h.present ? `<span style="background: rgba(16, 185, 129, 0.2); color: #10b981; padding: 3px 8px; border-radius: 6px; font-weight: bold; font-size: 11px;">ACTIVE</span>` : `<span style="background: rgba(239, 68, 68, 0.2); color: #ef4444; padding: 3px 8px; border-radius: 6px; font-weight: bold; font-size: 11px;">MISSING</span>`;
    return `
        <tr style="border-bottom: 1px solid #27272a;">
          <td style="padding: 12px; font-weight: 600;">${h.name}</td>
          <td style="padding: 12px; color: #a1a1aa; font-size: 12px;">${h.desc}</td>
          <td style="padding: 12px;">${statusBadge}</td>
          <td style="padding: 12px; font-family: monospace; font-size: 11px; color: #d4d4d8; max-width: 300px; word-break: break-all;">
            ${h.value ? h.value.slice(0, 100) + (h.value.length > 100 ? "..." : "") : "\u2014"}
          </td>
        </tr>
      `;
  }).join("");
  const remediationCards = report.remediationSnippets.map(
    (snip) => `
      <div style="background: #18181b; border: 1px solid #27272a; border-radius: 8px; padding: 14px; margin-bottom: 12px;">
        <div style="font-weight: 600; color: #38bdf8; font-size: 13px; margin-bottom: 6px;">\u{1F527} ${snip.serverType}</div>
        <pre style="background: #09090b; padding: 10px; border-radius: 6px; color: #a1a1aa; font-family: monospace; font-size: 11px; overflow-x: auto; margin: 0;"><code>${snip.snippet}</code></pre>
      </div>
    `
  ).join("");
  const attackNodes = report.attackChain.nodes.map(
    (node) => {
      const nodeType = node.type || node.stage;
      const nodeLabel = node.label || node.title;
      return `
      <div style="background: #18181b; border-left: 3px solid ${nodeType === "ENTRY_POINT" || nodeType === "RECON" ? "#ef4444" : nodeType === "IMPACT" ? "#dc2626" : "#f97316"}; padding: 10px 14px; border-radius: 0 8px 8px 0; margin-bottom: 8px;">
        <div style="font-weight: 600; font-size: 12px; color: #fafafa;">${nodeLabel}</div>
        <div style="font-size: 11px; color: #a1a1aa;">${node.description}</div>
        ${node.mitreTechnique ? `<span style="display: inline-block; margin-top: 4px; background: #27272a; color: #38bdf8; font-size: 10px; font-family: monospace; padding: 2px 6px; border-radius: 4px;">MITRE ${node.mitreTechnique}</span>` : ""}
      </div>
    `;
    }
  ).join("");
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>ChimeraGuard Security Audit Report - ${report.targetUrl}</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: #09090b;
      color: #fafafa;
      margin: 0;
      padding: 24px;
      line-height: 1.5;
    }
    .container {
      max-width: 1000px;
      margin: 0 auto;
    }
    .header-card {
      background: #18181b;
      border: 1px solid #27272a;
      border-radius: 12px;
      padding: 24px;
      margin-bottom: 20px;
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 16px;
    }
    .score-badge {
      background: #09090b;
      border: 2px solid ${gradeColor};
      border-radius: 12px;
      padding: 12px 24px;
      text-align: center;
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 20px;
      margin-bottom: 20px;
    }
    @media (max-width: 768px) {
      .grid { grid-template-columns: 1fr; }
    }
    .card {
      background: #18181b;
      border: 1px solid #27272a;
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 20px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    .footer {
      text-align: center;
      color: #71717a;
      font-size: 12px;
      margin-top: 40px;
    }
  </style>
</head>
<body>
  <div class="container">
    
    <!-- Top Header Card -->
    <div class="header-card">
      <div>
        <div style="font-size: 12px; color: #a1a1aa; letter-spacing: 1px; text-transform: uppercase;">\u{1F6E1}\uFE0F ChimeraGuard DevSecOps Arsenal</div>
        <h1 style="margin: 4px 0 6px 0; font-size: 22px;">Security Audit: <span style="color: #38bdf8;">${report.targetUrl}</span></h1>
        <div style="font-size: 12px; color: #71717a;">Generated on ${dateStr} \u2022 Status HTTP ${report.httpStatus}</div>
      </div>
      <div class="score-badge">
        <div style="font-size: 11px; color: #a1a1aa; text-transform: uppercase;">Security Grade</div>
        <div style="font-size: 38px; font-weight: 800; color: ${gradeColor}; line-height: 1.1;">${grade}</div>
        <div style="font-size: 11px; color: #a1a1aa;">Score: ${score}/100</div>
      </div>
    </div>

    <!-- Infrastructure Overview -->
    <div class="grid">
      <div class="card">
        <h2 style="font-size: 15px; margin: 0 0 12px 0; color: #38bdf8;">\u{1F310} Edge & Infrastructure</h2>
        <div style="font-size: 13px; display: grid; gap: 8px;">
          <div><strong>Web Server:</strong> <span style="color: #a1a1aa;">${report.serverDetected}</span></div>
          <div><strong>Framework:</strong> <span style="color: #a1a1aa;">${report.frameworkDetected || "Not Disclosed (Hardened)"}</span></div>
          <div><strong>CDN / Edge Shield:</strong> <span style="color: #a1a1aa;">${report.cdnOrProxy || "Direct Server Exposure"}</span></div>
          <div><strong>Version Leakage:</strong> <span style="color: ${report.versionExposed ? "#ef4444" : "#10b981"};">${report.versionExposed ? "\u26A0\uFE0F Version Exposed" : "\u2705 Hidden"}</span></div>
        </div>
      </div>

      <div class="card">
        <h2 style="font-size: 15px; margin: 0 0 12px 0; color: #eab308;">\u{1F36A} Session & Cookie Audit</h2>
        <div style="font-size: 13px; display: grid; gap: 8px;">
          <div><strong>Cookies Analyzed:</strong> <span style="color: #a1a1aa;">${report.burpInspection.cookies.length}</span></div>
          <div><strong>CORS Policy:</strong> <span style="color: ${report.burpInspection.cors.severity === "HIGH" ? "#ef4444" : "#10b981"};">${report.burpInspection.cors.severity === "HIGH" ? "\u26A0\uFE0F Insecure / Permissive" : "\u2705 Protected"}</span></div>
          <div><strong>Wildcard with Credentials:</strong> <span style="color: ${report.burpInspection.cors.hasWildcardWithCredentials ? "#ef4444" : "#10b981"};">${report.burpInspection.cors.hasWildcardWithCredentials ? "CRITICAL RISK" : "None"}</span></div>
        </div>
      </div>
    </div>

    <!-- Security Headers Table -->
    <div class="card">
      <h2 style="font-size: 16px; margin: 0 0 16px 0;">\u{1F6E1}\uFE0F Tactical Security Headers Inspection</h2>
      <table>
        <thead>
          <tr style="border-bottom: 2px solid #27272a; text-align: left; color: #71717a; font-size: 11px; text-transform: uppercase;">
            <th style="padding: 8px 12px;">Header</th>
            <th style="padding: 8px 12px;">Defense Purpose</th>
            <th style="padding: 8px 12px;">Status</th>
            <th style="padding: 8px 12px;">Value Detected</th>
          </tr>
        </thead>
        <tbody>
          ${headerRows}
        </tbody>
      </table>
    </div>

    <!-- MITRE ATT&CK Chain -->
    <div class="card">
      <h2 style="font-size: 16px; margin: 0 0 8px 0; color: #f43f5e;">\u{1F578}\uFE0F BloodHound MITRE ATT&CK Exploitation Graph</h2>
      <p style="font-size: 12px; color: #a1a1aa; margin: 0 0 16px 0;">How an adversary can pivot missing defensive headers into active session hijacking and account takeover.</p>
      ${attackNodes}
    </div>

    <!-- Remediation Patches -->
    <div class="card">
      <h2 style="font-size: 16px; margin: 0 0 14px 0; color: #10b981;">\u{1F680} Automated Virtual Patches (Ready to Deploy)</h2>
      <p style="font-size: 12px; color: #a1a1aa; margin: 0 0 16px 0;">Copy and paste these hardened configuration blocks into your web server or edge proxy to immediately achieve Grade A+.</p>
      ${remediationCards}
    </div>

    <!-- Footer -->
    <div class="footer">
      Generated automatically by <strong>ChimeraGuard v1.3.1</strong> // The Autonomous DevSecOps & Edge Security Arsenal.<br>
      <a href="https://github.com/matheus-oliv-dev/ChimeraGuard" style="color: #38bdf8; text-decoration: none;">GitHub Repository</a> \u2022 <a href="https://www.npmjs.com/package/chimeraguard" style="color: #38bdf8; text-decoration: none;">NPM Package</a>
    </div>

  </div>
</body>
</html>`;
}

// src/lib/security/update-notifier.ts
import fs6 from "node:fs";
import path6 from "node:path";

// src/lib/security/platform-runtime.ts
import fs5 from "node:fs";
import os from "node:os";
import path5 from "node:path";
function mapPlatformFamily(platform) {
  if (platform === "win32") return "windows";
  if (platform === "linux") return "linux";
  if (platform === "darwin") return "macos";
  if (platform === "freebsd" || platform === "openbsd" || platform === "netbsd") return "bsd";
  return "other";
}
function readRealProcVersion() {
  try {
    return fs5.readFileSync("/proc/version", "utf8");
  } catch {
    return "";
  }
}
function detectPlatformInfo(options) {
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const osFamily = mapPlatformFamily(platform);
  const usingRealEnv = options?.platform === void 0 && options?.env === void 0;
  const isWSL = platform === "linux" && (Boolean(env.WSL_DISTRO_NAME || env.WSL_INTEROP) || usingRealEnv && /microsoft/i.test(readRealProcVersion()));
  const isContainer = Boolean(env.KUBERNETES_SERVICE_HOST || env.container) || usingRealEnv && platform === "linux" && fs5.existsSync("/.dockerenv");
  const isCI = Boolean(
    env.CI || env.GITHUB_ACTIONS || env.GITLAB_CI || env.CIRCLECI || env.JENKINS_URL || env.TF_BUILD
  );
  let supportsColor;
  if (env.NO_COLOR !== void 0 && env.NO_COLOR !== "") {
    supportsColor = false;
  } else if (env.TERM === "dumb") {
    supportsColor = false;
  } else if (env.FORCE_COLOR !== void 0 && env.FORCE_COLOR !== "0") {
    supportsColor = true;
  } else {
    supportsColor = Boolean(options?.isTTY ?? process.stdout.isTTY);
  }
  const homeDir = options?.homeDir ?? (platform === "win32" ? env.USERPROFILE || env.HOME || os.homedir() : env.HOME || os.homedir());
  const tempDir = options?.tempDir ?? os.tmpdir();
  const pathLib = platform === "win32" ? path5.win32 : path5.posix;
  let globalDataDir;
  if (env.CHIMERAGUARD_HOME && env.CHIMERAGUARD_HOME.trim()) {
    globalDataDir = env.CHIMERAGUARD_HOME.trim();
  } else if (platform === "win32") {
    const localAppData = env.LOCALAPPDATA || pathLib.join(homeDir, "AppData", "Local");
    globalDataDir = pathLib.join(localAppData, "ChimeraGuard");
  } else if (platform === "darwin") {
    globalDataDir = pathLib.join(homeDir, "Library", "Caches", "chimeraguard");
  } else {
    const xdgCache = env.XDG_CACHE_HOME || pathLib.join(homeDir, ".cache");
    globalDataDir = pathLib.join(xdgCache, "chimeraguard");
  }
  return {
    os: osFamily,
    platform,
    arch: options?.arch ?? process.arch,
    release: options?.release ?? os.release(),
    nodeVersion: process.version,
    isWSL,
    isContainer,
    isCI,
    supportsColor,
    homeDir,
    tempDir,
    globalDataDir
  };
}
function resolveExecutable(binName, options) {
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const exists = options?.existsSyncImpl ?? fs5.existsSync;
  const pathLib = platform === "win32" ? path5.win32 : path5.posix;
  const delimiter = platform === "win32" ? ";" : ":";
  const homeDir = options?.homeDir ?? (platform === "win32" ? env.USERPROFILE || env.HOME || os.homedir() : env.HOME || os.homedir());
  if (binName.includes("/") || binName.includes("\\")) {
    if (exists(binName)) {
      return {
        found: true,
        resolvedPath: binName,
        isWindowsBatchShim: platform === "win32" && /\.(?:cmd|bat)$/i.test(binName)
      };
    }
    return { found: false, resolvedPath: null, isWindowsBatchShim: false };
  }
  const rawPath = env.PATH || env.Path || "";
  const pathDirs = rawPath.split(delimiter).map((d) => d.trim()).filter(Boolean);
  const defaultOsDirs = platform === "win32" ? [
    pathLib.join(env.LOCALAPPDATA || pathLib.join(homeDir, "AppData", "Local"), "Microsoft", "WinGet", "Links"),
    pathLib.join(homeDir, "scoop", "shims"),
    pathLib.join(homeDir, "go", "bin")
  ] : platform === "darwin" ? ["/opt/homebrew/bin", "/usr/local/bin", pathLib.join(homeDir, "go", "bin")] : ["/usr/local/bin", pathLib.join(homeDir, ".local", "bin"), pathLib.join(homeDir, "go", "bin")];
  const searchDirs = Array.from(
    /* @__PURE__ */ new Set([...pathDirs, ...options?.extraDirs ?? [], ...defaultOsDirs])
  );
  if (platform === "win32") {
    const rawExts = (env.PATHEXT || ".EXE;.CMD;.BAT;.COM").split(";").map((e) => e.trim()).filter(Boolean);
    const prioritizedExts = [
      ...rawExts.filter((e) => /^\.(?:exe|com)$/i.test(e)),
      ...rawExts.filter((e) => !/^\.(?:exe|com)$/i.test(e))
    ];
    const hasExt = /\.[a-z0-9]+$/i.test(binName);
    for (const dir of searchDirs) {
      if (hasExt) {
        const candidate = pathLib.join(dir, binName);
        if (exists(candidate)) {
          return {
            found: true,
            resolvedPath: candidate,
            isWindowsBatchShim: /\.(?:cmd|bat)$/i.test(candidate)
          };
        }
      } else {
        for (const ext of prioritizedExts) {
          const candidate = pathLib.join(dir, `${binName}${ext.toLowerCase()}`);
          const candidateUpper = pathLib.join(dir, `${binName}${ext.toUpperCase()}`);
          const hit = exists(candidate) ? candidate : exists(candidateUpper) ? candidateUpper : null;
          if (hit) {
            return {
              found: true,
              resolvedPath: hit,
              isWindowsBatchShim: /\.(?:cmd|bat)$/i.test(hit)
            };
          }
        }
      }
    }
    return { found: false, resolvedPath: null, isWindowsBatchShim: false };
  }
  for (const dir of searchDirs) {
    const candidate = pathLib.join(dir, binName);
    if (exists(candidate)) {
      return {
        found: true,
        resolvedPath: candidate,
        isWindowsBatchShim: false
      };
    }
  }
  return { found: false, resolvedPath: null, isWindowsBatchShim: false };
}
function getOsInstallHint(tool, platform = process.platform) {
  if (platform === "win32") {
    switch (tool) {
      case "semgrep":
        return "pip install semgrep (ou WSL2: brew/pip)";
      case "trivy":
        return "winget install AquaSecurity.Trivy";
      case "gitleaks":
        return "winget install Gitleaks.Gitleaks";
      case "nuclei":
        return "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest";
    }
  }
  if (platform === "darwin") {
    switch (tool) {
      case "semgrep":
        return "brew install semgrep (ou pip3 install semgrep)";
      case "trivy":
        return "brew install trivy";
      case "gitleaks":
        return "brew install gitleaks";
      case "nuclei":
        return "brew install nuclei";
    }
  }
  switch (tool) {
    case "semgrep":
      return "pip3 install semgrep (ou pipx install semgrep)";
    case "trivy":
      return "curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin";
    case "gitleaks":
      return "go install github.com/gitleaks/gitleaks/v8@latest (ou apt/pacman)";
    case "nuclei":
      return "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest";
  }
}
function getMcpClientConfigPaths(options) {
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const pathLib = platform === "win32" ? path5.win32 : path5.posix;
  const homeDir = options?.homeDir ?? (platform === "win32" ? env.USERPROFILE || env.HOME || os.homedir() : env.HOME || os.homedir());
  if (platform === "win32") {
    const appData = env.APPDATA || pathLib.join(homeDir, "AppData", "Roaming");
    return {
      claudeDesktop: pathLib.join(appData, "Claude", "claude_desktop_config.json"),
      cursor: pathLib.join(homeDir, ".cursor", "mcp.json"),
      vscode: pathLib.join(appData, "Code", "User", "mcp.json"),
      windsurf: pathLib.join(homeDir, ".codeium", "windsurf", "mcp_config.json")
    };
  }
  if (platform === "darwin") {
    const appSupport = pathLib.join(homeDir, "Library", "Application Support");
    return {
      claudeDesktop: pathLib.join(appSupport, "Claude", "claude_desktop_config.json"),
      cursor: pathLib.join(homeDir, ".cursor", "mcp.json"),
      vscode: pathLib.join(appSupport, "Code", "User", "mcp.json"),
      windsurf: pathLib.join(homeDir, ".codeium", "windsurf", "mcp_config.json")
    };
  }
  const xdgConfig = env.XDG_CONFIG_HOME || pathLib.join(homeDir, ".config");
  return {
    claudeDesktop: pathLib.join(xdgConfig, "Claude", "claude_desktop_config.json"),
    cursor: pathLib.join(homeDir, ".cursor", "mcp.json"),
    vscode: pathLib.join(xdgConfig, "Code", "User", "mcp.json"),
    windsurf: pathLib.join(homeDir, ".codeium", "windsurf", "mcp_config.json")
  };
}

// src/lib/security/update-notifier.ts
function isNewerVersion(latest, current) {
  const parse = (v) => v.replace(/^v/, "").split(".").map((n) => parseInt(n, 10) || 0);
  const [lMaj, lMin, lPatch] = parse(latest);
  const [cMaj, cMin, cPatch] = parse(current);
  if (lMaj > cMaj) return true;
  if (lMaj < cMaj) return false;
  if (lMin > cMin) return true;
  if (lMin < cMin) return false;
  return lPatch > cPatch;
}
function formatUpdateNotification(currentVersion, latestVersion) {
  const useColor = detectPlatformInfo().supportsColor;
  const ANSI2 = useColor ? {
    yellow: "\x1B[33m",
    cyan: "\x1B[36m",
    green: "\x1B[32m",
    bold: "\x1B[1m",
    reset: "\x1B[0m"
  } : {
    yellow: "",
    cyan: "",
    green: "",
    bold: "",
    reset: ""
  };
  return `${ANSI2.yellow}\u250C\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2510
\u2502                                                          \u2502
\u2502   ${ANSI2.bold}Atualiza\xE7\xE3o dispon\xEDvel:${ANSI2.reset} ${currentVersion} \u2192 ${ANSI2.green}${latestVersion}${ANSI2.reset}${ANSI2.yellow}                \u2502
\u2502   Execute: ${ANSI2.cyan}npm install -g chimeraguard${ANSI2.reset}${ANSI2.yellow} para atualizar    \u2502
\u2502                                                          \u2502
\u2514\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2518${ANSI2.reset}`;
}
function checkCachedUpdateSync(currentVersion, cacheDir) {
  const dir = cacheDir || (fs6.existsSync(path6.resolve(process.cwd(), ".chimeraguard")) ? path6.resolve(process.cwd(), ".chimeraguard") : path6.resolve(process.cwd(), ".obsidiansec"));
  const cacheFile = path6.join(dir, "version-cache.json");
  try {
    if (fs6.existsSync(cacheFile)) {
      const raw = fs6.readFileSync(cacheFile, "utf-8");
      const data = JSON.parse(raw);
      if (data.latestVersion && isNewerVersion(data.latestVersion, currentVersion)) {
        return formatUpdateNotification(currentVersion, data.latestVersion);
      }
    }
  } catch {
  }
  return null;
}
function triggerBackgroundUpdateCheck(currentVersion, cacheDir) {
  const dir = cacheDir || path6.resolve(process.cwd(), ".chimeraguard");
  const cacheFile = path6.join(dir, "version-cache.json");
  try {
    if (fs6.existsSync(cacheFile)) {
      const raw = fs6.readFileSync(cacheFile, "utf-8");
      const data = JSON.parse(raw);
      const isFresh = Date.now() - data.lastChecked < 24 * 60 * 60 * 1e3;
      if (isFresh) return;
    }
  } catch {
  }
  checkCliUpdate(currentVersion, { cacheDir: dir, timeoutMs: 1200 }).catch(() => {
  });
}
async function checkCliUpdate(currentVersion, options) {
  const timeoutMs = options?.timeoutMs ?? 800;
  const cacheDir = options?.cacheDir || path6.resolve(process.cwd(), ".obsidiansec");
  const cacheFile = path6.join(cacheDir, "version-cache.json");
  try {
    if (fs6.existsSync(cacheFile)) {
      const raw = fs6.readFileSync(cacheFile, "utf-8");
      const data = JSON.parse(raw);
      const isFresh = Date.now() - data.lastChecked < 24 * 60 * 60 * 1e3;
      if (isFresh && data.latestVersion) {
        if (isNewerVersion(data.latestVersion, currentVersion)) {
          return formatUpdateNotification(currentVersion, data.latestVersion);
        }
        return null;
      }
    }
  } catch {
  }
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res = await fetch("https://registry.npmjs.org/chimeraguard/latest", {
      signal: controller.signal,
      headers: { Accept: "application/json" }
    });
    if (!res.ok) {
      res = await fetch("https://registry.npmjs.org/obsidiansec/latest", {
        signal: controller.signal,
        headers: { Accept: "application/json" }
      });
    }
    clearTimeout(timer);
    if (!res.ok) return null;
    const data = await res.json();
    const latestVersion = data.version;
    try {
      if (!fs6.existsSync(cacheDir)) fs6.mkdirSync(cacheDir, { recursive: true });
      fs6.writeFileSync(
        cacheFile,
        JSON.stringify({ lastChecked: Date.now(), latestVersion }, null, 2),
        "utf-8"
      );
    } catch {
    }
    if (latestVersion && isNewerVersion(latestVersion, currentVersion)) {
      return formatUpdateNotification(currentVersion, latestVersion);
    }
  } catch {
  }
  return null;
}

// src/lib/security/origin-leak-analyzer.ts
var CLOUDFLARE_IPV4_CIDRS = [
  "173.245.48.0/20",
  "103.21.244.0/22",
  "103.22.200.0/22",
  "103.31.4.0/22",
  "141.101.64.0/18",
  "108.162.192.0/18",
  "190.93.240.0/20",
  "188.114.96.0/20",
  "197.234.240.0/22",
  "198.41.128.0/17",
  "162.158.0.0/15",
  "104.16.0.0/13",
  "104.24.0.0/14",
  "172.64.0.0/13",
  "131.0.72.0/22",
  "1.0.0.0/24",
  "1.1.1.0/24"
];
var HIGH_RISK_ORIGIN_SUBDOMAINS = [
  "direct",
  "origin",
  "origin-api",
  "direct-connect",
  "cpanel",
  "whm",
  "webmail",
  "mail",
  "smtp",
  "ftp",
  "ssh",
  "vpn",
  "dev",
  "staging",
  "test",
  "internal",
  "portal",
  "backup",
  "admin"
];
function ipToInt(ip) {
  return ip.split(".").reduce((acc, octet) => (acc << 8) + parseInt(octet, 10) >>> 0, 0);
}
function ipInCidr(ip, cidr) {
  try {
    const [range, bitsStr] = cidr.split("/");
    const bits = parseInt(bitsStr, 10);
    const mask = bits === 0 ? 0 : ~0 << 32 - bits >>> 0;
    const ipVal = ipToInt(ip);
    const rangeVal = ipToInt(range);
    return (ipVal & mask) === (rangeVal & mask);
  } catch {
    return false;
  }
}
function isCloudflareIp(ip) {
  if (!ip || !ip.includes(".")) return false;
  return CLOUDFLARE_IPV4_CIDRS.some((cidr) => ipInCidr(ip, cidr));
}
function extractSpfIps(spfRecord) {
  if (!spfRecord) return [];
  const matches = spfRecord.match(/ip4:([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(?:\/[0-9]+)?)/gi) || [];
  const ips = [];
  for (const m of matches) {
    const raw = m.replace(/^ip4:/i, "").split("/")[0].trim();
    if (!raw.startsWith("127.") && !raw.startsWith("10.") && !raw.startsWith("192.168.") && !raw.startsWith("0.") && !ips.includes(raw)) {
      ips.push(raw);
    }
  }
  return ips;
}
async function queryDohRecords2(name, type, timeoutMs = 2500) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { Accept: "application/dns-json" }
    });
    clearTimeout(timer);
    if (!res.ok) return [];
    const data = await res.json();
    if (!data.Answer || !Array.isArray(data.Answer)) return [];
    return data.Answer.map((a) => {
      let str = String(a.data || "");
      if (str.startsWith('"') && str.endsWith('"')) {
        str = str.slice(1, -1);
      }
      return str;
    });
  } catch {
    return [];
  }
}
function generateOriginFirewallPatches(candidateIps = []) {
  const ufwScript = `# ====================================================================
# CHIMERAGUARD DEFENSE PATCH: BLOCK DIRECT ORIGIN ACCESS (UFW)
# Permite tr\xE1fego HTTPS apenas das faixas oficiais da Cloudflare
# ====================================================================
sudo ufw default deny incoming
${CLOUDFLARE_IPV4_CIDRS.map((cidr) => `sudo ufw allow from ${cidr} to any port 443 proto tcp comment "Cloudflare Edge"`).join("\n")}
sudo ufw deny 443/tcp comment "Block direct HTTP/HTTPS bypass"
sudo ufw reload`;
  const nginxSnippet = `# ====================================================================
# CHIMERAGUARD DEFENSE PATCH: NGINX RESTRICTED ORIGIN ACCESS
# Rejeita requisi\xE7\xF5es diretas que n\xE3o vierem do proxy da Cloudflare
# ====================================================================
# Adicione dentro do bloco server { ... } em /etc/nginx/sites-available/
${CLOUDFLARE_IPV4_CIDRS.map((cidr) => `set_real_ip_from ${cidr};`).join("\n")}
real_ip_header CF-Connecting-IP;

# Negar qualquer acesso direto fora da Cloudflare
allow 127.0.0.1;
${CLOUDFLARE_IPV4_CIDRS.map((cidr) => `allow ${cidr};`).join("\n")}
deny all;`;
  return { ufwScript, nginxSnippet };
}
async function analyzeOriginLeak(targetUrl, options) {
  const startTime = Date.now();
  const probeVhost = options?.probeVirtualHost !== false;
  let rawHost = targetUrl.replace(/^https?:\/\//i, "").split("/")[0].split(":")[0].trim().toLowerCase();
  const cleanDomain = rawHost;
  const primaryA = await queryDohRecords2(cleanDomain, "A");
  const primaryIps = primaryA.filter((ip) => /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(ip));
  const isCloudflare = primaryIps.length > 0 && primaryIps.every(isCloudflareIp);
  const isBehindProxyOrCdn = isCloudflare || primaryIps.some(isCloudflareIp);
  let proxyProvider = "Direct Origin";
  if (isCloudflare) proxyProvider = "Cloudflare";
  else if (isBehindProxyOrCdn) proxyProvider = "Generic CDN";
  const candidateOriginIps = [];
  const spfIpsFound = [];
  const mxHostsFound = [];
  const subdomainsExposed = [];
  const txtRecords = await queryDohRecords2(cleanDomain, "TXT");
  for (const txt of txtRecords) {
    if (txt.toLowerCase().startsWith("v=spf1")) {
      const ips = extractSpfIps(txt);
      for (const ip of ips) {
        if (!spfIpsFound.includes(ip)) spfIpsFound.push(ip);
        if (!isCloudflareIp(ip) && !primaryIps.includes(ip)) {
          candidateOriginIps.push({
            ip,
            sourceVector: "SPF_RECORD",
            isCloudflare: false
          });
        }
      }
    }
  }
  const mxRecords = await queryDohRecords2(cleanDomain, "MX");
  for (const mx of mxRecords) {
    const parts = mx.split(/\s+/);
    const host = (parts.length > 1 ? parts[1] : parts[0]).replace(/\.$/, "");
    if (host && !mxHostsFound.includes(host)) {
      mxHostsFound.push(host);
      if (host.endsWith(cleanDomain)) {
        const mxA = await queryDohRecords2(host, "A");
        for (const ip of mxA) {
          if (!isCloudflareIp(ip) && !primaryIps.includes(ip)) {
            candidateOriginIps.push({
              ip,
              sourceVector: "MX_HOST",
              discoveredHost: host,
              isCloudflare: false
            });
          }
        }
      }
    }
  }
  await Promise.all(
    HIGH_RISK_ORIGIN_SUBDOMAINS.map(async (sub) => {
      const subHost = `${sub}.${cleanDomain}`;
      const subA = await queryDohRecords2(subHost, "A");
      for (const ip of subA) {
        if (/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/.test(ip)) {
          if (!isCloudflareIp(ip)) {
            subdomainsExposed.push(`${subHost} -> ${ip}`);
            if (!candidateOriginIps.some((c) => c.ip === ip)) {
              candidateOriginIps.push({
                ip,
                sourceVector: "GRAY_CLOUD_SUBDOMAIN",
                discoveredHost: subHost,
                isCloudflare: false
              });
            }
          }
        }
      }
    })
  );
  const confirmedBypassIps = [];
  if (probeVhost && candidateOriginIps.length > 0) {
    const uniqueIps = Array.from(new Set(candidateOriginIps.map((c) => c.ip)));
    await Promise.all(
      uniqueIps.slice(0, 5).map(async (ip) => {
        try {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 3e3);
          const res = await fetch(`http://${ip}/`, {
            signal: controller.signal,
            headers: {
              Host: cleanDomain,
              "User-Agent": "ChimeraGuard-Origin-Probe/1.4"
            }
          });
          clearTimeout(timer);
          const candidate = candidateOriginIps.find((c) => c.ip === ip);
          if (candidate) {
            candidate.statusCode = res.status;
            candidate.serverBanner = res.headers.get("server") || void 0;
            if (res.status < 500 && res.status !== 404 && res.status !== 403) {
              candidate.virtualHostMatch = true;
              if (!confirmedBypassIps.includes(ip)) {
                confirmedBypassIps.push(ip);
              }
            }
          }
        } catch {
        }
      })
    );
  }
  let riskScore = 0;
  let overallStatus = "SECURE";
  let summary = "Nenhum vazamento de IP real de origem foi detectado. Borda e proxies protegidos.";
  if (confirmedBypassIps.length > 0) {
    overallStatus = "CRITICAL_BYPASS";
    riskScore = 95;
    summary = `CR\xCDTICO: Vazamento confirmado! O servidor de origem responde diretamente em ${confirmedBypassIps.join(", ")}, ignorando 100% da prote\xE7\xE3o da CDN/WAF.`;
  } else if (candidateOriginIps.length > 0) {
    overallStatus = "WARNING";
    riskScore = 65;
    summary = `ALERTA: Foram descobertos ${candidateOriginIps.length} IPs candidatos fora da CDN via registros SPF/MX/Subdom\xEDnios. Recomenda-se bloquear acesso direto no firewall.`;
  } else if (!isBehindProxyOrCdn) {
    overallStatus = "WARNING";
    riskScore = 50;
    summary = `O dom\xEDnio n\xE3o utiliza servi\xE7o de proxy ou CDN de borda (como Cloudflare). O tr\xE1fego bate diretamente no IP p\xFAblico ${primaryIps.join(", ") || "desconhecido"}.`;
  }
  const durationMs = Date.now() - startTime;
  const firewallPatches = generateOriginFirewallPatches(confirmedBypassIps.length > 0 ? confirmedBypassIps : candidateOriginIps.map((c) => c.ip));
  return {
    targetDomain: cleanDomain,
    isBehindProxyOrCdn,
    proxyProvider,
    primaryIps,
    candidateOriginIps,
    confirmedBypassIps,
    testedVectors: {
      spfInspected: true,
      spfIpsFound,
      mxInspected: true,
      mxHostsFound,
      subdomainsProbed: HIGH_RISK_ORIGIN_SUBDOMAINS.length,
      subdomainsExposed
    },
    overallStatus,
    riskScore,
    summary,
    firewallPatches,
    durationMs
  };
}

// src/lib/security/threat-intel-db.ts
import crypto from "node:crypto";
import fs7 from "node:fs";
import path7 from "node:path";

// src/lib/security/cloud-guard.ts
function normalizeIp(rawIp) {
  const trimmed = rawIp.trim();
  if (/^0x[0-9a-fA-F]{1,8}$/i.test(trimmed)) {
    const num = parseInt(trimmed, 16);
    return [
      num >>> 24 & 255,
      num >>> 16 & 255,
      num >>> 8 & 255,
      num & 255
    ].join(".");
  }
  if (/^\d{8,10}$/.test(trimmed)) {
    const num = parseInt(trimmed, 10);
    return [
      num >>> 24 & 255,
      num >>> 16 & 255,
      num >>> 8 & 255,
      num & 255
    ].join(".");
  }
  return trimmed;
}
function isPrivateOrMetadataIp(inputIp) {
  const ip = normalizeIp(inputIp);
  if (ip.startsWith("169.254.")) return true;
  if (ip.startsWith("127.") || ip === "localhost" || ip === "::1" || ip === "0.0.0.0") return true;
  if (ip.startsWith("10.")) return true;
  if (ip.startsWith("172.")) {
    const parts = ip.split(".");
    if (parts.length >= 2) {
      const secondOctet = parseInt(parts[1], 10);
      if (secondOctet >= 16 && secondOctet <= 31) return true;
    }
  }
  if (ip.startsWith("192.168.")) return true;
  if (ip.toLowerCase() === "metadata.google.internal") return true;
  return false;
}

// src/lib/security/threat-intel-db.ts
var CISA_KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
var DEFAULT_EOL_PRODUCTS = ["php", "nodejs", "nginx", "openssl", "python"];
function computeThreatDbHash(db) {
  const payload = JSON.stringify({
    schemaVersion: db.schemaVersion,
    updatedAt: db.updatedAt,
    sources: db.sources,
    kev: db.kev,
    eol: db.eol,
    advisories: db.advisories
  });
  return crypto.createHash("sha256").update(payload, "utf-8").digest("hex");
}
function verifyThreatDbIntegrity(db) {
  if (!db || typeof db !== "object") return false;
  const candidate = db;
  if (candidate.schemaVersion !== "1.0.0" || typeof candidate.updatedAt !== "string" || typeof candidate.sha256 !== "string" || !candidate.sources || typeof candidate.sources !== "object" || !candidate.kev || typeof candidate.kev !== "object" || !candidate.eol || typeof candidate.eol !== "object" || !Array.isArray(candidate.advisories)) {
    return false;
  }
  const expected = computeThreatDbHash({
    schemaVersion: candidate.schemaVersion,
    updatedAt: candidate.updatedAt,
    sources: candidate.sources,
    kev: candidate.kev,
    eol: candidate.eol,
    advisories: candidate.advisories
  });
  const actualBuf = Buffer.from(candidate.sha256, "utf-8");
  const expectedBuf = Buffer.from(expected, "utf-8");
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}
var BUILTIN_SEED_BODY = {
  schemaVersion: "1.0.0",
  updatedAt: "2026-12-01T00:00:00.000Z",
  sources: {
    cisaKevCount: 6,
    eolProducts: ["php", "nodejs", "openssl", "nginx"],
    advisoriesCount: 0
  },
  kev: {
    "CVE-2024-4577": {
      cveId: "CVE-2024-4577",
      vendorProject: "PHP Group",
      product: "PHP",
      vulnerabilityName: "PHP-CGI Argument Injection Vulnerability",
      dateAdded: "2024-06-12",
      knownRansomwareCampaignUse: "Known"
    },
    "CVE-2024-38476": {
      cveId: "CVE-2024-38476",
      vendorProject: "Apache",
      product: "HTTP Server",
      vulnerabilityName: "Apache HTTP Server mod_proxy / mod_rewrite SSRF & Disclosure",
      dateAdded: "2024-07-15"
    },
    "CVE-2024-21626": {
      cveId: "CVE-2024-21626",
      vendorProject: "OpenContainers",
      product: "runc",
      vulnerabilityName: "runc Container Breakout via Leaked File Descriptor",
      dateAdded: "2024-02-05"
    },
    "CVE-2025-29927": {
      cveId: "CVE-2025-29927",
      vendorProject: "Vercel",
      product: "Next.js",
      vulnerabilityName: "Next.js Middleware Authorization Bypass",
      dateAdded: "2025-03-25"
    },
    "CVE-2024-6387": {
      cveId: "CVE-2024-6387",
      vendorProject: "OpenBSD",
      product: "OpenSSH",
      vulnerabilityName: "OpenSSH regreSSHion Signal Handler Race Condition RCE",
      dateAdded: "2024-07-02"
    },
    "CVE-2023-44487": {
      cveId: "CVE-2023-44487",
      vendorProject: "IETF / Multiple",
      product: "HTTP/2",
      vulnerabilityName: "HTTP/2 Rapid Reset Denial-of-Service Vulnerability",
      dateAdded: "2023-10-10"
    }
  },
  eol: {
    php: [
      { cycle: "7.4", eol: "2022-11-28", latest: "7.4.33" },
      { cycle: "8.0", eol: "2023-11-26", latest: "8.0.30" },
      { cycle: "8.1", eol: "2025-12-31", latest: "8.1.31" },
      { cycle: "8.2", eol: "2026-12-31", latest: "8.2.27" },
      { cycle: "8.3", eol: "2027-12-31", latest: "8.3.15" },
      { cycle: "8.4", eol: "2028-12-31", latest: "8.4.2" }
    ],
    nodejs: [
      { cycle: "18", eol: "2025-04-30", lts: true },
      { cycle: "20", eol: "2026-04-30", lts: true },
      { cycle: "22", eol: "2027-04-30", lts: true },
      { cycle: "24", eol: "2028-04-30", lts: true }
    ],
    openssl: [
      { cycle: "1.1.1", eol: "2023-09-11" },
      { cycle: "3.0", eol: "2026-09-07", lts: true },
      { cycle: "3.2", eol: "2025-11-23" },
      { cycle: "3.5", eol: "2030-04-08", lts: true }
    ],
    nginx: [
      { cycle: "1.24", eol: "2024-04-16" },
      { cycle: "1.26", eol: "2025-04-23" },
      { cycle: "1.28", eol: "2026-04-23" }
    ]
  },
  advisories: []
};
var BUILTIN_THREAT_DB = {
  ...BUILTIN_SEED_BODY,
  sha256: computeThreatDbHash(BUILTIN_SEED_BODY)
};
function resolveThreatDbPath(cacheDir) {
  if (cacheDir) {
    return path7.join(cacheDir, "threat-db.json");
  }
  if (process.env.CHIMERAGUARD_DB_PATH) {
    return path7.resolve(process.env.CHIMERAGUARD_DB_PATH);
  }
  return path7.resolve(process.cwd(), ".chimeraguard", "threat-db.json");
}
function loadThreatIntelDb(options) {
  const dbPath = resolveThreatDbPath(options?.cacheDir);
  const ttlHours = options?.ttlHours ?? 24;
  const now = options?.now ?? /* @__PURE__ */ new Date();
  const computeIsStale = (updatedAt) => {
    const ts = Date.parse(updatedAt);
    if (Number.isNaN(ts)) return true;
    return now.getTime() - ts > ttlHours * 3600 * 1e3;
  };
  try {
    if (fs7.existsSync(dbPath)) {
      const raw = fs7.readFileSync(dbPath, "utf-8");
      const parsed = JSON.parse(raw);
      if (!verifyThreatDbIntegrity(parsed)) {
        return {
          db: BUILTIN_THREAT_DB,
          source: "BUILTIN",
          dbPath,
          isStale: computeIsStale(BUILTIN_THREAT_DB.updatedAt),
          integrityValid: false,
          warning: "Base local threat-db.json falhou na verifica\xE7\xE3o SHA-256; usando base interna segura."
        };
      }
      return {
        db: parsed,
        source: "CACHE",
        dbPath,
        isStale: computeIsStale(parsed.updatedAt),
        integrityValid: true
      };
    }
  } catch (err) {
    return {
      db: BUILTIN_THREAT_DB,
      source: "BUILTIN",
      dbPath,
      isStale: computeIsStale(BUILTIN_THREAT_DB.updatedAt),
      integrityValid: false,
      warning: `Falha ao ler ${dbPath}: ${err instanceof Error ? err.message : String(err)}`
    };
  }
  return {
    db: BUILTIN_THREAT_DB,
    source: "BUILTIN",
    dbPath,
    isStale: computeIsStale(BUILTIN_THREAT_DB.updatedAt),
    integrityValid: true
  };
}
function validateCustomFeedUrl(rawUrl, allowInsecureLocalFeed) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: "URL de feed customizado inv\xE1lida." };
  }
  if (!allowInsecureLocalFeed) {
    if (parsed.protocol !== "https:") {
      return { valid: false, reason: "Feed customizado deve usar HTTPS." };
    }
    const host = parsed.hostname.toLowerCase();
    if (isPrivateOrMetadataIp(host) || host.endsWith(".local") || host.endsWith(".internal")) {
      return { valid: false, reason: `Host bloqueado por prote\xE7\xE3o SSRF: ${host}` };
    }
  }
  return { valid: true };
}
function parseCisaKevPayload(payload) {
  if (!payload || typeof payload !== "object") return null;
  const vulns = payload.vulnerabilities;
  if (!Array.isArray(vulns)) return null;
  const kevMap = {};
  for (const item of vulns) {
    if (!item || typeof item !== "object") continue;
    const row = item;
    const cveId = typeof row.cveID === "string" ? row.cveID.toUpperCase() : "";
    if (!/^CVE-\d{4}-\d{4,7}$/.test(cveId)) continue;
    kevMap[cveId] = {
      cveId,
      vendorProject: typeof row.vendorProject === "string" ? row.vendorProject : "Unknown",
      product: typeof row.product === "string" ? row.product : "Unknown",
      vulnerabilityName: typeof row.vulnerabilityName === "string" ? row.vulnerabilityName : cveId,
      dateAdded: typeof row.dateAdded === "string" ? row.dateAdded : "",
      dueDate: typeof row.dueDate === "string" ? row.dueDate : void 0,
      knownRansomwareCampaignUse: typeof row.knownRansomwareCampaignUse === "string" ? row.knownRansomwareCampaignUse : void 0,
      requiredAction: typeof row.requiredAction === "string" ? row.requiredAction : void 0
    };
  }
  return kevMap;
}
function parseEndOfLifePayload(payload) {
  if (!Array.isArray(payload)) return null;
  const entries = [];
  for (const item of payload) {
    if (!item || typeof item !== "object") continue;
    const row = item;
    const cycle = typeof row.cycle === "string" ? row.cycle : typeof row.cycle === "number" ? String(row.cycle) : "";
    if (!cycle) continue;
    if (typeof row.eol !== "string" && typeof row.eol !== "boolean") continue;
    entries.push({
      cycle,
      eol: row.eol,
      latest: typeof row.latest === "string" ? row.latest : void 0,
      lts: typeof row.lts === "boolean" || typeof row.lts === "string" ? row.lts : void 0
    });
  }
  return entries;
}
function parseCustomAdvisoriesPayload(payload) {
  const list = Array.isArray(payload) ? payload : payload && typeof payload === "object" && Array.isArray(payload.advisories) ? payload.advisories : null;
  if (!list) return null;
  const valid = [];
  for (const item of list) {
    if (!item || typeof item !== "object") continue;
    const rule = item;
    if (typeof rule.cveId === "string" && typeof rule.component === "string" && typeof rule.productKey === "string" && Array.isArray(rule.affectedRanges) && typeof rule.severity === "string" && typeof rule.cvssScore === "number" && typeof rule.title === "string" && typeof rule.description === "string" && typeof rule.patchedVersion === "string" && typeof rule.remediation === "string") {
      valid.push(rule);
    }
  }
  return valid;
}
async function syncThreatIntelDb(options) {
  const start = Date.now();
  const fetchFn = options?.fetchImpl ?? fetch;
  const timeoutMs = options?.timeoutMs ?? 8e3;
  const eolProducts = options?.eolProducts ?? DEFAULT_EOL_PRODUCTS;
  const now = options?.now ?? /* @__PURE__ */ new Date();
  const loadedPrevious = loadThreatIntelDb({ cacheDir: options?.cacheDir, now });
  const dbPath = loadedPrevious.dbPath;
  const baseDb = loadedPrevious.db;
  const warnings = [];
  const headers = {
    "User-Agent": "ChimeraGuard-ThreatIntel/1.6",
    Accept: "application/json"
  };
  let kevData = { ...baseDb.kev };
  const eolData = { ...baseDb.eol };
  let advisoriesData = [...baseDb.advisories];
  let anySourceSucceeded = false;
  const eolProductsSynced = [];
  const fetchJson = async (url) => {
    const res = await fetchFn(url, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ao consultar ${url}`);
    }
    return res.json();
  };
  const kevPromise = fetchJson(CISA_KEV_FEED_URL);
  const eolPromises = eolProducts.map(
    (product) => fetchJson(`https://endoflife.date/api/${encodeURIComponent(product.toLowerCase())}.json`).then(
      (data) => ({ product: product.toLowerCase(), data })
    )
  );
  const customFeedUrl = options?.customFeedUrl ?? process.env.CHIMERAGUARD_FEED_URL;
  let customFeedPromise = null;
  if (customFeedUrl) {
    const check = validateCustomFeedUrl(customFeedUrl, Boolean(options?.allowInsecureLocalFeed));
    if (!check.valid) {
      warnings.push(`Feed customizado ignorado: ${check.reason}`);
    } else {
      customFeedPromise = fetchJson(customFeedUrl);
    }
  }
  const [kevResult, eolResults, customResult] = await Promise.all([
    Promise.allSettled([kevPromise]),
    Promise.allSettled(eolPromises),
    customFeedPromise ? Promise.allSettled([customFeedPromise]) : Promise.resolve(null)
  ]);
  if (kevResult[0].status === "fulfilled") {
    const parsedKev = parseCisaKevPayload(kevResult[0].value);
    if (parsedKev && Object.keys(parsedKev).length > 0) {
      kevData = parsedKev;
      anySourceSucceeded = true;
    } else {
      warnings.push("Resposta do feed CISA KEV vazia ou em formato inesperado; mantendo base anterior.");
    }
  } else {
    warnings.push(
      `Falha ao baixar CISA KEV: ${kevResult[0].reason instanceof Error ? kevResult[0].reason.message : String(kevResult[0].reason)}`
    );
  }
  eolResults.forEach((res, idx) => {
    const prod = eolProducts[idx].toLowerCase();
    if (res.status === "fulfilled") {
      const parsedEol = parseEndOfLifePayload(res.value.data);
      if (parsedEol && parsedEol.length > 0) {
        eolData[prod] = parsedEol;
        eolProductsSynced.push(prod);
        anySourceSucceeded = true;
      } else {
        warnings.push(`Dados EOL vazios para '${prod}'; mantendo ciclos anteriores.`);
      }
    } else {
      warnings.push(
        `Falha ao consultar endoflife.date (${prod}): ${res.reason instanceof Error ? res.reason.message : String(res.reason)}`
      );
    }
  });
  if (customResult) {
    if (customResult[0].status === "fulfilled") {
      const parsedAdvisories = parseCustomAdvisoriesPayload(customResult[0].value);
      if (parsedAdvisories) {
        advisoriesData = parsedAdvisories;
        anySourceSucceeded = true;
      } else {
        warnings.push("Feed customizado de advisories em formato inv\xE1lido; mantendo anterior.");
      }
    } else {
      warnings.push(
        `Falha ao baixar feed customizado: ${customResult[0].reason instanceof Error ? customResult[0].reason.message : String(customResult[0].reason)}`
      );
    }
  }
  if (!anySourceSucceeded) {
    return {
      success: false,
      dbPath,
      updatedAt: baseDb.updatedAt,
      sha256: baseDb.sha256,
      kevCount: Object.keys(baseDb.kev).length,
      eolProductsSynced: [],
      advisoriesCount: baseDb.advisories.length,
      warnings,
      durationMs: Date.now() - start
    };
  }
  const updatedAt = now.toISOString();
  const nextBody = {
    schemaVersion: "1.0.0",
    updatedAt,
    sources: {
      cisaKevCount: Object.keys(kevData).length,
      eolProducts: Object.keys(eolData).sort(),
      advisoriesCount: advisoriesData.length
    },
    kev: kevData,
    eol: eolData,
    advisories: advisoriesData
  };
  const sha256 = computeThreatDbHash(nextBody);
  const fullDb = { ...nextBody, sha256 };
  const dir = path7.dirname(dbPath);
  if (!fs7.existsSync(dir)) {
    fs7.mkdirSync(dir, { recursive: true });
  }
  const tmpPath = `${dbPath}.tmp`;
  fs7.writeFileSync(tmpPath, JSON.stringify(fullDb, null, 2), "utf-8");
  fs7.renameSync(tmpPath, dbPath);
  return {
    success: true,
    dbPath,
    updatedAt,
    sha256,
    kevCount: Object.keys(kevData).length,
    eolProductsSynced,
    advisoriesCount: advisoriesData.length,
    warnings,
    durationMs: Date.now() - start
  };
}
function compareVersionStrings(v1, v2) {
  const clean1 = v1.replace(/[^0-9.]/g, "").split(".").map((n) => parseInt(n, 10) || 0);
  const clean2 = v2.replace(/[^0-9.]/g, "").split(".").map((n) => parseInt(n, 10) || 0);
  const len = Math.max(clean1.length, clean2.length);
  for (let i = 0; i < len; i++) {
    const a = clean1[i] ?? 0;
    const b = clean2[i] ?? 0;
    if (a < b) return -1;
    if (a > b) return 1;
  }
  return 0;
}
function lookupKev(cveIdOrList, db = BUILTIN_THREAT_DB) {
  const raw = Array.isArray(cveIdOrList) ? cveIdOrList.join(" ") : cveIdOrList;
  const matches = raw.match(/CVE-\d{4}-\d{4,7}/gi);
  if (!matches) return null;
  for (const id of matches) {
    const entry = db.kev[id.toUpperCase()];
    if (entry) return entry;
  }
  return null;
}
function isCycleEol(product, version, db = BUILTIN_THREAT_DB, referenceDate = /* @__PURE__ */ new Date()) {
  const cycles = db.eol[product.toLowerCase()];
  if (!cycles || cycles.length === 0) return null;
  const parts = version.replace(/[^0-9.]/g, "").split(".").filter(Boolean);
  if (parts.length === 0) return null;
  const candidates = parts.length >= 2 ? [`${parts[0]}.${parts[1]}`, parts[0]] : [parts[0]];
  let matched;
  for (const c of candidates) {
    matched = cycles.find((entry) => entry.cycle === c);
    if (matched) break;
  }
  if (!matched && parts.length >= 2) {
    const firstNumericCycle = cycles.map((c) => c.cycle).sort((a, b) => compareVersionStrings(a, b))[0];
    if (firstNumericCycle && compareVersionStrings(`${parts[0]}.${parts[1]}`, firstNumericCycle) < 0) {
      return true;
    }
    return null;
  }
  if (!matched) return null;
  if (typeof matched.eol === "boolean") return matched.eol;
  const eolTs = Date.parse(matched.eol);
  if (Number.isNaN(eolTs)) return null;
  return eolTs <= referenceDate.getTime();
}
function evaluateDeclarativeAdvisories(productKey, detectedVersion, db = BUILTIN_THREAT_DB) {
  const parts = detectedVersion.replace(/[^0-9.]/g, "").split(".");
  const majorMinor = parts.length >= 2 ? `${parts[0]}.${parts[1]}` : parts[0] || "";
  const matches = [];
  for (const rule of db.advisories) {
    if (rule.productKey !== productKey) continue;
    const isAffected = rule.affectedRanges.some((range) => {
      if (range.branch && range.branch !== "*" && range.branch !== majorMinor) {
        return false;
      }
      if (compareVersionStrings(detectedVersion, range.lessThan) >= 0) {
        return false;
      }
      if (range.minVersion && compareVersionStrings(detectedVersion, range.minVersion) < 0) {
        return false;
      }
      return true;
    });
    if (isAffected) {
      const kev = lookupKev(rule.cveId, db);
      matches.push({
        cveId: rule.cveId,
        component: rule.component,
        detectedVersion,
        severity: rule.severity,
        cvssScore: rule.cvssScore,
        title: rule.title,
        description: rule.description,
        patchedVersion: rule.patchedVersion,
        remediation: rule.remediation,
        ...kev ? { inCisaKev: true, kevDateAdded: kev.dateAdded } : {}
      });
    }
  }
  return matches;
}

// src/lib/security/php-and-vuln-analyzer.ts
function compareSemver(v1, v2) {
  const clean1 = v1.replace(/[^0-9.]/g, "").split(".").map((n) => parseInt(n, 10) || 0);
  const clean2 = v2.replace(/[^0-9.]/g, "").split(".").map((n) => parseInt(n, 10) || 0);
  const len = Math.max(clean1.length, clean2.length);
  for (let i = 0; i < len; i++) {
    const a = clean1[i] ?? 0;
    const b = clean2[i] ?? 0;
    if (a < b) return -1;
    if (a > b) return 1;
  }
  return 0;
}
function evaluatePhpVersionVulnerabilities(version, options) {
  const db = options?.threatDb ?? BUILTIN_THREAT_DB;
  const cves = [];
  const parts = version.replace(/[^0-9.]/g, "").split(".").map((n) => parseInt(n, 10) || 0);
  const major = parts[0] ?? 0;
  const minor = parts[1] ?? 0;
  const branch = `${major}.${minor}`;
  const dynamicEol = isCycleEol("php", version, db, options?.now);
  const isEol = dynamicEol !== null ? dynamicEol : major < 8 || major === 8 && minor <= 1;
  const checkRange = (minBranch, patchedVersion) => {
    if (major < 8 || major === 8 && minor === 0) return true;
    if (branch === minBranch) {
      return compareSemver(version, patchedVersion) < 0;
    }
    return false;
  };
  if (major < 8 || major === 8 && minor === 0 || checkRange("8.1", "8.1.29") || checkRange("8.2", "8.2.20") || checkRange("8.3", "8.3.8")) {
    cves.push({
      cveId: "CVE-2024-4577",
      component: "PHP (PHP-CGI)",
      detectedVersion: version,
      severity: "CRITICAL",
      cvssScore: 9.8,
      title: "PHP-CGI Argument Injection (Best-Fit Character Encoding Bypass)",
      description: "Falha cr\xEDtica onde a convers\xE3o de codifica\xE7\xE3o Best-Fit do Windows transforma caracteres especiais (ex: soft-hyphen 0xAD) em h\xEDfens reais, permitindo inje\xE7\xE3o de argumentos no interpretador php-cgi.exe.",
      patchedVersion: "8.1.29 / 8.2.20 / 8.3.8+",
      remediation: "Atualizar o PHP imediatamente para >= 8.3.14 ou >= 8.2.26, migrar de PHP-CGI para PHP-FPM e bloquear sequ\xEAncias %AD na borda/WAF."
    });
  }
  if (major < 8 || major === 8 && minor === 0 || checkRange("8.1", "8.1.30") || checkRange("8.2", "8.2.24") || checkRange("8.3", "8.3.12")) {
    cves.push({
      cveId: "CVE-2024-8926 / CVE-2024-8927",
      component: "PHP (CGI / FastCGI)",
      detectedVersion: version,
      severity: "CRITICAL",
      cvssScore: 9.8,
      title: "PHP-CGI Protection Bypass & cgi.force_redirect Environment Collision",
      description: "Bypass da mitiga\xE7\xE3o original da CVE-2024-4577 e colis\xE3o de vari\xE1veis de ambiente HTTP que permite contornar a diretiva cgi.force_redirect.",
      patchedVersion: "8.1.30 / 8.2.24 / 8.3.12+",
      remediation: "Atualizar o PHP para >= 8.3.12 ou >= 8.2.24 e desativar completamente o bin\xE1rio php-cgi em diret\xF3rios p\xFAblicos."
    });
    cves.push({
      cveId: "CVE-2024-8925",
      component: "PHP Core (Multipart Parser)",
      detectedVersion: version,
      severity: "HIGH",
      cvssScore: 7.5,
      title: "Erroneous Multipart Form-Data Boundary Parsing",
      description: "Erro de parsing em limites de requisi\xE7\xF5es multipart/form-data que pode causar corrup\xE7\xE3o ou exposi\xE7\xE3o indevida de dados de buffer em uploads.",
      patchedVersion: "8.1.30 / 8.2.24 / 8.3.12+",
      remediation: "Atualizar o runtime PHP para >= 8.3.12 ou >= 8.2.24."
    });
  }
  if (major < 8 || major === 8 && minor === 0 || checkRange("8.1", "8.1.28") || checkRange("8.2", "8.2.18") || checkRange("8.3", "8.3.5")) {
    cves.push({
      cveId: "CVE-2024-2756",
      component: "PHP Session / Cookie Parser",
      detectedVersion: version,
      severity: "HIGH",
      cvssScore: 7.5,
      title: "__Host- and __Secure- Cookie Prefix Integrity Bypass",
      description: "A convers\xE3o autom\xE1tica de caracteres '[' e '.' para '_' em vari\xE1veis superglobais $_COOKIE permite sobrescrever cookies protegidos pelos prefixos __Host- e __Secure-.",
      patchedVersion: "8.1.28 / 8.2.18 / 8.3.5+",
      remediation: "Atualizar o PHP e validar nomes de cookies brutos no cabe\xE7alho HTTP Cookie."
    });
  }
  if (major < 8 || major === 8 && minor === 0 || checkRange("8.1", "8.1.29") || checkRange("8.2", "8.2.20") || checkRange("8.3", "8.3.8")) {
    cves.push({
      cveId: "CVE-2024-5458",
      component: "PHP Standard Library (filter_var)",
      detectedVersion: version,
      severity: "HIGH",
      cvssScore: 7.3,
      title: "filter_var(FILTER_VALIDATE_URL) Validation Bypass (SSRF Vector)",
      description: "Falha na valida\xE7\xE3o de URLs com sintaxe IPv6/userinfo na fun\xE7\xE3o nativa filter_var(), permitindo bypass de filtros anti-SSRF e Open Redirect.",
      patchedVersion: "8.1.29 / 8.2.20 / 8.3.8+",
      remediation: "Atualizar o PHP e utilizar parser estrito de hostnames com allowlist."
    });
  }
  if (major < 8 || major === 8 && minor === 0 || checkRange("8.1", "8.1.31") || checkRange("8.2", "8.2.26") || checkRange("8.3", "8.3.14")) {
    cves.push({
      cveId: "CVE-2024-11234 / CVE-2024-11236",
      component: "PHP Streams / LDAP / PDO",
      detectedVersion: version,
      severity: "HIGH",
      cvssScore: 8.1,
      title: "HTTP Stream Proxy Header Injection & Integer Overflow in ldap_escape",
      description: "Possibilidade de CRLF injection em conex\xF5es de stream via proxy e estouro de inteiro em fun\xE7\xF5es de escape LDAP/PDO.",
      patchedVersion: "8.1.31 / 8.2.26 / 8.3.14+",
      remediation: "Atualizar o PHP para >= 8.3.14, >= 8.2.26 ou migrar para a branch 8.4.x."
    });
  }
  const dynamicAdvisories = evaluateDeclarativeAdvisories("php", version, db);
  const existingIds = new Set(cves.map((c) => c.cveId));
  for (const adv of dynamicAdvisories) {
    if (!existingIds.has(adv.cveId)) {
      cves.push(adv);
      existingIds.add(adv.cveId);
    }
  }
  for (const cve of cves) {
    const kev = lookupKev(cve.cveId, db);
    if (kev) {
      cve.inCisaKev = true;
      cve.kevDateAdded = kev.dateAdded;
    }
  }
  return { isEol, cves };
}
function evaluateServerBannerVulnerabilities(serverHeader, poweredByHeader, options) {
  const db = options?.threatDb ?? BUILTIN_THREAT_DB;
  const findings = [];
  const combined = `${serverHeader} ${poweredByHeader}`;
  const apacheMatch = combined.match(/Apache\/(\d+\.\d+\.\d+)/i);
  if (apacheMatch) {
    const ver = apacheMatch[1];
    if (compareSemver(ver, "2.4.62") < 0) {
      findings.push({
        cveId: "CVE-2024-38476 / CVE-2024-40725 / CVE-2024-40898",
        component: "Apache HTTP Server",
        detectedVersion: ver,
        severity: "CRITICAL",
        cvssScore: 9.1,
        title: "Apache mod_rewrite SSRF & Source Code Disclosure Vulnerabilities",
        description: "Vers\xF5es do Apache anteriores \xE0 2.4.62 possuem falhas cr\xEDticas de revela\xE7\xE3o de c\xF3digo-fonte de scripts (CVE-2024-40725) e manipula\xE7\xE3o insegura de respostas de backend/mod_rewrite.",
        patchedVersion: "2.4.62+",
        remediation: "Atualizar o Apache HTTP Server para >= 2.4.62 e configurar 'ServerTokens Prod' e 'ServerSignature Off' no httpd.conf."
      });
    }
  }
  const nginxMatch = combined.match(/nginx\/(\d+\.\d+\.\d+)/i);
  if (nginxMatch) {
    const ver = nginxMatch[1];
    if (compareSemver(ver, "1.26.2") < 0) {
      findings.push({
        cveId: "CVE-2024-7347 / CVE-2024-32760",
        component: "Nginx Web Server",
        detectedVersion: ver,
        severity: "MEDIUM",
        cvssScore: 6.5,
        title: "Nginx HTTP/3 QUIC & MP4 Module Memory Safety Vulnerabilities",
        description: "Vers\xF5es anteriores ao Nginx 1.26.2 / 1.27.1 possuem vulnerabilidades de leitura/escrita de mem\xF3ria no m\xF3dulo ngx_http_mp4_module e no processamento HTTP/3 QUIC.",
        patchedVersion: "1.26.2+ / 1.27.1+",
        remediation: "Atualizar o Nginx para >= 1.26.2 e adicionar 'server_tokens off;' no bloco http do nginx.conf."
      });
    }
  }
  const opensslMatch = combined.match(/OpenSSL\/(\d+\.\d+\.\d+[a-z]?)/i);
  if (opensslMatch) {
    const ver = opensslMatch[1];
    if (ver.startsWith("1.1.1") || ver.startsWith("1.0.")) {
      findings.push({
        cveId: "OPENSSL-EOL-1.1.1",
        component: "OpenSSL",
        detectedVersion: ver,
        severity: "HIGH",
        cvssScore: 7.5,
        title: "OpenSSL 1.1.1 End-of-Life (Sem Suporte de Seguran\xE7a)",
        description: "A s\xE9rie OpenSSL 1.1.1 atingiu o fim de vida \xFAtil (EOL) em setembro de 2023 e n\xE3o recebe corre\xE7\xF5es p\xFAblicas para novas vulnerabilidades criptogr\xE1ficas.",
        patchedVersion: "3.0.15+ / 3.2.3+ / 3.3.2+",
        remediation: "Migrar a biblioteca TLS do servidor para OpenSSL 3.x atualizado."
      });
    } else if (ver.startsWith("3.0.") && compareSemver(ver, "3.0.15") < 0) {
      findings.push({
        cveId: "CVE-2024-6119 / CVE-2024-5535",
        component: "OpenSSL 3.0",
        detectedVersion: ver,
        severity: "HIGH",
        cvssScore: 7.5,
        title: "OpenSSL 3.0 Certificate Name Check & SSL_select_next_proto Buffer Overread",
        description: "Vulnerabilidade na valida\xE7\xE3o de certificados X.509 e leitura fora dos limites em negocia\xE7\xF5es ALPN/NPN em vers\xF5es OpenSSL < 3.0.15.",
        patchedVersion: "3.0.15+",
        remediation: "Atualizar os pacotes libssl/openssl do sistema operacional para >= 3.0.15."
      });
    }
  }
  const iisMatch = combined.match(/Microsoft-IIS\/(\d+\.\d+)/i);
  if (iisMatch) {
    const ver = iisMatch[1];
    if (compareSemver(ver, "10.0") < 0) {
      findings.push({
        cveId: "IIS-LEGACY-EOL",
        component: "Microsoft IIS",
        detectedVersion: ver,
        severity: "HIGH",
        cvssScore: 7.8,
        title: "Legacy Microsoft IIS / Windows Server End-of-Life",
        description: `O servidor exp\xF5e Microsoft-IIS/${ver}, associado ao Windows Server 2008 R2 / 2012, cujo ciclo de suporte estendido foi encerrado.`,
        patchedVersion: "IIS 10.0+ (Windows Server 2019/2022/2025)",
        remediation: "Migrar para Windows Server suportado e remover cabe\xE7alhos Server e X-Powered-By no web.config."
      });
    }
  }
  const mergeDynamic = (productKey, ver) => {
    const existingIds = new Set(findings.map((f) => f.cveId));
    for (const adv of evaluateDeclarativeAdvisories(productKey, ver, db)) {
      if (!existingIds.has(adv.cveId)) {
        findings.push(adv);
        existingIds.add(adv.cveId);
      }
    }
  };
  if (apacheMatch) mergeDynamic("apache", apacheMatch[1]);
  if (nginxMatch) mergeDynamic("nginx", nginxMatch[1]);
  if (opensslMatch) mergeDynamic("openssl", opensslMatch[1]);
  if (iisMatch) mergeDynamic("iis", iisMatch[1]);
  for (const f of findings) {
    const kev = lookupKev(f.cveId, db);
    if (kev) {
      f.inCisaKev = true;
      f.kevDateAdded = kev.dateAdded;
    }
  }
  return findings;
}
var SAFE_EXPOSURE_PROBES = [
  {
    path: "/phpinfo.php",
    id: "PHPINFO_EXPOSED",
    category: "PHP_HARDENING",
    severity: "CRITICAL",
    title: "P\xE1gina de Diagn\xF3stico phpinfo() Exposta Publicamente",
    remediation: "Remover imediatamente o arquivo /phpinfo.php do servidor de produ\xE7\xE3o.",
    validateMatch: (status, _ct, body) => {
      if (status === 200 && (body.includes("<title>phpinfo()</title>") || body.includes("PHP Version") && body.includes("Zend Extension"))) {
        return "P\xE1gina phpinfo() ativa revelando vari\xE1veis de ambiente, extens\xF5es e caminhos internos.";
      }
      return null;
    }
  },
  {
    path: "/info.php",
    id: "INFO_PHP_EXPOSED",
    category: "PHP_HARDENING",
    severity: "CRITICAL",
    title: "Script /info.php Exposto com Diagn\xF3stico do Servidor",
    remediation: "Excluir /info.php do diret\xF3rio p\xFAblico (document_root).",
    validateMatch: (status, _ct, body) => {
      if (status === 200 && (body.includes("<title>phpinfo()</title>") || body.includes("PHP Version") && body.includes("Configuration File (php.ini) Path"))) {
        return "Script /info.php p\xFAblico contendo informa\xE7\xF5es completas do ambiente PHP.";
      }
      return null;
    }
  },
  {
    path: "/.user.ini",
    id: "PHP_USER_INI_EXPOSED",
    category: "PHP_HARDENING",
    severity: "HIGH",
    title: "Arquivo de Configura\xE7\xE3o PHP (/.user.ini) Acess\xEDvel",
    remediation: "Bloquear acesso a arquivos .user.ini e .ini no Nginx/Apache.",
    validateMatch: (status, ct, body) => {
      if (status === 200 && !ct.includes("text/html") && !body.trim().startsWith("<!DOCTYPE") && !body.trim().startsWith("<html") && /(?:display_errors|memory_limit|upload_max_filesize|open_basedir|auto_prepend_file)\s*=/i.test(body)) {
        return "Arquivo /.user.ini p\xFAblico expondo diretivas internas do interpretador PHP.";
      }
      return null;
    }
  },
  {
    path: "/.git/HEAD",
    id: "GIT_REPOSITORY_EXPOSED",
    category: "SENSITIVE_FILE",
    severity: "CRITICAL",
    title: "Reposit\xF3rio Git (/.git/HEAD) Exposto em Produ\xE7\xE3o",
    remediation: "Bloquear acesso ao diret\xF3rio /.git no servidor web (location ~ /\\.git { deny all; }).",
    validateMatch: (status, _ct, body) => {
      if (status === 200 && /^ref:\s+refs\/heads\//m.test(body.trim())) {
        return `Metadados do Git acess\xEDveis publicamente (${body.trim().slice(0, 50)}). Permite reconstru\xE7\xE3o do c\xF3digo-fonte.`;
      }
      return null;
    }
  },
  {
    path: "/.env",
    id: "DOTENV_FILE_EXPOSED",
    category: "SENSITIVE_FILE",
    severity: "CRITICAL",
    title: "Arquivo de Vari\xE1veis de Ambiente (/.env) Exposto",
    remediation: "Mover o arquivo .env para fora da pasta p\xFAblica e bloquear arquivos ocultos (dot-files).",
    validateMatch: (status, ct, body) => {
      if (status === 200 && !ct.includes("text/html") && !body.trim().startsWith("<") && /(?:APP_ENV|APP_KEY|DB_HOST|DB_PASSWORD|DATABASE_URL|AWS_ACCESS_KEY_ID|JWT_SECRET|STRIPE_SECRET)\s*=/i.test(body)) {
        return "Arquivo /.env p\xFAblico contendo chaves de configura\xE7\xE3o e credenciais de banco/API.";
      }
      return null;
    }
  },
  {
    path: "/actuator/health",
    id: "SPRING_ACTUATOR_EXPOSED",
    category: "DEBUG_INTERFACE",
    severity: "MEDIUM",
    title: "Endpoint Spring Boot Actuator (/actuator/health) Exposto",
    remediation: "Restringir management.endpoints.web.exposure.include no application.properties e exigir autentica\xE7\xE3o.",
    validateMatch: (status, ct, body) => {
      if (status === 200 && (ct.includes("application/json") || ct.includes("spring-boot.actuator")) && /"status"\s*:\s*"(UP|DOWN|OUT_OF_SERVICE)"/i.test(body)) {
        return "Spring Boot Actuator respondendo publicamente sem autentica\xE7\xE3o.";
      }
      return null;
    }
  },
  {
    path: "/openapi.json",
    id: "OPENAPI_SCHEMA_EXPOSED",
    category: "DEBUG_INTERFACE",
    severity: "LOW",
    title: "Especifica\xE7\xE3o de API (/openapi.json) P\xFAblica em Produ\xE7\xE3o",
    remediation: "Restringir a documenta\xE7\xE3o Swagger/OpenAPI a redes internas ou exigir autentica\xE7\xE3o em produ\xE7\xE3o.",
    validateMatch: (status, ct, body) => {
      if (status === 200 && ct.includes("json") && /"(?:openapi|swagger)"\s*:\s*"[23]\./.test(body)) {
        return "Esquema completo de rotas OpenAPI/Swagger exposto publicamente.";
      }
      return null;
    }
  },
  {
    path: "/server-status",
    id: "APACHE_SERVER_STATUS_EXPOSED",
    category: "DEBUG_INTERFACE",
    severity: "HIGH",
    title: "M\xF3dulo Apache mod_status (/server-status) P\xFAblico",
    remediation: "Restringir o Location /server-status no Apache apenas para localhost (Require local).",
    validateMatch: (status, _ct, body) => {
      if (status === 200 && body.includes("Apache Server Status for") && body.includes("Server uptime:")) {
        return "Painel Apache mod_status p\xFAblico revelando IPs de clientes e URLs internas em processamento.";
      }
      return null;
    }
  },
  {
    path: "/wp-json/wp/v2/users",
    id: "WORDPRESS_REST_USERS_EXPOSED",
    category: "PHP_HARDENING",
    severity: "MEDIUM",
    title: "WordPress REST API (/wp-json/wp/v2/users) Expondo Lista de Usu\xE1rios",
    remediation: "Restringir o endpoint /wp-json/wp/v2/users via filtro rest_endpoints no functions.php ou regra de WAF.",
    validateMatch: (status, ct, body) => {
      if (status === 200 && ct.includes("json") && body.includes('"slug":') && body.includes('"id":')) {
        return "Endpoint REST API /wp-json/wp/v2/users p\xFAblico permitindo enumera\xE7\xE3o de logins de administradores/autores.";
      }
      return null;
    }
  }
];
async function analyzePhpAndWebVulnerabilities(targetUrl) {
  const start = Date.now();
  const normalizedUrl = targetUrl.startsWith("http") ? targetUrl : `https://${targetUrl}`;
  const parsedUrl = new URL(normalizedUrl);
  const baseOrigin = parsedUrl.origin;
  let phpDetected = false;
  let phpVersion = null;
  let phpIsEol = false;
  let osHint = "UNKNOWN";
  let serverBanner = "Hidden / Not Disclosed";
  let poweredByBanner = "Hidden / Not Disclosed";
  let securityTxtPresent = false;
  const { db: threatDb } = loadThreatIntelDb();
  const cveFindings = [];
  const exposureFindings = [];
  try {
    const mainRes = await fetch(normalizedUrl, {
      method: "GET",
      redirect: "follow",
      headers: {
        "User-Agent": "ChimeraGuard-SecurityAuditor/1.5 (+https://chimera-guard.vercel.app)",
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
      },
      signal: AbortSignal.timeout(5e3)
    });
    const serverHdr = mainRes.headers.get("server") || "";
    const poweredByHdr = mainRes.headers.get("x-powered-by") || "";
    const setCookieHdr = mainRes.headers.get("set-cookie") || "";
    const debugTokenHdr = mainRes.headers.get("x-debug-token") || mainRes.headers.get("x-debug-token-link") || "";
    const aspnetVerHdr = mainRes.headers.get("x-aspnet-version") || "";
    if (serverHdr) serverBanner = serverHdr;
    if (poweredByHdr) poweredByBanner = poweredByHdr;
    const combinedHeaders = `${serverHdr} ${poweredByHdr}`;
    if (/(?:Win32|Win64|Windows|Microsoft-IIS)/i.test(combinedHeaders)) {
      osHint = "WINDOWS";
    } else if (/(?:Ubuntu|Debian|CentOS|Red Hat|Fedora|Unix|Alpine|FreeBSD)/i.test(combinedHeaders)) {
      osHint = "LINUX_UNIX";
    }
    const phpVerMatch = combinedHeaders.match(/PHP\/(\d+\.\d+\.\d+)/i);
    if (phpVerMatch) {
      phpDetected = true;
      phpVersion = phpVerMatch[1];
      exposureFindings.push({
        id: "PHP_VERSION_EXPOSED",
        category: "PHP_HARDENING",
        severity: "MEDIUM",
        pathOrHeader: `X-Powered-By / Server: PHP/${phpVersion}`,
        title: "Exposi\xE7\xE3o Expl\xEDcita de Vers\xE3o do Runtime PHP",
        evidence: `O servidor anuncia 'PHP/${phpVersion}' nos cabe\xE7alhos HTTP, facilitando o mapeamento automatizado de CVEs.`,
        remediation: "Definir 'expose_php = Off' no arquivo php.ini para ocultar o cabe\xE7alho X-Powered-By."
      });
      const phpEval = evaluatePhpVersionVulnerabilities(phpVersion, { threatDb });
      phpIsEol = phpEval.isEol;
      cveFindings.push(...phpEval.cves);
      if (phpIsEol) {
        exposureFindings.push({
          id: "PHP_EOL_VERSION",
          category: "PHP_HARDENING",
          severity: "HIGH",
          pathOrHeader: `PHP/${phpVersion}`,
          title: `Vers\xE3o do PHP em Fim de Vida \xDAtil (End-of-Life: ${phpVersion})`,
          evidence: `A vers\xE3o PHP ${phpVersion} n\xE3o recebe mais atualiza\xE7\xF5es oficiais de seguran\xE7a da PHP Foundation.`,
          remediation: "Planejar atualiza\xE7\xE3o imediata do runtime para PHP 8.3.x ou PHP 8.4.x."
        });
      }
    } else if (/PHPSESSID/i.test(setCookieHdr) || /\.php(?:\?|$)/i.test(normalizedUrl) || /\bPHP\b/i.test(combinedHeaders)) {
      phpDetected = true;
    }
    if (/PHPSESSID=/i.test(setCookieHdr)) {
      const hasHttpOnly = /HttpOnly/i.test(setCookieHdr);
      const hasSecure = /Secure/i.test(setCookieHdr);
      if (!hasHttpOnly || !hasSecure) {
        exposureFindings.push({
          id: "PHP_SESSION_COOKIE_INSECURE",
          category: "PHP_HARDENING",
          severity: "HIGH",
          pathOrHeader: "Set-Cookie: PHPSESSID",
          title: "Cookie de Sess\xE3o PHPSESSID sem Flags de Blindagem",
          evidence: `O cookie PHPSESSID foi emitido sem ${!hasHttpOnly ? "session.cookie_httponly" : ""} ${!hasSecure ? "session.cookie_secure" : ""}.`.trim(),
          remediation: "Configurar 'session.cookie_httponly = 1', 'session.cookie_secure = 1' e 'session.cookie_samesite = Lax' no php.ini."
        });
      }
    }
    if (phpDetected) {
      exposureFindings.push({
        id: "PHP_SESSION_UPLOAD_PROGRESS_ZERO_DAY",
        category: "PHP_HARDENING",
        severity: "HIGH",
        pathOrHeader: "php.ini: session.upload_progress.enabled",
        title: "Mitiga\xE7\xE3o Cr\xEDtica: Desativar session.upload_progress (CVE-2026-115560 & PHP2Shell)",
        evidence: "O PHP mant\xE9m 'session.upload_progress.enabled = On' por padr\xE3o, permitindo inicializa\xE7\xE3o de arquivos tempor\xE1rios de sess\xE3o no disco e vetor de RCE em CVE-2026-115560.",
        remediation: "Definir 'session.upload_progress.enabled = Off' e 'session.upload_progress.cleanup = On' no php.ini para neutralizar o vetor at\xE9 a publica\xE7\xE3o de patch oficial."
      });
    }
    const serverCves = evaluateServerBannerVulnerabilities(serverHdr, poweredByHdr, { threatDb });
    cveFindings.push(...serverCves);
    if (debugTokenHdr) {
      exposureFindings.push({
        id: "SYMFONY_LARAVEL_PROFILER_EXPOSED",
        category: "DEBUG_INTERFACE",
        severity: "HIGH",
        pathOrHeader: `X-Debug-Token: ${debugTokenHdr}`,
        title: "Profiler de Depura\xE7\xE3o (Symfony/Laravel) Ativo em Produ\xE7\xE3o",
        evidence: `Cabe\xE7alho X-Debug-Token detectado (${debugTokenHdr}), indicando modo APP_DEBUG ativo.`,
        remediation: "Desativar o modo debug em produ\xE7\xE3o (APP_ENV=prod / APP_DEBUG=false)."
      });
    }
    if (aspnetVerHdr) {
      exposureFindings.push({
        id: "ASPNET_VERSION_EXPOSED",
        category: "VERSION_DISCLOSURE",
        severity: "LOW",
        pathOrHeader: `X-AspNet-Version: ${aspnetVerHdr}`,
        title: "Vazamento de Vers\xE3o do .NET Framework",
        evidence: `O cabe\xE7alho X-AspNet-Version revela a vers\xE3o exata da stack (${aspnetVerHdr}).`,
        remediation: 'Adicionar <httpRuntime enableVersionHeader="false" /> no arquivo web.config.'
      });
    }
    if (/Next\.js/i.test(poweredByHdr)) {
      exposureFindings.push({
        id: "NEXTJS_POWERED_BY_EXPOSED",
        category: "VERSION_DISCLOSURE",
        severity: "LOW",
        pathOrHeader: `X-Powered-By: ${poweredByHdr}`,
        title: "Cabe\xE7alho X-Powered-By: Next.js Exposto",
        evidence: "A aplica\xE7\xE3o anuncia explicitamente o uso de Next.js. Certifique-se de estar em vers\xE3o >= 14.2.25 ou >= 15.2.3 (mitiga\xE7\xE3o contra CVE-2025-29927) e remover o cabe\xE7alho.",
        remediation: "Configurar 'poweredByHeader: false' no arquivo next.config.js e bloquear o cabe\xE7alho x-middleware-subrequest no proxy reverso."
      });
    }
    const mainBody = await mainRes.text();
    if (/\/wp-content\/|\/wp-includes\/|wp-json|<meta[^>]+name=["']generator["'][^>]+content=["']WordPress/i.test(mainBody)) {
      phpDetected = true;
      const pluginMatches = mainBody.matchAll(/\/wp-content\/plugins\/([a-zA-Z0-9_-]+)/gi);
      const foundPlugins = Array.from(new Set(Array.from(pluginMatches, (m) => m[1])));
      if (foundPlugins.length > 0) {
        exposureFindings.push({
          id: "WORDPRESS_PLUGINS_ENUMERATED",
          category: "VERSION_DISCLOSURE",
          severity: "LOW",
          pathOrHeader: "/wp-content/plugins/",
          title: `Plugins do WordPress Identificados no HTML (${foundPlugins.length} ativos)`,
          evidence: `Plugins mapeados publicamente: ${foundPlugins.slice(0, 10).join(", ")}${foundPlugins.length > 10 ? "..." : ""}.`,
          remediation: "Manter todos os plugins atualizados com os patches mais recentes e auditar permiss\xF5es de arquivos."
        });
      }
    }
    if (/(?:<b>Fatal error<\/b>:|<b>Warning<\/b>:|<b>Parse error<\/b>:).*? in <b>.*?(?:\.php)<\/b> on line <b>\d+<\/b>/i.test(mainBody)) {
      phpDetected = true;
      exposureFindings.push({
        id: "PHP_DISPLAY_ERRORS_ENABLED",
        category: "PHP_HARDENING",
        severity: "HIGH",
        pathOrHeader: normalizedUrl,
        title: "Diretiva display_errors Ativa (Vazamento de Caminhos e Stack Trace PHP)",
        evidence: "A resposta HTML cont\xE9m mensagens nativas de erro do PHP revelando caminhos internos do sistema de arquivos.",
        remediation: "Definir 'display_errors = Off' e 'log_errors = On' no arquivo php.ini de produ\xE7\xE3o."
      });
    }
    if (/<title>Index of \//i.test(mainBody)) {
      exposureFindings.push({
        id: "DIRECTORY_LISTING_ENABLED",
        category: "DIRECTORY_LISTING",
        severity: "HIGH",
        pathOrHeader: normalizedUrl,
        title: "Listagem Autom\xE1tica de Diret\xF3rios (Directory Indexing) Ativa",
        evidence: "O servidor retorna '<title>Index of /', permitindo navegar pelos arquivos internos.",
        remediation: "Desativar autoindex ('Options -Indexes' no Apache ou 'autoindex off;' no Nginx)."
      });
    }
  } catch {
  }
  const probePromises = SAFE_EXPOSURE_PROBES.map(async (probe) => {
    try {
      const probeUrl = `${baseOrigin}${probe.path}`;
      const res = await fetch(probeUrl, {
        method: "GET",
        redirect: "manual",
        // Evita seguir redirects para páginas de login ou home (anti-falso-positivo)
        headers: {
          "User-Agent": "ChimeraGuard-SecurityAuditor/1.5 (+https://chimera-guard.vercel.app)"
        },
        signal: AbortSignal.timeout(3500)
      });
      if (res.status === 200) {
        const ct = (res.headers.get("content-type") || "").toLowerCase();
        const text = (await res.text()).slice(0, 8192);
        const evidence = probe.validateMatch(res.status, ct, text);
        if (evidence) {
          if (probe.category === "PHP_HARDENING") phpDetected = true;
          exposureFindings.push({
            id: probe.id,
            category: probe.category,
            severity: probe.severity,
            pathOrHeader: probe.path,
            title: probe.title,
            evidence,
            remediation: probe.remediation
          });
        }
      }
    } catch {
    }
  });
  const securityTxtPromise = (async () => {
    try {
      const res = await fetch(`${baseOrigin}/.well-known/security.txt`, {
        method: "GET",
        redirect: "manual",
        headers: {
          "User-Agent": "ChimeraGuard-SecurityAuditor/1.5 (+https://chimera-guard.vercel.app)"
        },
        signal: AbortSignal.timeout(3500)
      });
      if (res.status === 200) {
        const text = await res.text();
        if (/^Contact:/im.test(text)) {
          securityTxtPresent = true;
          if (!/^Expires:/im.test(text)) {
            exposureFindings.push({
              id: "SECURITY_TXT_MISSING_EXPIRES",
              category: "RFC_COMPLIANCE",
              severity: "LOW",
              pathOrHeader: "/.well-known/security.txt",
              title: "Arquivo security.txt sem Diretiva Obrigat\xF3ria Expires (RFC 9116)",
              evidence: "O arquivo /.well-known/security.txt existe, mas n\xE3o cont\xE9m o campo Expires exigido pela RFC 9116.",
              remediation: "Adicionar a diretiva 'Expires: 2027-12-31T23:59:59.000Z' no arquivo security.txt."
            });
          }
          return;
        }
      }
      exposureFindings.push({
        id: "SECURITY_TXT_MISSING",
        category: "RFC_COMPLIANCE",
        severity: "INFO",
        pathOrHeader: "/.well-known/security.txt",
        title: "Pol\xEDtica de Divulga\xE7\xE3o de Vulnerabilidades (security.txt - RFC 9116) Ausente",
        evidence: "O dom\xEDnio n\xE3o publica o arquivo padronizado /.well-known/security.txt para contato de seguran\xE7a.",
        remediation: "Criar o arquivo /.well-known/security.txt com as diretivas Contact: e Expires: conforme a RFC 9116."
      });
    } catch {
    }
  })();
  await Promise.all([...probePromises, securityTxtPromise]);
  let riskScore = 0;
  for (const cve of cveFindings) {
    if (cve.severity === "CRITICAL") riskScore += 45;
    else if (cve.severity === "HIGH") riskScore += 25;
    else if (cve.severity === "MEDIUM") riskScore += 15;
    else riskScore += 5;
    if (cve.inCisaKev) riskScore += 15;
  }
  for (const exp of exposureFindings) {
    if (exp.severity === "CRITICAL") riskScore += 40;
    else if (exp.severity === "HIGH") riskScore += 25;
    else if (exp.severity === "MEDIUM") riskScore += 12;
    else if (exp.severity === "LOW") riskScore += 5;
  }
  riskScore = Math.min(100, riskScore);
  let securityGrade = "A+";
  if (riskScore === 0) securityGrade = "A+";
  else if (riskScore <= 10) securityGrade = "A";
  else if (riskScore <= 25) securityGrade = "B";
  else if (riskScore <= 50) securityGrade = "C";
  else if (riskScore <= 75) securityGrade = "D";
  else securityGrade = "F";
  let overallStatus = "SECURE";
  if (riskScore >= 60 || cveFindings.some((c) => c.severity === "CRITICAL" || c.inCisaKev) || exposureFindings.some((e) => e.severity === "CRITICAL")) {
    overallStatus = "CRITICAL";
  } else if (riskScore >= 30 || cveFindings.length > 0) {
    overallStatus = "VULNERABLE";
  } else if (riskScore > 0) {
    overallStatus = "WARNING";
  }
  return {
    targetUrl: normalizedUrl,
    phpDetected,
    phpVersion,
    phpIsEol,
    osHint,
    serverBanner,
    poweredByBanner,
    cveFindings,
    exposureFindings,
    securityTxtPresent,
    riskScore,
    securityGrade,
    overallStatus,
    remediationConfig: {
      phpIni: `; Blindagem Recomendada php.ini (ChimeraGuard 2026)
expose_php = Off
display_errors = Off
display_startup_errors = Off
log_errors = On
allow_url_include = Off
allow_url_fopen = Off
cgi.force_redirect = 1
session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = "Lax"
session.use_strict_mode = 1
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,show_source,phpinfo`,
      nginxConf: `# Blindagem Nginx contra PHP-CGI Argument Injection (CVE-2024-4577) e Arquivos Sens\xEDveis
server_tokens off;
location ~ /\\.(?!well-known).* {
    deny all;
    access_log off;
    log_not_found off;
}
location ~* /(?:phpinfo|info|test)\\.php$ {
    deny all;
}
if ($query_string ~* "%ad") {
    return 403;
}`,
      apacheConf: `# Blindagem Apache (.htaccess / httpd.conf) contra CVE-2024-4577
ServerTokens Prod
ServerSignature Off
Options -Indexes
RewriteEngine On
RewriteCond %{QUERY_STRING} ^%ad [NC]
RewriteRule .* - [F,L]
<FilesMatch "^\\.(env|git|user\\.ini)|^(phpinfo|info)\\.php$">
    Require all denied
</FilesMatch>`
    },
    durationMs: Date.now() - start
  };
}

// src/lib/security/dependency-supply-chain-analyzer.ts
import fs9 from "node:fs";
import path9 from "node:path";

// src/lib/security/epss-vex-analyzer.ts
import fs8 from "node:fs";
import path8 from "node:path";
var EPSS_API_BASE = "https://api.first.org/data/v1/epss";
var EPSS_CACHE_TTL_MS = 24 * 60 * 60 * 1e3;
var EPSS_CHUNK_SIZE = 50;
function readEpssCache(cachePath) {
  try {
    if (!fs8.existsSync(cachePath)) {
      return { updatedAt: 0, scores: {} };
    }
    const parsed = JSON.parse(fs8.readFileSync(cachePath, "utf8"));
    if (!parsed || typeof parsed !== "object" || !parsed.scores) {
      return { updatedAt: 0, scores: {} };
    }
    return {
      updatedAt: typeof parsed.updatedAt === "number" ? parsed.updatedAt : 0,
      scores: parsed.scores
    };
  } catch {
    return { updatedAt: 0, scores: {} };
  }
}
function writeEpssCache(cachePath, payload) {
  try {
    fs8.mkdirSync(path8.dirname(cachePath), { recursive: true });
    fs8.writeFileSync(cachePath, JSON.stringify(payload, null, 2), "utf8");
  } catch {
  }
}
async function fetchEpssScores(cveIds, options) {
  const normalized = Array.from(
    new Set(
      cveIds.map((id) => id.trim().toUpperCase()).filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id))
    )
  );
  const result = /* @__PURE__ */ new Map();
  if (normalized.length === 0) return result;
  const cacheDir = options?.cacheDir ?? path8.join(process.cwd(), ".chimeraguard", "cache");
  const cachePath = path8.join(cacheDir, "epss-cache.json");
  const now = options?.nowMs ?? Date.now();
  const cache = readEpssCache(cachePath);
  const cacheFresh = now - cache.updatedAt < EPSS_CACHE_TTL_MS;
  const missing = [];
  for (const cve of normalized) {
    const cached = cache.scores[cve];
    if (cached && cacheFresh) {
      result.set(cve, cached);
    } else if (options?.offline && cached) {
      result.set(cve, cached);
    } else {
      missing.push(cve);
    }
  }
  if (options?.offline || missing.length === 0) {
    return result;
  }
  const fetchFn = options?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchFn !== "function") {
    return result;
  }
  const timeoutMs = options?.timeoutMs ?? 8e3;
  let updatedCache = false;
  for (let i = 0; i < missing.length; i += EPSS_CHUNK_SIZE) {
    const chunk = missing.slice(i, i + EPSS_CHUNK_SIZE);
    const url = `${EPSS_API_BASE}?cve=${encodeURIComponent(chunk.join(","))}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const resp = await fetchFn(url, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: controller.signal
      });
      if (!resp.ok) continue;
      const body = await resp.json();
      if (!Array.isArray(body.data)) continue;
      for (const row of body.data) {
        const cve = String(row.cve ?? "").trim().toUpperCase();
        const epss = Number(row.epss);
        const percentile = Number(row.percentile);
        if (!/^CVE-\d{4}-\d{4,}$/.test(cve) || !Number.isFinite(epss)) continue;
        const score = {
          cve,
          epss,
          percentile: Number.isFinite(percentile) ? percentile : 0,
          ...row.date ? { date: row.date } : {}
        };
        result.set(cve, score);
        cache.scores[cve] = score;
        updatedCache = true;
      }
    } catch {
    } finally {
      clearTimeout(timer);
    }
  }
  if (updatedCache) {
    cache.updatedAt = now;
    writeEpssCache(cachePath, cache);
  }
  return result;
}
function normalizeVexStatus(raw) {
  if (typeof raw !== "string") return null;
  const s = raw.trim().toLowerCase();
  if (s === "not_affected" || s === "affected" || s === "fixed" || s === "under_investigation") {
    return s;
  }
  return null;
}
function extractProductIdentifiers(rawProducts) {
  if (!Array.isArray(rawProducts)) return [];
  const out = [];
  for (const item of rawProducts) {
    if (typeof item === "string") {
      out.push(item.trim());
    } else if (item && typeof item === "object") {
      const rec = item;
      if (typeof rec["@id"] === "string") out.push(rec["@id"].trim());
      if (typeof rec.id === "string") out.push(rec.id.trim());
      if (typeof rec.name === "string") out.push(rec.name.trim());
      const identifiers = rec.identifiers;
      if (identifiers && typeof identifiers.purl === "string") {
        out.push(identifiers.purl.trim());
      }
    }
  }
  return out.filter((x) => x.length > 0);
}
function extractVulnerabilityId(rawVuln) {
  if (typeof rawVuln === "string") return rawVuln.trim().toUpperCase();
  if (rawVuln && typeof rawVuln === "object") {
    const rec = rawVuln;
    if (typeof rec.name === "string") return rec.name.trim().toUpperCase();
    if (typeof rec["@id"] === "string") {
      const val = rec["@id"].trim();
      const tail = val.split("/").pop() ?? val;
      return tail.toUpperCase();
    }
    if (typeof rec.id === "string") return rec.id.trim().toUpperCase();
  }
  return "";
}
function loadOpenVexStatements(targetDir = process.cwd(), explicitPath) {
  const candidates = explicitPath ? [path8.resolve(targetDir, explicitPath)] : [
    path8.resolve(targetDir, ".chimeraguard", "vex.json"),
    path8.resolve(targetDir, "openvex.json")
  ];
  const statements = [];
  for (const filePath of candidates) {
    if (!fs8.existsSync(filePath)) continue;
    try {
      const parsed = JSON.parse(fs8.readFileSync(filePath, "utf8"));
      if (!Array.isArray(parsed.statements)) continue;
      for (const raw of parsed.statements) {
        const status = normalizeVexStatus(raw.status);
        const vulnerability = extractVulnerabilityId(raw.vulnerability);
        if (!status || !vulnerability) continue;
        statements.push({
          vulnerability,
          products: extractProductIdentifiers(raw.products),
          status,
          ...typeof raw.justification === "string" ? { justification: raw.justification } : {},
          ...typeof raw.impact_statement === "string" ? { impactStatement: raw.impact_statement } : typeof raw.impactStatement === "string" ? { impactStatement: raw.impactStatement } : {},
          ...typeof raw.timestamp === "string" ? { timestamp: raw.timestamp } : {}
        });
      }
    } catch {
    }
  }
  return statements;
}
function productMatchesPackage(product, packageName, ecosystem) {
  const p = product.toLowerCase();
  const pkg = packageName.toLowerCase();
  if (p === pkg) return true;
  if (p.startsWith(`${pkg}@`)) return true;
  if (p.startsWith("pkg:")) {
    const decoded = decodeURIComponent(p);
    const slashIdx = decoded.indexOf("/");
    if (slashIdx !== -1) {
      const ecoPart = decoded.slice(4, slashIdx);
      const rest = decoded.slice(slashIdx + 1).split("@")[0];
      if (ecosystem && ecoPart !== ecosystem.toLowerCase()) {
        return false;
      }
      return rest === pkg;
    }
  }
  return false;
}
function matchVexStatement(vuln, statements) {
  if (statements.length === 0) return null;
  const candidateIds = new Set(
    [vuln.id, ...vuln.aliases ?? [], ...vuln.cveIds ?? []].map((x) => x.trim().toUpperCase()).filter(Boolean)
  );
  for (const stmt of statements) {
    if (!candidateIds.has(stmt.vulnerability.toUpperCase())) continue;
    if (stmt.products.length === 0) return stmt;
    if (stmt.products.some((prod) => productMatchesPackage(prod, vuln.packageName, vuln.ecosystem))) {
      return stmt;
    }
  }
  return null;
}

// src/lib/security/dependency-supply-chain-analyzer.ts
var OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch";
var OSV_VULN_BASE_URL = "https://api.osv.dev/v1/vulns";
var OSV_CACHE_TTL_MS = 24 * 60 * 60 * 1e3;
var MAX_OSV_DETAILS_PER_RUN = 60;
function parsePackageLockJson(content, sourceFile = "package-lock.json") {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  const results = [];
  const seen = /* @__PURE__ */ new Set();
  if (parsed.packages && typeof parsed.packages === "object") {
    const packages = parsed.packages;
    const rootPkg = packages[""] || {};
    const directDeps = /* @__PURE__ */ new Set([
      ...Object.keys(rootPkg.dependencies || {}),
      ...Object.keys(rootPkg.devDependencies || {}),
      ...Object.keys(rootPkg.optionalDependencies || {})
    ]);
    for (const [pkgPath, meta] of Object.entries(packages)) {
      if (pkgPath === "" || !meta || typeof meta !== "object") continue;
      if (meta.link === true) continue;
      const version = typeof meta.version === "string" ? meta.version : "";
      if (!version) continue;
      const segments = pkgPath.split("node_modules/");
      const rawName = segments[segments.length - 1];
      if (!rawName) continue;
      const name = typeof meta.name === "string" ? meta.name : rawName;
      const isDirect = segments.length === 2 && directDeps.has(name);
      const isDev = meta.dev === true || meta.devOptional === true;
      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      results.push({
        name,
        version,
        ecosystem: "npm",
        isDev,
        isDirect,
        sourceFile,
        resolvedUrl: typeof meta.resolved === "string" ? meta.resolved : void 0,
        integrity: typeof meta.integrity === "string" ? meta.integrity : void 0
      });
    }
    return results;
  }
  const walkV1 = (depsMap, depth) => {
    for (const [name, meta] of Object.entries(depsMap)) {
      if (!meta || typeof meta !== "object") continue;
      const version = typeof meta.version === "string" ? meta.version : "";
      if (version) {
        const key = `${name}@${version}`;
        if (!seen.has(key)) {
          seen.add(key);
          results.push({
            name,
            version,
            ecosystem: "npm",
            isDev: meta.dev === true,
            isDirect: depth === 0,
            sourceFile,
            resolvedUrl: typeof meta.resolved === "string" ? meta.resolved : void 0,
            integrity: typeof meta.integrity === "string" ? meta.integrity : void 0
          });
        }
      }
      if (meta.dependencies && typeof meta.dependencies === "object") {
        walkV1(meta.dependencies, depth + 1);
      }
    }
  };
  if (parsed.dependencies && typeof parsed.dependencies === "object") {
    walkV1(parsed.dependencies, 0);
  }
  return results;
}
function parsePnpmLockYaml(content, sourceFile = "pnpm-lock.yaml") {
  const results = [];
  const seen = /* @__PURE__ */ new Set();
  const lines = content.split(/\r?\n/);
  let inPackages = false;
  for (const rawLine of lines) {
    if (/^packages:\s*$/.test(rawLine)) {
      inPackages = true;
      continue;
    }
    if (inPackages && /^[a-zA-Z0-9_-]+:\s*/.test(rawLine)) {
      break;
    }
    if (!inPackages) continue;
    const match = rawLine.match(/^\s{2,4}['"]?\/?((?:@[^/@'"\s]+\/)?[^@'"\s(]+)@([^('"：\s:]+)(?:\([^)]*\))?['"]?:\s*$/);
    if (!match) continue;
    const name = match[1];
    const version = match[2];
    if (!name || !version || version.startsWith("link:") || version.startsWith("file:")) continue;
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push({
      name,
      version,
      ecosystem: "npm",
      isDev: false,
      isDirect: false,
      sourceFile
    });
  }
  return results;
}
function parseYarnLock(content, sourceFile = "yarn.lock") {
  const results = [];
  const seen = /* @__PURE__ */ new Set();
  const lines = content.split(/\r?\n/);
  let currentNames = [];
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (!rawLine.startsWith(" ") && !rawLine.startsWith("	") && trimmed.endsWith(":")) {
      const header = trimmed.slice(0, -1);
      const specs = header.split(",").map((s) => s.trim().replace(/^['"]|['"]$/g, ""));
      const names = /* @__PURE__ */ new Set();
      for (const spec of specs) {
        if (spec === "__metadata") continue;
        const berryIdx = spec.indexOf("@npm:");
        if (berryIdx > 0) {
          names.add(spec.slice(0, berryIdx));
        } else {
          const atIdx = spec.lastIndexOf("@");
          if (atIdx > 0) {
            names.add(spec.slice(0, atIdx));
          }
        }
      }
      currentNames = Array.from(names);
      continue;
    }
    if (currentNames.length > 0) {
      const verMatch = trimmed.match(/^version(?::\s*|\s+)["']?([^"'\s]+)["']?$/);
      if (verMatch) {
        const version = verMatch[1];
        for (const name of currentNames) {
          const key = `${name}@${version}`;
          if (!seen.has(key)) {
            seen.add(key);
            results.push({
              name,
              version,
              ecosystem: "npm",
              isDev: false,
              isDirect: false,
              sourceFile
            });
          }
        }
        currentNames = [];
      }
    }
  }
  return results;
}
function parseRequirementsTxt(content, sourceFile = "requirements.txt") {
  const results = [];
  const seen = /* @__PURE__ */ new Set();
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;
    const match = line.match(/^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*===\s*([^\s;]+)|^([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*==\s*([^\s;]+)/);
    if (!match) continue;
    const name = match[1] || match[3];
    const version = match[2] || match[4];
    if (!name || !version) continue;
    const key = `${name.toLowerCase()}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push({
      name,
      version,
      ecosystem: "PyPI",
      isDev: false,
      isDirect: true,
      sourceFile
    });
  }
  return results;
}
function parseComposerLock(content, sourceFile = "composer.lock") {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    return [];
  }
  const results = [];
  const addPackages = (list, isDev) => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const pkg = item;
      const name = typeof pkg.name === "string" ? pkg.name : "";
      const rawVer = typeof pkg.version === "string" ? pkg.version : "";
      if (!name || !rawVer) continue;
      const version = rawVer.replace(/^v/i, "");
      results.push({
        name,
        version,
        ecosystem: "Packagist",
        isDev,
        isDirect: false,
        sourceFile
      });
    }
  };
  addPackages(parsed.packages, false);
  addPackages(parsed["packages-dev"], true);
  return results;
}
function parseGoMod(content, sourceFile = "go.mod") {
  const results = [];
  const seen = /* @__PURE__ */ new Set();
  const lines = content.split(/\r?\n/);
  let inRequireBlock = false;
  for (const rawLine of lines) {
    const line = rawLine.split("//")[0].trim();
    if (!line) continue;
    if (/^require\s*\($/.test(line)) {
      inRequireBlock = true;
      continue;
    }
    if (inRequireBlock && line === ")") {
      inRequireBlock = false;
      continue;
    }
    let match = null;
    if (inRequireBlock) {
      match = line.match(/^([^\s]+)\s+(v[^\s]+)$/);
    } else if (line.startsWith("require ")) {
      match = line.match(/^require\s+([^\s]+)\s+(v[^\s]+)$/);
    }
    if (!match) continue;
    const name = match[1];
    const version = match[2];
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push({
      name,
      version,
      ecosystem: "Go",
      isDev: false,
      isDirect: !rawLine.includes("// indirect"),
      sourceFile
    });
  }
  return results;
}
function extractProjectDependencies(targetDir, includeDev = true) {
  const absDir = path9.resolve(targetDir);
  const dependencies = [];
  const lockfilesAnalyzed = [];
  const pkgJsonPath = path9.join(absDir, "package.json");
  const pkgLockPath = path9.join(absDir, "package-lock.json");
  const pnpmLockPath = path9.join(absDir, "pnpm-lock.yaml");
  const yarnLockPath = path9.join(absDir, "yarn.lock");
  const reqTxtPath = path9.join(absDir, "requirements.txt");
  const composerLockPath = path9.join(absDir, "composer.lock");
  const goModPath = path9.join(absDir, "go.mod");
  const hasJsManifest = fs9.existsSync(pkgJsonPath);
  let hasJsLockfile = false;
  if (fs9.existsSync(pkgLockPath)) {
    hasJsLockfile = true;
    lockfilesAnalyzed.push("package-lock.json");
    dependencies.push(
      ...parsePackageLockJson(fs9.readFileSync(pkgLockPath, "utf-8"), "package-lock.json")
    );
  } else if (fs9.existsSync(pnpmLockPath)) {
    hasJsLockfile = true;
    lockfilesAnalyzed.push("pnpm-lock.yaml");
    dependencies.push(
      ...parsePnpmLockYaml(fs9.readFileSync(pnpmLockPath, "utf-8"), "pnpm-lock.yaml")
    );
  } else if (fs9.existsSync(yarnLockPath)) {
    hasJsLockfile = true;
    lockfilesAnalyzed.push("yarn.lock");
    dependencies.push(
      ...parseYarnLock(fs9.readFileSync(yarnLockPath, "utf-8"), "yarn.lock")
    );
  } else if (hasJsManifest) {
    try {
      const pkg = JSON.parse(fs9.readFileSync(pkgJsonPath, "utf-8"));
      const addFromManifest = (map, isDev) => {
        if (!map) return;
        for (const [name, rawRange] of Object.entries(map)) {
          const clean = rawRange.replace(/^[\^~>=<\s]+/, "").trim();
          if (/^\d+\.\d+\.\d+/.test(clean)) {
            dependencies.push({
              name,
              version: clean,
              ecosystem: "npm",
              isDev,
              isDirect: true,
              sourceFile: "package.json"
            });
          }
        }
      };
      addFromManifest(pkg.dependencies, false);
      addFromManifest(pkg.devDependencies, true);
    } catch {
    }
  }
  if (fs9.existsSync(reqTxtPath)) {
    lockfilesAnalyzed.push("requirements.txt");
    dependencies.push(
      ...parseRequirementsTxt(fs9.readFileSync(reqTxtPath, "utf-8"), "requirements.txt")
    );
  }
  if (fs9.existsSync(composerLockPath)) {
    lockfilesAnalyzed.push("composer.lock");
    dependencies.push(
      ...parseComposerLock(fs9.readFileSync(composerLockPath, "utf-8"), "composer.lock")
    );
  }
  if (fs9.existsSync(goModPath)) {
    lockfilesAnalyzed.push("go.mod");
    dependencies.push(
      ...parseGoMod(fs9.readFileSync(goModPath, "utf-8"), "go.mod")
    );
  }
  const filtered = includeDev ? dependencies : dependencies.filter((d) => !d.isDev);
  const ecosystems = Array.from(new Set(filtered.map((d) => d.ecosystem)));
  if (ecosystems.length === 0 && hasJsManifest) {
    ecosystems.push("npm");
  }
  return {
    dependencies: filtered,
    lockfilesAnalyzed,
    ecosystemsDetected: ecosystems,
    hasJsManifest,
    hasJsLockfile
  };
}
function resolveOsvCachePath(cacheDir) {
  const dir = cacheDir || path9.resolve(process.cwd(), ".chimeraguard");
  return path9.join(dir, "osv-cache.json");
}
function loadOsvCache(cacheFile) {
  try {
    if (fs9.existsSync(cacheFile)) {
      const parsed = JSON.parse(fs9.readFileSync(cacheFile, "utf-8"));
      if (parsed && typeof parsed === "object") {
        return parsed;
      }
    }
  } catch {
  }
  return {};
}
function saveOsvCache(cacheFile, store) {
  try {
    const dir = path9.dirname(cacheFile);
    if (!fs9.existsSync(dir)) {
      fs9.mkdirSync(dir, { recursive: true });
    }
    fs9.writeFileSync(cacheFile, JSON.stringify(store), "utf-8");
  } catch {
  }
}
async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let cursor = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      results[idx] = await worker(items[idx]);
    }
  });
  await Promise.all(runners);
  return results;
}
function mapScoreToSeverity(score) {
  if (score === null) return "MEDIUM";
  if (score >= 9) return "CRITICAL";
  if (score >= 7) return "HIGH";
  if (score >= 4) return "MEDIUM";
  return "LOW";
}
function parseOsvSeverity(vuln, isMalicious) {
  if (isMalicious) {
    return { severity: "CRITICAL", cvssScore: 10 };
  }
  let cvssScore = null;
  if (Array.isArray(vuln.severity)) {
    for (const s of vuln.severity) {
      if (s && typeof s === "object") {
        const rawScore = s.score;
        if (typeof rawScore === "number") {
          cvssScore = rawScore;
          break;
        }
        if (typeof rawScore === "string" && /^\d+(\.\d+)?$/.test(rawScore)) {
          cvssScore = parseFloat(rawScore);
          break;
        }
      }
    }
  }
  const dbSpec = vuln.database_specific;
  if (dbSpec && typeof dbSpec.severity === "string") {
    const raw = dbSpec.severity.toUpperCase();
    if (raw === "CRITICAL") return { severity: "CRITICAL", cvssScore: cvssScore ?? 9.5 };
    if (raw === "HIGH") return { severity: "HIGH", cvssScore: cvssScore ?? 7.8 };
    if (raw === "MODERATE" || raw === "MEDIUM") {
      return { severity: "MEDIUM", cvssScore: cvssScore ?? 5.5 };
    }
    if (raw === "LOW") return { severity: "LOW", cvssScore: cvssScore ?? 3.1 };
  }
  return {
    severity: mapScoreToSeverity(cvssScore),
    cvssScore
  };
}
function extractFixedVersion(vuln, packageName) {
  if (!Array.isArray(vuln.affected)) return null;
  for (const aff of vuln.affected) {
    if (!aff || typeof aff !== "object") continue;
    const affObj = aff;
    const pkg = affObj.package;
    if (pkg?.name && pkg.name.toLowerCase() !== packageName.toLowerCase()) continue;
    if (!Array.isArray(affObj.ranges)) continue;
    for (const range of affObj.ranges) {
      if (!range || typeof range !== "object") continue;
      const events = range.events;
      if (!Array.isArray(events)) continue;
      for (const ev of events) {
        if (ev && typeof ev === "object" && typeof ev.fixed === "string") {
          return ev.fixed;
        }
      }
    }
  }
  return null;
}
async function queryOsvVulnerabilities(deps, options) {
  const warnings = [];
  if (deps.length === 0) return { vulnerabilities: [], warnings };
  const threatDb = options?.threatDb ?? loadThreatIntelDb({ cacheDir: options?.cacheDir }).db;
  const cacheFile = resolveOsvCachePath(options?.cacheDir);
  const cache = loadOsvCache(cacheFile);
  const now = Date.now();
  const uniqueMap = /* @__PURE__ */ new Map();
  for (const dep of deps) {
    const key = `${dep.ecosystem}:${dep.name}@${dep.version}`;
    if (!uniqueMap.has(key)) uniqueMap.set(key, dep);
  }
  const vulnerabilities = [];
  const toQuery = [];
  for (const [key, dep] of uniqueMap.entries()) {
    const cached = cache[key];
    if (cached && now - cached.cachedAt < OSV_CACHE_TTL_MS) {
      for (const v of cached.vulns) {
        const kev = lookupKev([v.id, ...v.aliases, ...v.cveIds], threatDb);
        vulnerabilities.push({
          ...v,
          sourceFile: dep.sourceFile,
          inCisaKev: Boolean(kev),
          kevDateAdded: kev?.dateAdded
        });
      }
    } else {
      toQuery.push(dep);
    }
  }
  if (options?.offline) {
    if (toQuery.length > 0) {
      warnings.push(
        `Modo offline: ${toQuery.length} pacote(s) sem cache OSV local n\xE3o foram consultados remotamente.`
      );
    }
    return { vulnerabilities, warnings };
  }
  if (toQuery.length === 0) {
    return { vulnerabilities, warnings };
  }
  const fetchFn = options?.fetchImpl ?? fetch;
  const timeoutMs = options?.timeoutMs ?? 8e3;
  const batchSize = 100;
  const depToVulnIds = /* @__PURE__ */ new Map();
  const uniqueVulnIds = /* @__PURE__ */ new Set();
  for (let i = 0; i < toQuery.length; i += batchSize) {
    const slice = toQuery.slice(i, i + batchSize);
    const body = {
      queries: slice.map((d) => ({
        package: { name: d.name, ecosystem: d.ecosystem },
        version: d.version
      }))
    };
    try {
      const res = await fetchFn(OSV_QUERYBATCH_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "User-Agent": "ChimeraGuard-DepsAudit/1.6"
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs)
      });
      if (!res.ok) {
        warnings.push(`OSV querybatch retornou HTTP ${res.status}.`);
        continue;
      }
      const data = await res.json();
      const results = data.results || [];
      slice.forEach((dep, idx) => {
        const key = `${dep.ecosystem}:${dep.name}@${dep.version}`;
        const ids = (results[idx]?.vulns || []).map((v) => v.id).filter((id) => typeof id === "string" && id.length > 0);
        depToVulnIds.set(key, ids);
        ids.forEach((id) => uniqueVulnIds.add(id));
      });
    } catch (err) {
      warnings.push(
        `Falha ao consultar OSV.dev (usando an\xE1lise local): ${err instanceof Error ? err.message : String(err)}`
      );
      return { vulnerabilities, warnings };
    }
  }
  const allIds = Array.from(uniqueVulnIds);
  const idsToFetch = allIds.slice(0, MAX_OSV_DETAILS_PER_RUN);
  if (allIds.length > MAX_OSV_DETAILS_PER_RUN) {
    warnings.push(
      `${allIds.length} vulnerabilidades \xFAnicas encontradas; detalhando as primeiras ${MAX_OSV_DETAILS_PER_RUN}.`
    );
  }
  const detailsMap = /* @__PURE__ */ new Map();
  await runWithConcurrency(idsToFetch, 6, async (id) => {
    try {
      const res = await fetchFn(`${OSV_VULN_BASE_URL}/${encodeURIComponent(id)}`, {
        method: "GET",
        headers: {
          Accept: "application/json",
          "User-Agent": "ChimeraGuard-DepsAudit/1.6"
        },
        signal: AbortSignal.timeout(timeoutMs)
      });
      if (res.ok) {
        const detail = await res.json();
        detailsMap.set(id, detail);
      }
    } catch {
    }
  });
  for (const dep of toQuery) {
    const key = `${dep.ecosystem}:${dep.name}@${dep.version}`;
    const ids = depToVulnIds.get(key);
    if (!ids) continue;
    const depVulns = [];
    for (const id of ids) {
      const detail = detailsMap.get(id) || {};
      const aliases = Array.isArray(detail.aliases) ? detail.aliases.filter((a) => typeof a === "string") : [];
      const cveIds = [id, ...aliases].filter((x) => /^CVE-\d{4}-\d{4,7}$/i.test(x));
      const isMalicious = id.startsWith("MAL-") || aliases.some((a) => a.startsWith("MAL-"));
      const { severity, cvssScore } = parseOsvSeverity(detail, isMalicious);
      const kev = lookupKev([id, ...aliases], threatDb);
      const summary = typeof detail.summary === "string" && detail.summary.trim() ? detail.summary.trim() : typeof detail.details === "string" && detail.details.trim() ? detail.details.trim().slice(0, 180) : isMalicious ? `Pacote malicioso identificado no registro (${id})` : `Vulnerabilidade ${id} reportada pelo OSV.dev`;
      const references = Array.isArray(detail.references) ? detail.references.map((r) => r && typeof r === "object" ? r.url : void 0).filter((u) => typeof u === "string").slice(0, 3) : [];
      const entry = {
        id,
        aliases,
        cveIds,
        packageName: dep.name,
        installedVersion: dep.version,
        ecosystem: dep.ecosystem,
        sourceFile: dep.sourceFile,
        severity,
        cvssScore,
        isMalicious,
        inCisaKev: Boolean(kev),
        kevDateAdded: kev?.dateAdded,
        fixedVersion: extractFixedVersion(detail, dep.name),
        summary,
        references
      };
      depVulns.push(entry);
      vulnerabilities.push(entry);
    }
    cache[key] = {
      cachedAt: now,
      vulns: depVulns
    };
  }
  saveOsvCache(cacheFile, cache);
  return { vulnerabilities, warnings };
}
var LIFECYCLE_HOOKS = ["preinstall", "install", "postinstall", "prepare", "preuninstall"];
var SUSPICIOUS_SCRIPT_PATTERNS = [
  {
    id: "NPM-SCRIPT-RCE-PIPE",
    regex: /\b(?:curl|wget|fetch)\b[^|;&\n]*\|\s*(?:sh|bash|zsh|dash|pwsh|powershell|node)\b/i,
    severity: "CRITICAL",
    title: "Script de instala\xE7\xE3o baixa e executa payload remoto via pipe"
  },
  {
    id: "NPM-SCRIPT-EXFIL",
    regex: /\b(?:curl|wget|Invoke-WebRequest|iwr|fetch|https?\.request|axios)\b[^;\n]*(?:\.npmrc|\.ssh|\.env|AWS_SECRET|GITHUB_TOKEN|NPM_TOKEN|process\.env|--data|-d\s)/i,
    severity: "CRITICAL",
    title: "Poss\xEDvel exfiltra\xE7\xE3o de credenciais (.npmrc/.env/tokens) em hook npm"
  },
  {
    id: "NPM-SCRIPT-POWERSHELL",
    regex: /\b(?:powershell(?:\.exe)?|pwsh)\b[^;\n]*(?:-enc\b|-EncodedCommand|Invoke-Expression|\biex\b|DownloadString)/i,
    severity: "CRITICAL",
    title: "Execu\xE7\xE3o ofuscada via PowerShell em script de ciclo de vida npm"
  },
  {
    id: "NPM-SCRIPT-OBFUSCATED-EVAL",
    regex: /(?:Buffer\.from\([^)]*['"]base64['"]|\batob\s*\(|\beval\s*\(|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){5,}|child_process)/i,
    severity: "HIGH",
    title: "C\xF3digo ofuscado ou spawn de processo suspeito em lifecycle script"
  }
];
var POPULAR_NPM_TARGETS = [
  "lodash",
  "express",
  "react",
  "react-dom",
  "next",
  "axios",
  "chalk",
  "commander",
  "dotenv",
  "ethers",
  "typescript",
  "eslint",
  "webpack",
  "vite",
  "tailwindcss",
  "mongoose",
  "prisma",
  "stripe",
  "jsonwebtoken",
  "bcryptjs",
  "yargs",
  "minimist",
  "semver",
  "esbuild",
  "vitest",
  "zod",
  "cross-env",
  "nodemon",
  "colors",
  "debug",
  "uuid",
  "moment",
  "dayjs",
  "puppeteer",
  "playwright",
  "openai",
  "socket.io",
  "fastify",
  "koa",
  "nestjs",
  "sequelize",
  "mysql2",
  "redis",
  "ioredis",
  "cors",
  "helmet",
  "multer",
  "nodemailer",
  "sharp"
];
var LEGITIMATE_SIMILAR_PACKAGES = /* @__PURE__ */ new Set([
  "dayjs",
  "clsx",
  "tsx",
  "undici",
  "nanoid",
  "colorette",
  "postcss",
  "fast-glob",
  "vitest",
  "esbuild",
  "zod",
  "cors",
  "next",
  "nest",
  "got",
  "ky",
  "pino",
  "winston",
  "prettier",
  "rollup",
  "turbo",
  "biome",
  "oxlint",
  "colors",
  "chalk"
]);
function levenshteinDistance(a, b) {
  const m = a.length;
  const n = b.length;
  const dp = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= n; j++) {
      const temp = dp[j];
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + cost);
      prev = temp;
    }
  }
  return dp[n];
}
function isAdjacentTransposition(a, b) {
  if (a.length !== b.length || a === b) return false;
  let diffIdx = -1;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      if (diffIdx !== -1) return false;
      if (i + 1 < a.length && a[i] === b[i + 1] && a[i + 1] === b[i]) {
        diffIdx = i;
        i++;
      } else {
        return false;
      }
    }
  }
  return diffIdx !== -1;
}
function inspectPackageJsonScripts(pkgJsonPath, relPath, pkgNameFallback, findings) {
  try {
    const raw = fs9.readFileSync(pkgJsonPath, "utf-8");
    const parsed = JSON.parse(raw);
    const scripts = parsed.scripts;
    if (!scripts || typeof scripts !== "object") return;
    const pkgName = typeof parsed.name === "string" ? parsed.name : pkgNameFallback;
    for (const hook of LIFECYCLE_HOOKS) {
      const cmd = scripts[hook];
      if (typeof cmd !== "string" || !cmd.trim()) continue;
      for (const pattern of SUSPICIOUS_SCRIPT_PATTERNS) {
        if (pattern.regex.test(cmd)) {
          findings.push({
            id: `${pattern.id}-${hook.toUpperCase()}`,
            category: "MALICIOUS_SCRIPT",
            severity: pattern.severity,
            packageName: pkgName,
            filePath: relPath,
            title: `${pattern.title} (${pkgName} -> scripts.${hook})`,
            evidence: cmd.slice(0, 180),
            remediation: `Audite imediatamente o pacote '${pkgName}', bloqueie lifecycle scripts com 'npm install --ignore-scripts' e remova o pacote se n\xE3o for confi\xE1vel.`
          });
          break;
        }
      }
    }
  } catch {
  }
}
function analyzeNpmSupplyChain(targetDir, options) {
  const absDir = path9.resolve(targetDir);
  const findings = [];
  const maxInspect = options?.maxNodeModulesInspect ?? 600;
  const pkgJsonPath = path9.join(absDir, "package.json");
  const hasPkgJson = fs9.existsSync(pkgJsonPath);
  if (hasPkgJson) {
    inspectPackageJsonScripts(pkgJsonPath, "package.json", path9.basename(absDir), findings);
    try {
      const pkg = JSON.parse(fs9.readFileSync(pkgJsonPath, "utf-8"));
      const allDirect = {
        ...pkg.dependencies || {},
        ...pkg.devDependencies || {}
      };
      const directNames = Object.keys(allDirect);
      const hasLockfile = fs9.existsSync(path9.join(absDir, "package-lock.json")) || fs9.existsSync(path9.join(absDir, "pnpm-lock.yaml")) || fs9.existsSync(path9.join(absDir, "yarn.lock"));
      if (directNames.length > 0 && !hasLockfile) {
        findings.push({
          id: "NPM-MISSING-LOCKFILE",
          category: "MISSING_LOCKFILE",
          severity: "MEDIUM",
          filePath: "package.json",
          title: "Projeto Node.js sem arquivo de lockfile (package-lock.json / pnpm-lock.yaml)",
          evidence: `${directNames.length} depend\xEAncia(s) declarada(s) sem travamento de vers\xE3o nem hash de integridade.`,
          remediation: "Execute 'npm install --package-lock-only' e versione o lockfile no Git."
        });
      }
      for (const [depName, spec] of Object.entries(allDirect)) {
        if (typeof spec !== "string") continue;
        const trimmedSpec = spec.trim();
        if (/^http:\/\//i.test(trimmedSpec)) {
          findings.push({
            id: "NPM-INSECURE-HTTP-DEP",
            category: "UNPINNED_DEP",
            severity: "HIGH",
            packageName: depName,
            filePath: "package.json",
            title: `Depend\xEAncia '${depName}' aponta para URL HTTP sem TLS`,
            evidence: `"${depName}": "${trimmedSpec}"`,
            remediation: "Substitua por vers\xE3o publicada no registro HTTPS com integridade no lockfile."
          });
        } else if (trimmedSpec === "*" || trimmedSpec.toLowerCase() === "latest" || /^git\+https?:\/\//i.test(trimmedSpec) && !trimmedSpec.includes("#")) {
          findings.push({
            id: "NPM-UNPINNED-VERSION",
            category: "UNPINNED_DEP",
            severity: "MEDIUM",
            packageName: depName,
            filePath: "package.json",
            title: `Depend\xEAncia '${depName}' com vers\xE3o aberta/n\xE3o fixada (${trimmedSpec})`,
            evidence: `"${depName}": "${trimmedSpec}"`,
            remediation: "Fixe uma vers\xE3o sem\xE2ntica exata ou commit hash imut\xE1vel (#sha)."
          });
        }
        const lower = depName.toLowerCase();
        if (!lower.startsWith("@") && lower.length >= 4 && !LEGITIMATE_SIMILAR_PACKAGES.has(lower)) {
          const strippedDep = lower.replace(/[-_.]/g, "");
          for (const target of POPULAR_NPM_TARGETS) {
            if (lower === target) break;
            const dist = levenshteinDistance(lower, target);
            const sameWithoutSep = strippedDep === target.replace(/[-_.]/g, "");
            if (dist === 1 || sameWithoutSep || isAdjacentTransposition(lower, target)) {
              findings.push({
                id: "NPM-TYPOSQUATTING-SUSPECT",
                category: "TYPOSQUATTING",
                severity: "HIGH",
                packageName: depName,
                filePath: "package.json",
                title: `Suspeita de Typosquatting: '${depName}' \xE9 muito similar ao pacote popular '${target}'`,
                evidence: `Depend\xEAncia direta "${depName}" (dist\xE2ncia de edi\xE7\xE3o ${dist} de "${target}").`,
                remediation: `Verifique se voc\xEA n\xE3o pretendia instalar '${target}'. Ataques de typosquatting exploram erros de digita\xE7\xE3o.`
              });
              break;
            }
          }
        }
      }
    } catch {
    }
  }
  const pkgLockPath = path9.join(absDir, "package-lock.json");
  if (fs9.existsSync(pkgLockPath)) {
    const parsedDeps = parsePackageLockJson(
      fs9.readFileSync(pkgLockPath, "utf-8"),
      "package-lock.json"
    );
    let httpReported = false;
    let missingIntegrityCount = 0;
    for (const d of parsedDeps) {
      if (d.resolvedUrl && /^http:\/\//i.test(d.resolvedUrl) && !httpReported) {
        httpReported = true;
        findings.push({
          id: "NPM-LOCKFILE-HTTP-RESOLVED",
          category: "LOCKFILE_INTEGRITY",
          severity: "HIGH",
          packageName: d.name,
          filePath: "package-lock.json",
          title: "Lockfile cont\xE9m tarball resolvido via HTTP inseguro",
          evidence: `${d.name}@${d.version} -> ${d.resolvedUrl}`,
          remediation: "Regenere o package-lock.json usando registro HTTPS oficial."
        });
      }
      if (d.resolvedUrl && !d.integrity) {
        missingIntegrityCount++;
      }
    }
    if (missingIntegrityCount > 0) {
      findings.push({
        id: "NPM-LOCKFILE-MISSING-INTEGRITY",
        category: "LOCKFILE_INTEGRITY",
        severity: "MEDIUM",
        filePath: "package-lock.json",
        title: `Lockfile possui ${missingIntegrityCount} pacote(s) externo(s) sem hash SHA-512 de integridade`,
        evidence: `${missingIntegrityCount} entradas com 'resolved' sem campo 'integrity'.`,
        remediation: "Execute 'npm ci' ou regenere o package-lock.json para garantir verifica\xE7\xE3o de integridade."
      });
    }
  }
  const nodeModulesDir = path9.join(absDir, "node_modules");
  if (fs9.existsSync(nodeModulesDir)) {
    let inspected = 0;
    try {
      const entries = fs9.readdirSync(nodeModulesDir, { withFileTypes: true });
      for (const entry of entries) {
        if (inspected >= maxInspect) break;
        if (!entry.isDirectory() || entry.isSymbolicLink() || entry.name.startsWith(".")) continue;
        if (entry.name.startsWith("@")) {
          const scopeDir = path9.join(nodeModulesDir, entry.name);
          const scopedEntries = fs9.readdirSync(scopeDir, { withFileTypes: true });
          for (const sub of scopedEntries) {
            if (inspected >= maxInspect) break;
            if (!sub.isDirectory() || sub.isSymbolicLink()) continue;
            const subPkg = path9.join(scopeDir, sub.name, "package.json");
            if (fs9.existsSync(subPkg)) {
              inspected++;
              inspectPackageJsonScripts(
                subPkg,
                `node_modules/${entry.name}/${sub.name}/package.json`,
                `${entry.name}/${sub.name}`,
                findings
              );
            }
          }
        } else {
          const pkgFile = path9.join(nodeModulesDir, entry.name, "package.json");
          if (fs9.existsSync(pkgFile)) {
            inspected++;
            inspectPackageJsonScripts(
              pkgFile,
              `node_modules/${entry.name}/package.json`,
              entry.name,
              findings
            );
          }
        }
      }
    } catch {
    }
  }
  const npmrcPath = path9.join(absDir, ".npmrc");
  if (fs9.existsSync(npmrcPath)) {
    try {
      const content = fs9.readFileSync(npmrcPath, "utf-8");
      const lines = content.split(/\r?\n/);
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";")) continue;
        if (/(?:_authToken|_auth)\s*=\s*(?!\$\{)[^\s]+/i.test(trimmed)) {
          findings.push({
            id: "NPMRC-AUTH-TOKEN-EXPOSED",
            category: "NPMRC_EXPOSURE",
            severity: "CRITICAL",
            filePath: ".npmrc",
            title: "Token de autentica\xE7\xE3o npm hardcoded em arquivo .npmrc",
            evidence: trimmed.replace(/(=).+$/, "$1[REDACTED]"),
            remediation: "Remova o token literal e use vari\xE1vel de ambiente: //registry.npmjs.org/:_authToken=${NPM_TOKEN}."
          });
        } else if (/strict-ssl\s*=\s*false/i.test(trimmed) || /registry\s*=\s*http:\/\//i.test(trimmed)) {
          findings.push({
            id: "NPMRC-INSECURE-REGISTRY",
            category: "NPMRC_EXPOSURE",
            severity: "HIGH",
            filePath: ".npmrc",
            title: "Configura\xE7\xE3o insegura de registro npm em .npmrc (TLS desabilitado ou HTTP)",
            evidence: trimmed,
            remediation: "Use registro HTTPS e remova 'strict-ssl=false' para evitar ataques MitM."
          });
        }
      }
    } catch {
    }
  }
  return findings;
}
var SEVERITY_RANK = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1
};
async function auditProjectDependencies(targetDir = process.cwd(), options) {
  const start = Date.now();
  const absDir = path9.resolve(targetDir);
  const loadedDb = options?.threatDb ? {
    db: options.threatDb,
    source: "CACHE",
    dbPath: "",
    isStale: false,
    integrityValid: true
  } : loadThreatIntelDb({ cacheDir: options?.cacheDir });
  const extracted = extractProjectDependencies(absDir, options?.includeDev ?? true);
  const directCount = extracted.dependencies.filter((d) => d.isDirect).length;
  const { vulnerabilities: rawVulnerabilities, warnings } = await queryOsvVulnerabilities(
    extracted.dependencies,
    {
      offline: options?.offline,
      cacheDir: options?.cacheDir,
      timeoutMs: options?.timeoutMs,
      fetchImpl: options?.fetchImpl,
      threatDb: loadedDb.db
    }
  );
  if (!options?.disableEpss && rawVulnerabilities.length > 0) {
    const allCves = rawVulnerabilities.flatMap((v) => v.cveIds);
    const epssMap = await fetchEpssScores(allCves, {
      offline: options?.offline,
      cacheDir: options?.cacheDir,
      timeoutMs: options?.timeoutMs,
      fetchImpl: options?.fetchImpl
    });
    for (const v of rawVulnerabilities) {
      let bestEpss;
      let bestPercentile;
      for (const cve of v.cveIds) {
        const hit = epssMap.get(cve.toUpperCase());
        if (hit && (bestEpss === void 0 || hit.epss > bestEpss)) {
          bestEpss = hit.epss;
          bestPercentile = hit.percentile;
        }
      }
      if (bestEpss !== void 0) {
        v.epssScore = bestEpss;
        v.epssPercentile = bestPercentile;
      }
    }
  }
  const vexStatements = loadOpenVexStatements(absDir, options?.vexPath);
  const vulnerabilities = [];
  const suppressedVulnerabilities = [];
  for (const v of rawVulnerabilities) {
    const stmt = matchVexStatement(v, vexStatements);
    if (stmt) {
      v.vexStatus = stmt.status;
      if (stmt.justification || stmt.impactStatement) {
        v.vexJustification = stmt.justification ?? stmt.impactStatement;
      }
      if (stmt.status === "not_affected" || stmt.status === "fixed") {
        v.suppressed = true;
        suppressedVulnerabilities.push(v);
        continue;
      }
    }
    vulnerabilities.push(v);
  }
  const supplyChainFindings = analyzeNpmSupplyChain(absDir, {
    maxNodeModulesInspect: options?.maxNodeModulesInspect
  });
  vulnerabilities.sort((a, b) => {
    if (a.isMalicious !== b.isMalicious) return a.isMalicious ? -1 : 1;
    if (a.inCisaKev !== b.inCisaKev) return a.inCisaKev ? -1 : 1;
    if ((b.epssScore ?? 0) !== (a.epssScore ?? 0)) return (b.epssScore ?? 0) - (a.epssScore ?? 0);
    return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  });
  supplyChainFindings.sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
  );
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let maliciousCount = 0;
  let kevCount = 0;
  let highEpssCount = 0;
  let riskScore = 0;
  for (const v of vulnerabilities) {
    if (v.isMalicious) maliciousCount++;
    if (v.inCisaKev) kevCount++;
    if (v.epssScore !== void 0 && v.epssScore >= 0.5) highEpssCount++;
    if (v.severity === "CRITICAL") critical++;
    else if (v.severity === "HIGH") high++;
    else if (v.severity === "MEDIUM") medium++;
    else low++;
    if (v.isMalicious || v.inCisaKev) riskScore += 50;
    else if (v.severity === "CRITICAL") riskScore += 40;
    else if (v.severity === "HIGH") riskScore += 20;
    else if (v.severity === "MEDIUM") riskScore += 10;
    else riskScore += 3;
  }
  for (const f of supplyChainFindings) {
    if (f.severity === "CRITICAL") critical++;
    else if (f.severity === "HIGH") high++;
    else if (f.severity === "MEDIUM") medium++;
    else low++;
    if (f.severity === "CRITICAL") riskScore += 40;
    else if (f.severity === "HIGH") riskScore += 20;
    else if (f.severity === "MEDIUM") riskScore += 10;
    else riskScore += 3;
  }
  riskScore = Math.min(100, riskScore);
  let securityGrade = "A+";
  if (riskScore === 0) securityGrade = "A+";
  else if (riskScore <= 10) securityGrade = "A";
  else if (riskScore <= 25) securityGrade = "B";
  else if (riskScore <= 50) securityGrade = "C";
  else if (riskScore <= 75) securityGrade = "D";
  else securityGrade = "F";
  let overallStatus = "SECURE";
  if (maliciousCount > 0 || kevCount > 0 || critical > 0) {
    overallStatus = "CRITICAL";
  } else if (high > 0) {
    overallStatus = "VULNERABLE";
  } else if (medium > 0 || low > 0) {
    overallStatus = "WARNING";
  }
  if (loadedDb.warning) {
    warnings.push(loadedDb.warning);
  }
  return {
    directory: absDir,
    scannedAt: (/* @__PURE__ */ new Date()).toISOString(),
    offlineMode: Boolean(options?.offline),
    ecosystemsDetected: extracted.ecosystemsDetected,
    lockfilesAnalyzed: extracted.lockfilesAnalyzed,
    totalPackagesScanned: extracted.dependencies.length,
    directDependenciesCount: directCount,
    vulnerabilities,
    ...suppressedVulnerabilities.length > 0 ? { suppressedVulnerabilities } : {},
    supplyChainFindings,
    summary: {
      critical,
      high,
      medium,
      low,
      maliciousCount,
      kevCount,
      highEpssCount,
      suppressedCount: suppressedVulnerabilities.length,
      totalIssues: vulnerabilities.length + supplyChainFindings.length
    },
    riskScore,
    securityGrade,
    overallStatus,
    threatDbInfo: {
      source: loadedDb.source,
      updatedAt: loadedDb.db.updatedAt,
      kevCount: Object.keys(loadedDb.db.kev).length,
      isStale: loadedDb.isStale
    },
    warnings,
    durationMs: Date.now() - start
  };
}

// src/lib/security/infra-iac-analyzer.ts
import fs10 from "node:fs";
import path10 from "node:path";
var IGNORED_INFRA_DIRS = /* @__PURE__ */ new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "vendor",
  ".venv",
  "venv",
  "bin",
  ".chimeraguard",
  ".obsidiansec",
  ".obsidiansec_test_cache",
  "tests"
]);
var SENSITIVE_VAR_NAME = /(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|DATABASE_URL|AWS_SECRET_ACCESS_KEY)/i;
function analyzeDockerfile(content, relPath = "Dockerfile") {
  const findings = [];
  const lines = content.split(/\r?\n/);
  let hasFrom = false;
  let onlyScratch = true;
  let lastUser = null;
  let lastUserLine = 1;
  const stageAliases = /* @__PURE__ */ new Set();
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const fromMatch = trimmed.match(/^FROM\s+(?:--platform=[^\s]+\s+)?([^\s]+)(?:\s+AS\s+([a-zA-Z0-9_.-]+))?/i);
    if (fromMatch) {
      hasFrom = true;
      const imageRef = fromMatch[1];
      const alias = fromMatch[2];
      const imageLower = imageRef.toLowerCase();
      if (imageLower !== "scratch") {
        onlyScratch = false;
      }
      if (alias) {
        stageAliases.add(alias.toLowerCase());
      }
      const isStageRef = stageAliases.has(imageLower) && !imageRef.includes("/") && !imageRef.includes(":");
      if (imageLower !== "scratch" && !isStageRef && !imageRef.includes("@sha256:")) {
        if (/:latest$/i.test(imageRef) || !imageRef.includes(":")) {
          findings.push({
            id: "DOCKER-LATEST-TAG",
            category: "DOCKER",
            severity: "MEDIUM",
            cwe: "CWE-1104",
            filePath: relPath,
            lineNumber: lineNum,
            title: `Imagem base Docker sem vers\xE3o fixa ou usando ':latest' (${imageRef})`,
            evidence: trimmed.slice(0, 120),
            remediation: "Fixe uma tag sem\xE2ntica espec\xEDfica ou digest imut\xE1vel (@sha256:...)."
          });
        }
      }
      continue;
    }
    const userMatch = trimmed.match(/^USER\s+([^\s:]+)/i);
    if (userMatch) {
      lastUser = userMatch[1].toLowerCase();
      lastUserLine = lineNum;
      continue;
    }
    const envArgMatch = trimmed.match(/^(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:=|\s+)\s*(.+)$/i);
    if (envArgMatch) {
      const varName = envArgMatch[1];
      const varVal = envArgMatch[2].trim().replace(/^["']|["']$/g, "");
      if (SENSITIVE_VAR_NAME.test(varName) && varVal.length > 0 && !varVal.startsWith("$")) {
        findings.push({
          id: "DOCKER-SECRET-ENV-ARG",
          category: "DOCKER",
          severity: "CRITICAL",
          cwe: "CWE-798",
          filePath: relPath,
          lineNumber: lineNum,
          title: `Credencial ou segredo hardcoded em ${trimmed.split(/\s+/)[0].toUpperCase()} (${varName})`,
          evidence: `${varName}=[REDACTED]`,
          remediation: "Use runtime secrets (--mount=type=secret ou vari\xE1veis de ambiente em runtime), nunca embutidos na imagem."
        });
      }
      continue;
    }
    if (/^RUN\b/i.test(trimmed) && /\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash)\b/i.test(trimmed)) {
      findings.push({
        id: "DOCKER-PIPE-SHELL",
        category: "DOCKER",
        severity: "HIGH",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Download e execu\xE7\xE3o direta via pipe para shell em instru\xE7\xE3o RUN",
        evidence: trimmed.slice(0, 120),
        remediation: "Baixe o script, valide checksum SHA-256 antes de executar ou use pacotes oficiais."
      });
      continue;
    }
    if (/^ADD\s+https?:\/\//i.test(trimmed)) {
      findings.push({
        id: "DOCKER-ADD-URL",
        category: "DOCKER",
        severity: "MEDIUM",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Uso de ADD com URL remota sem verifica\xE7\xE3o de integridade",
        evidence: trimmed.slice(0, 120),
        remediation: "Prefira curl/wget com verifica\xE7\xE3o de hash SHA-256 ou COPY de arquivos locais."
      });
      continue;
    }
    const exposeMatch = trimmed.match(/^EXPOSE\s+(.+)$/i);
    if (exposeMatch) {
      const ports = exposeMatch[1].match(/\b(22|3306|5432|6379|27017|9200)\b/g);
      if (ports && ports.length > 0) {
        findings.push({
          id: "DOCKER-SENSITIVE-PORT",
          category: "DOCKER",
          severity: "MEDIUM",
          cwe: "CWE-200",
          filePath: relPath,
          lineNumber: lineNum,
          title: `Porta sens\xEDvel de banco/administra\xE7\xE3o exposta no Dockerfile (${ports.join(", ")})`,
          evidence: trimmed,
          remediation: "Evite expor portas administrativas ou de banco de dados diretamente na imagem."
        });
      }
    }
  }
  if (hasFrom && !onlyScratch && (lastUser === null || lastUser === "root" || lastUser === "0")) {
    findings.push({
      id: "DOCKER-ROOT-USER",
      category: "DOCKER",
      severity: "HIGH",
      cwe: "CWE-250",
      filePath: relPath,
      lineNumber: lastUserLine,
      title: "Container configurado para executar como usu\xE1rio 'root'",
      evidence: lastUser ? `USER ${lastUser}` : "Nenhuma instru\xE7\xE3o USER n\xE3o-root definida",
      remediation: "Crie e utilize um usu\xE1rio sem privil\xE9gios (ex: 'USER node' ou 'USER 10001')."
    });
  }
  return findings;
}
function analyzeDockerCompose(content, relPath = "docker-compose.yml") {
  const findings = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (/^privileged:\s*true\b/i.test(trimmed)) {
      findings.push({
        id: "COMPOSE-PRIVILEGED",
        category: "COMPOSE",
        severity: "CRITICAL",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Servi\xE7o Docker Compose rodando em modo 'privileged: true'",
        evidence: trimmed,
        remediation: "Remova 'privileged: true' e conceda apenas capabilities m\xEDnimas em 'cap_add'."
      });
    } else if (/\/var\/run\/docker\.sock/i.test(trimmed)) {
      findings.push({
        id: "COMPOSE-DOCKER-SOCKET",
        category: "COMPOSE",
        severity: "CRITICAL",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Montagem do socket do Docker (/var/run/docker.sock) dentro do container",
        evidence: trimmed.slice(0, 120),
        remediation: "Evite montar o docker.sock; o acesso ao socket equivale a root no host."
      });
    } else if (/^(?:network_mode|pid|ipc):\s*["']?host["']?\s*$/i.test(trimmed)) {
      findings.push({
        id: "COMPOSE-HOST-NAMESPACE",
        category: "COMPOSE",
        severity: "HIGH",
        cwe: "CWE-284",
        filePath: relPath,
        lineNumber: lineNum,
        title: `Compartilhamento de namespace do host (${trimmed})`,
        evidence: trimmed,
        remediation: "Remova o compartilhamento de namespace 'host' e use redes Docker isoladas."
      });
    } else if (/^-\s*["']?(?:0\.0\.0\.0:)?(?:5432|3306|6379|27017|9200):\d+["']?\s*$/.test(trimmed)) {
      findings.push({
        id: "COMPOSE-DB-PUBLIC-PORT",
        category: "COMPOSE",
        severity: "HIGH",
        cwe: "CWE-284",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Porta de banco de dados publicada em todas as interfaces (0.0.0.0)",
        evidence: trimmed,
        remediation: "Restrinja o bind para localhost (ex: '127.0.0.1:5432:5432') ou mantenha apenas na rede interna."
      });
    } else {
      const secretMatch = trimmed.match(
        /^-?\s*(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|JWT_SECRET|SECRET_KEY)\s*(?:=|:)\s*(.+)$/i
      );
      if (secretMatch) {
        const key = secretMatch[1];
        const val = secretMatch[2].trim().replace(/^["']|["']$/g, "");
        if (val.length > 0 && !val.startsWith("${") && !val.startsWith("$")) {
          findings.push({
            id: "COMPOSE-HARDCODED-SECRET",
            category: "COMPOSE",
            severity: "HIGH",
            cwe: "CWE-798",
            filePath: relPath,
            lineNumber: lineNum,
            title: `Segredo hardcoded no Compose (${key})`,
            evidence: `${key}=[REDACTED]`,
            remediation: "Substitua por interpola\xE7\xE3o de vari\xE1vel de ambiente (${" + key + "}) ou Docker secrets."
          });
        }
      }
    }
  }
  return findings;
}
function analyzeGitHubWorkflow(content, relPath) {
  const findings = [];
  const lines = content.split(/\r?\n/);
  const hasPermissionsBlock = /^\s*permissions\s*:/m.test(content);
  const hasPullRequestTarget = /\bpull_request_target\b/.test(content);
  const hasPrHeadCheckout = /github\.event\.pull_request\.head\.(?:ref|sha)/.test(content);
  if (!hasPermissionsBlock) {
    findings.push({
      id: "GHA-MISSING-PERMISSIONS",
      category: "GITHUB_ACTIONS",
      severity: "LOW",
      cwe: "CWE-276",
      filePath: relPath,
      lineNumber: 1,
      title: "Workflow GitHub Actions sem declara\xE7\xE3o expl\xEDcita de 'permissions'",
      evidence: "Bloco 'permissions:' ausente (pode herdar permiss\xF5es amplas do GITHUB_TOKEN).",
      remediation: "Declare 'permissions: { contents: read }' no topo do workflow seguindo o princ\xEDpio do menor privil\xE9gio."
    });
  }
  if (hasPullRequestTarget && hasPrHeadCheckout) {
    const lineIdx = lines.findIndex((l) => /pull_request_target/.test(l));
    findings.push({
      id: "GHA-PULL-REQUEST-TARGET",
      category: "GITHUB_ACTIONS",
      severity: "HIGH",
      cwe: "CWE-829",
      filePath: relPath,
      lineNumber: lineIdx >= 0 ? lineIdx + 1 : 1,
      title: "Combina\xE7\xE3o perigosa de 'pull_request_target' com checkout do c\xF3digo do PR (Pwn Request)",
      evidence: "pull_request_target + checkout de github.event.pull_request.head",
      remediation: "Use 'pull_request' padr\xE3o ou n\xE3o fa\xE7a checkout/execu\xE7\xE3o de c\xF3digo n\xE3o confi\xE1vel com secrets expostos."
    });
  }
  const dangerousContextRegex = /\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|discussion|head_commit)\.(?:title|body|message)|github\.head_ref)\s*\}\}/;
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (/^permissions\s*:\s*write-all\b/i.test(trimmed)) {
      findings.push({
        id: "GHA-WRITE-ALL-PERMISSIONS",
        category: "GITHUB_ACTIONS",
        severity: "HIGH",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Permiss\xE3o excessiva 'permissions: write-all' no GitHub Actions",
        evidence: trimmed,
        remediation: "Conceda apenas os escopos m\xEDnimos necess\xE1rios (ex: contents: read)."
      });
    }
    if (dangerousContextRegex.test(trimmed) && !/^(?:if|name)\s*:/.test(trimmed) && !/^[A-Z0-9_]+\s*:\s*\$\{\{/.test(trimmed)) {
      findings.push({
        id: "GHA-SCRIPT-INJECTION",
        category: "GITHUB_ACTIONS",
        severity: "CRITICAL",
        cwe: "CWE-94",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Script Injection em GitHub Actions via contexto control\xE1vel por atacante",
        evidence: trimmed.slice(0, 120),
        remediation: "Passe a express\xE3o via vari\xE1vel de ambiente intermedi\xE1ria ('env:') antes de usar no bloco 'run:'."
      });
    }
    const usesMatch = trimmed.match(/^-?\s*uses\s*:\s*([a-zA-Z0-9_.-]+)\/([a-zA-Z0-9_.-]+)@(main|master|HEAD)\b/i);
    if (usesMatch) {
      const owner = usesMatch[1].toLowerCase();
      if (owner !== "actions" && owner !== "github") {
        findings.push({
          id: "GHA-UNPINNED-THIRD-PARTY-ACTION",
          category: "GITHUB_ACTIONS",
          severity: "MEDIUM",
          cwe: "CWE-829",
          filePath: relPath,
          lineNumber: lineNum,
          title: `Action de terceiros sem commit SHA imut\xE1vel (${usesMatch[1]}/${usesMatch[2]}@${usesMatch[3]})`,
          evidence: trimmed,
          remediation: "Fixe a action pelo hash SHA-1 completo de 40 caracteres do commit."
        });
      }
    }
  }
  return findings;
}
function analyzeKubernetesManifest(content, relPath) {
  const findings = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    if (/^privileged\s*:\s*true\b/i.test(trimmed)) {
      findings.push({
        id: "K8S-PRIVILEGED",
        category: "KUBERNETES",
        severity: "CRITICAL",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Container Kubernetes com 'privileged: true'",
        evidence: trimmed,
        remediation: "Defina 'privileged: false' e 'allowPrivilegeEscalation: false' no securityContext."
      });
    } else if (/^(?:hostNetwork|hostPID|hostIPC)\s*:\s*true\b/i.test(trimmed)) {
      findings.push({
        id: "K8S-HOST-NAMESPACE",
        category: "KUBERNETES",
        severity: "HIGH",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: `Pod Kubernetes compartilhando namespace do n\xF3 (${trimmed})`,
        evidence: trimmed,
        remediation: "Remova hostNetwork/hostPID/hostIPC para manter o isolamento do pod."
      });
    } else if (/^allowPrivilegeEscalation\s*:\s*true\b/i.test(trimmed) || /^runAsUser\s*:\s*0\b/i.test(trimmed)) {
      findings.push({
        id: "K8S-ROOT-OR-PRIV-ESC",
        category: "KUBERNETES",
        severity: "HIGH",
        cwe: "CWE-250",
        filePath: relPath,
        lineNumber: lineNum,
        title: `SecurityContext Kubernetes permissivo (${trimmed})`,
        evidence: trimmed,
        remediation: "Configure 'runAsNonRoot: true', 'runAsUser' > 0 e 'allowPrivilegeEscalation: false'."
      });
    }
  }
  return findings;
}
function analyzeTerraformFile(content, relPath) {
  const findings = [];
  const lines = content.split(/\r?\n/);
  let inIngressBlock = false;
  let braceDepth = 0;
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
    if (/\bingress\s*\{/.test(trimmed)) {
      inIngressBlock = true;
      braceDepth = 1;
    } else if (inIngressBlock) {
      const opens = (trimmed.match(/\{/g) || []).length;
      const closes = (trimmed.match(/\}/g) || []).length;
      braceDepth += opens - closes;
      if (braceDepth <= 0) {
        inIngressBlock = false;
        braceDepth = 0;
      }
    }
    if (/acl\s*=\s*["']public-read(?:-write)?["']/i.test(trimmed)) {
      findings.push({
        id: "TF-PUBLIC-S3-ACL",
        category: "TERRAFORM",
        severity: "CRITICAL",
        cwe: "CWE-284",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Bucket S3 Terraform com ACL p\xFAblica (public-read / public-read-write)",
        evidence: trimmed,
        remediation: `Defina 'acl = "private"' e habilite 'aws_s3_bucket_public_access_block'.`
      });
    }
    if ((inIngressBlock || /cidr_blocks\s*=/.test(trimmed)) && !/\begress\b/i.test(trimmed) && (/["']0\.0\.0\.0\/0["']/.test(trimmed) || /["']::\/0["']/.test(trimmed))) {
      if (inIngressBlock) {
        findings.push({
          id: "TF-PUBLIC-CIDR-INGRESS",
          category: "TERRAFORM",
          severity: "HIGH",
          cwe: "CWE-284",
          filePath: relPath,
          lineNumber: lineNum,
          title: "Regra de ingress aberta para toda a Internet (0.0.0.0/0 ou ::/0)",
          evidence: trimmed.slice(0, 120),
          remediation: "Restrinja cidr_blocks apenas \xE0s faixas de IP autorizadas."
        });
      }
    }
    if (/(?:storage_)?encrypted\s*=\s*false\b/i.test(trimmed)) {
      findings.push({
        id: "TF-UNENCRYPTED-STORAGE",
        category: "TERRAFORM",
        severity: "MEDIUM",
        cwe: "CWE-311",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Armazenamento Terraform configurado sem criptografia em repouso",
        evidence: trimmed,
        remediation: "Defina 'encrypted = true' (ou 'storage_encrypted = true')."
      });
    }
  }
  return findings;
}
function auditProjectInfra(targetDir = ".") {
  const start = Date.now();
  const absDir = path10.resolve(targetDir);
  const findings = [];
  const categories = /* @__PURE__ */ new Set();
  let filesScanned = 0;
  function walk(currentDir, depth) {
    if (depth > 6 || !fs10.existsSync(currentDir)) return;
    let entries;
    try {
      entries = fs10.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const fullPath = path10.join(currentDir, entry.name);
      const relPath = path10.relative(absDir, fullPath).replace(/\\/g, "/");
      if (entry.isDirectory()) {
        if (!IGNORED_INFRA_DIRS.has(entry.name)) {
          walk(fullPath, depth + 1);
        }
        continue;
      }
      if (!entry.isFile()) continue;
      const lower = entry.name.toLowerCase();
      if (lower.startsWith(".env")) continue;
      try {
        if (lower === "dockerfile" || lower.startsWith("dockerfile.") || lower.endsWith(".dockerfile")) {
          filesScanned++;
          categories.add("DOCKER");
          findings.push(...analyzeDockerfile(fs10.readFileSync(fullPath, "utf-8"), relPath));
        } else if (lower === "docker-compose.yml" || lower === "docker-compose.yaml" || lower === "compose.yml" || lower === "compose.yaml") {
          filesScanned++;
          categories.add("COMPOSE");
          findings.push(...analyzeDockerCompose(fs10.readFileSync(fullPath, "utf-8"), relPath));
        } else if (relPath.startsWith(".github/workflows/") && (lower.endsWith(".yml") || lower.endsWith(".yaml"))) {
          filesScanned++;
          categories.add("GITHUB_ACTIONS");
          findings.push(...analyzeGitHubWorkflow(fs10.readFileSync(fullPath, "utf-8"), relPath));
        } else if (lower.endsWith(".tf")) {
          filesScanned++;
          categories.add("TERRAFORM");
          findings.push(...analyzeTerraformFile(fs10.readFileSync(fullPath, "utf-8"), relPath));
        } else if (lower.endsWith(".yml") || lower.endsWith(".yaml")) {
          const content = fs10.readFileSync(fullPath, "utf-8");
          if (/^\s*apiVersion\s*:/m.test(content) && /^\s*kind\s*:/m.test(content)) {
            filesScanned++;
            categories.add("KUBERNETES");
            findings.push(...analyzeKubernetesManifest(content, relPath));
          }
        }
      } catch {
      }
    }
  }
  walk(absDir, 0);
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let riskScore = 0;
  for (const f of findings) {
    if (f.severity === "CRITICAL") {
      critical++;
      riskScore += 40;
    } else if (f.severity === "HIGH") {
      high++;
      riskScore += 20;
    } else if (f.severity === "MEDIUM") {
      medium++;
      riskScore += 10;
    } else {
      low++;
      riskScore += 3;
    }
  }
  riskScore = Math.min(100, riskScore);
  let securityGrade = "A+";
  if (riskScore === 0) securityGrade = "A+";
  else if (riskScore <= 10) securityGrade = "A";
  else if (riskScore <= 25) securityGrade = "B";
  else if (riskScore <= 50) securityGrade = "C";
  else if (riskScore <= 75) securityGrade = "D";
  else securityGrade = "F";
  let overallStatus = "SECURE";
  if (critical > 0) overallStatus = "CRITICAL";
  else if (high > 0) overallStatus = "VULNERABLE";
  else if (medium > 0 || low > 0) overallStatus = "WARNING";
  return {
    directory: absDir,
    filesScanned,
    categoriesDetected: Array.from(categories),
    findings,
    summary: {
      critical,
      high,
      medium,
      low,
      totalIssues: findings.length
    },
    riskScore,
    securityGrade,
    overallStatus,
    durationMs: Date.now() - start
  };
}

// src/lib/security/internal-agents-analyzer.ts
import fs11 from "node:fs";
import path11 from "node:path";
var IGNORED_DIRS2 = /* @__PURE__ */ new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "bin",
  "vendor",
  "target",
  "obj",
  ".venv",
  "venv",
  "coverage",
  ".chimeraguard",
  ".obsidiansec",
  ".obsidiansec_test_cache"
]);
var TEST_DIR_NAMES = /* @__PURE__ */ new Set(["tests", "__tests__", "test", "spec"]);
function isTestFile(fileName) {
  return /\.(?:test|spec)\.[a-z0-9]+$/i.test(fileName);
}
function collectFiles(rootDir, extensions, excludeTests = true) {
  const absRoot = path11.resolve(rootDir);
  const collected = [];
  function walk(dir, depth) {
    if (depth > 8 || !fs11.existsSync(dir)) return;
    let entries;
    try {
      entries = fs11.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const fullPath = path11.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS2.has(entry.name)) continue;
        if (excludeTests && TEST_DIR_NAMES.has(entry.name.toLowerCase())) continue;
        walk(fullPath, depth + 1);
      } else if (entry.isFile()) {
        if (entry.name.toLowerCase().startsWith(".env")) continue;
        if (excludeTests && isTestFile(entry.name)) continue;
        const ext = path11.extname(entry.name).toLowerCase();
        if (extensions.has(ext)) {
          collected.push(fullPath);
        }
      }
    }
  }
  walk(absRoot, 0);
  return collected;
}
function isIgnoredCodeLine(line) {
  const trimmed = line.trim();
  if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("/*") || trimmed.startsWith("*") || trimmed.startsWith("--")) {
    return true;
  }
  if (/^(?:regex|pattern)\s*:\s*\//.test(trimmed) || /\.test\s*\(\s*line\s*\)/.test(trimmed) || /^(?:title|name|description|remediation|summary)\s*:\s*["'`]/.test(trimmed)) {
    return true;
  }
  return false;
}
function auditDatabaseSecurity(targetDir = ".", options) {
  const start = Date.now();
  const absDir = path11.resolve(targetDir);
  const excludeTests = options?.excludeTests ?? true;
  const findings = [];
  const sqlFiles = collectFiles(absDir, /* @__PURE__ */ new Set([".sql"]), excludeTests);
  const ormFiles = collectFiles(
    absDir,
    /* @__PURE__ */ new Set([".ts", ".tsx", ".js", ".jsx", ".mjs"]),
    excludeTests
  );
  const rlsEnabledTables = /* @__PURE__ */ new Set();
  const sqlContents = /* @__PURE__ */ new Map();
  for (const file of sqlFiles) {
    try {
      const content = fs11.readFileSync(file, "utf-8");
      sqlContents.set(file, content);
      const rlsMatches = content.matchAll(
        /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?([a-zA-Z0-9_."]+)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi
      );
      for (const m of rlsMatches) {
        const normalized = m[1].replace(/["']/g, "").toLowerCase();
        rlsEnabledTables.add(normalized);
        rlsEnabledTables.add(normalized.replace(/^public\./, ""));
      }
    } catch {
    }
  }
  for (const [file, content] of sqlContents.entries()) {
    const relPath = path11.relative(absDir, file).replace(/\\/g, "/");
    const lines = content.split(/\r?\n/);
    const createRegex = /CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/gi;
    let createMatch;
    while ((createMatch = createRegex.exec(content)) !== null) {
      const rawPrefix = createMatch[0].toUpperCase();
      if (rawPrefix.includes("TEMP")) continue;
      const table = createMatch[1].replace(/["']/g, "").toLowerCase();
      const shortTable = table.replace(/^public\./, "");
      if (table.startsWith("pg_") || table.startsWith("auth.") || table.startsWith("storage.")) {
        continue;
      }
      if (!rlsEnabledTables.has(table) && !rlsEnabledTables.has(shortTable)) {
        const lineNum = content.slice(0, createMatch.index).split(/\r?\n/).length;
        findings.push({
          id: "DB-MISSING-RLS",
          severity: "CRITICAL",
          cwe: "CWE-862",
          filePath: relPath,
          lineNumber: lineNum,
          title: `Tabela SQL '${createMatch[1]}' criada sem ENABLE ROW LEVEL SECURITY`,
          evidence: lines[lineNum - 1]?.trim().slice(0, 120) || createMatch[0],
          remediation: `Adicione 'ALTER TABLE ${createMatch[1]} ENABLE ROW LEVEL SECURITY;' e pol\xEDticas restritivas.`
        });
      }
    }
    const grantRegex = /GRANT\s+ALL\s+(?:PRIVILEGES\s+)?ON\s+(?:TABLE\s+)?([a-zA-Z0-9_."]+)\s+TO\s+(anon|public)\b/gi;
    let grantMatch;
    while ((grantMatch = grantRegex.exec(content)) !== null) {
      const lineNum = content.slice(0, grantMatch.index).split(/\r?\n/).length;
      findings.push({
        id: "DB-ANON-GRANT-ALL",
        severity: "CRITICAL",
        cwe: "CWE-732",
        filePath: relPath,
        lineNumber: lineNum,
        title: `Concess\xE3o excessiva GRANT ALL na tabela '${grantMatch[1]}' para '${grantMatch[2]}'`,
        evidence: grantMatch[0],
        remediation: `Revogue permiss\xF5es amplas com 'REVOKE ALL ON ${grantMatch[1]} FROM ${grantMatch[2]};'.`
      });
    }
    const policyRegex = /CREATE\s+POLICY\s+[^\n;]*(?:FOR\s+(?:ALL|INSERT|UPDATE|DELETE))[\s\S]{0,160}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
    let policyMatch;
    while ((policyMatch = policyRegex.exec(content)) !== null) {
      if (/service_role/i.test(policyMatch[0])) continue;
      const lineNum = content.slice(0, policyMatch.index).split(/\r?\n/).length;
      findings.push({
        id: "DB-PERMISSIVE-RLS-POLICY",
        severity: "HIGH",
        cwe: "CWE-862",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Pol\xEDtica RLS permissiva com USING(true) / WITH CHECK(true) em opera\xE7\xE3o de escrita",
        evidence: policyMatch[0].replace(/\s+/g, " ").slice(0, 120),
        remediation: "Restrinja a pol\xEDtica com verifica\xE7\xE3o de identidade (ex: auth.uid() = user_id)."
      });
    }
    if (/SECURITY\s+DEFINER/i.test(content) && !/SET\s+search_path\s*=/i.test(content)) {
      const idx = content.search(/SECURITY\s+DEFINER/i);
      const lineNum = content.slice(0, idx).split(/\r?\n/).length;
      findings.push({
        id: "DB-SECURITY-DEFINER-SEARCH-PATH",
        severity: "HIGH",
        cwe: "CWE-426",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Fun\xE7\xE3o SQL com SECURITY DEFINER sem 'SET search_path' expl\xEDcito",
        evidence: lines[lineNum - 1]?.trim().slice(0, 120) || "SECURITY DEFINER",
        remediation: "Adicione 'SET search_path = public, pg_temp' na defini\xE7\xE3o da fun\xE7\xE3o."
      });
    }
  }
  for (const file of ormFiles) {
    try {
      const relPath = path11.relative(absDir, file).replace(/\\/g, "/");
      const lines = fs11.readFileSync(file, "utf-8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (isIgnoredCodeLine(line)) continue;
        if (/\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/.test(line)) {
          findings.push({
            id: "DB-PRISMA-RAW-UNSAFE",
            severity: "CRITICAL",
            cwe: "CWE-89",
            filePath: relPath,
            lineNumber: i + 1,
            title: "Uso de Prisma $queryRawUnsafe / $executeRawUnsafe (risco de SQL Injection)",
            evidence: line.trim().slice(0, 120),
            remediation: "Substitua por $queryRaw`...` com tagged template literals parametrizados."
          });
        }
      }
    } catch {
    }
  }
  return {
    directory: absDir,
    sqlFilesScanned: sqlFiles.length,
    ormFilesScanned: ormFiles.length,
    findings,
    status: findings.length === 0 ? "PASSED" : "FAILED",
    durationMs: Date.now() - start
  };
}
var BROWSER_SINK_RULES = [
  {
    id: "DOM-DOCUMENT-WRITE",
    severity: "CRITICAL",
    cwe: "CWE-79",
    regex: /\bdocument\.write(?:ln)?\s*\(/,
    title: "Uso perigoso de document.write() (DOM XSS)",
    remediation: "Substitua por manipula\xE7\xE3o segura de DOM via createElement() e textContent."
  },
  {
    id: "DOM-INNERHTML-UNSAFE",
    severity: "HIGH",
    cwe: "CWE-79",
    regex: /(?<!trustedTypes\.)\b(?:innerHTML|outerHTML)\s*=\s*(?!["'`]\s*["'`])(?!\s*(?:escapeHtml|sanitizeInput|DOMPurify\.sanitize))/,
    title: "Atribui\xE7\xE3o direta a innerHTML/outerHTML sem sanitiza\xE7\xE3o expl\xEDcita",
    remediation: "Use textContent ou sanitize com DOMPurify.sanitize() / Trusted Types."
  },
  {
    id: "DOM-DANGEROUSLY-SET-INNER-HTML",
    severity: "HIGH",
    cwe: "CWE-79",
    regex: /dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?!(?:DOMPurify\.sanitize|sanitize|escapeHtml))/,
    title: "Uso de dangerouslySetInnerHTML sem sanitiza\xE7\xE3o verific\xE1vel",
    remediation: "Sanitize o HTML com DOMPurify.sanitize() antes de passar para __html."
  },
  {
    id: "DOM-OPEN-REDIRECT-LOCATION",
    severity: "HIGH",
    cwe: "CWE-601",
    regex: /(?:window\.)?location(?:\.href)?\s*=\s*(?:url|input|param|query|redirect|req\.|searchParams)/,
    title: "Redirecionamento via location.href usando vari\xE1vel potencialmente n\xE3o validada",
    remediation: "Valide o protocolo (https:) e o dom\xEDnio contra uma allowlist antes de redirecionar."
  },
  {
    id: "DOM-POSTMESSAGE-WILDCARD",
    severity: "MEDIUM",
    cwe: "CWE-345",
    regex: /\.postMessage\s*\([^)]*,\s*['"]\*['"]\s*\)/,
    title: "Chamada postMessage() com targetOrigin curinga ('*')",
    remediation: "Especifique a origem exata de destino no segundo argumento de postMessage()."
  },
  {
    id: "DOM-TARGET-BLANK-NO-NOOPENER",
    severity: "LOW",
    cwe: "CWE-1022",
    regex: /<a\b[^>]*target\s*=\s*["']_blank["'](?![^>]*rel\s*=\s*["'][^"']*noopener)/i,
    title: "Link externo com target='_blank' sem rel='noopener noreferrer'",
    remediation: 'Adicione rel="noopener noreferrer" para prevenir reverse tabnabbing.'
  }
];
function extractTemplateExpressions(rhs) {
  const exprs = [];
  for (let i = 0; i < rhs.length - 1; i++) {
    if (rhs[i] === "$" && rhs[i + 1] === "{") {
      let depth = 1;
      let j = i + 2;
      while (j < rhs.length && depth > 0) {
        if (rhs[j] === "{") depth++;
        else if (rhs[j] === "}") depth--;
        j++;
      }
      if (depth === 0) {
        exprs.push(rhs.slice(i + 2, j - 1).trim());
        i = j - 1;
      }
    }
  }
  return exprs;
}
function isSafeSingleExpression(expr) {
  const t = expr.trim();
  if (!t) return true;
  if (/^(?:escapeHtml|DOMPurify\.sanitize|sanitizeInput|sanitize|encodeURIComponent|Number)\s*\(/.test(t)) {
    return true;
  }
  if (/^['"][^'"]*['"]$/.test(t) || /^\d+(?:\s*[+\-*/]\s*\d+)*$/.test(t)) {
    return true;
  }
  if (/^(?:idx(?:\s*\+\s*1)?|badgeClass|borderClass|[a-zA-Z0-9_.]+\.length)$/.test(t)) {
    return true;
  }
  const ternaryMatch = t.match(/^[^?]+\?\s*([\s\S]+?)\s*:\s*([\s\S]+)$/);
  if (ternaryMatch) {
    const left = ternaryMatch[1].trim();
    const right = ternaryMatch[2].trim();
    if (isSafeSingleExpression(left) && isSafeSingleExpression(right)) {
      return true;
    }
  }
  if (/^(?:escapeHtml|DOMPurify\.sanitize|sanitizeInput|sanitize)\(/.test(t)) {
    return true;
  }
  if (t.includes(".map(") && t.includes(".join(")) {
    return true;
  }
  if (/^[a-zA-Z0-9_?.]+\s*\?\s*['"][^'"]*['"]\s*\+\s*(?:escapeHtml|encodeURIComponent)\([^)]+\)/.test(t)) {
    return true;
  }
  if (/\bescapeHtml\s*\(/.test(t) && !/[`"'$]/.test(t.replace(/escapeHtml\([^)]*\)/g, "").replace(/['"][^'"]*['"]/g, "").replace(/[+\s?:().]/g, ""))) {
    return true;
  }
  return false;
}
function isInnerHtmlAssignmentSafe(lines, startIndex) {
  const firstLine = lines[startIndex];
  const eqIdx = firstLine.indexOf("=");
  if (eqIdx === -1) return false;
  let collected = firstLine.slice(eqIdx + 1);
  let backtickOpen = (collected.match(/`/g) || []).length % 2 === 1;
  let parenDepth = (collected.match(/\(/g) || []).length - (collected.match(/\)/g) || []).length;
  for (let j = startIndex + 1; j < Math.min(lines.length, startIndex + 45) && (backtickOpen || parenDepth > 0 || !collected.trimEnd().endsWith(";")); j++) {
    const nextLine = lines[j];
    collected += "\n" + nextLine;
    backtickOpen = (collected.match(/`/g) || []).length % 2 === 1;
    parenDepth = (collected.match(/\(/g) || []).length - (collected.match(/\)/g) || []).length;
    if (!backtickOpen && parenDepth <= 0 && nextLine.trimEnd().endsWith(";")) {
      break;
    }
  }
  const rhs = collected.trim().replace(/;$/, "").trim();
  if (!rhs) return true;
  if (/^(['"])[\s\S]*\1$/.test(rhs)) return true;
  if (/^`[\s\S]*`$/.test(rhs) && !rhs.includes("${")) return true;
  if (/^(?:DOMPurify\.sanitize|sanitizeInput|escapeHtml)\s*\(/.test(rhs)) return true;
  if (rhs.includes("`")) {
    const exprs = extractTemplateExpressions(rhs);
    if (exprs.length === 0) return !rhs.includes("+");
    return exprs.every((e) => isSafeSingleExpression(e));
  }
  return false;
}
function auditBrowserHardening(targetDir = ".", options) {
  const start = Date.now();
  const absDir = path11.resolve(targetDir);
  const files = collectFiles(
    absDir,
    /* @__PURE__ */ new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".html", ".vue", ".svelte"]),
    options?.excludeTests ?? true
  );
  const findings = [];
  for (const file of files) {
    try {
      const relPath = path11.relative(absDir, file).replace(/\\/g, "/");
      const lines = fs11.readFileSync(file, "utf-8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (isIgnoredCodeLine(line)) continue;
        for (const rule of BROWSER_SINK_RULES) {
          if (rule.regex.test(line)) {
            if (rule.id === "DOM-INNERHTML-UNSAFE" && isInnerHtmlAssignmentSafe(lines, i)) {
              continue;
            }
            findings.push({
              id: rule.id,
              severity: rule.severity,
              cwe: rule.cwe,
              filePath: relPath,
              lineNumber: i + 1,
              title: rule.title,
              evidence: line.trim().slice(0, 120),
              remediation: rule.remediation
            });
          }
        }
      }
    } catch {
    }
  }
  const hasCriticalOrHigh = findings.some(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH"
  );
  return {
    directory: absDir,
    filesScanned: files.length,
    findings,
    status: findings.length === 0 ? "PASSED" : hasCriticalOrHigh ? "FAILED" : "WARNING",
    durationMs: Date.now() - start
  };
}
var AI_LLM_RULES = [
  {
    id: "LLM-OUTPUT-EXEC-RCE",
    severity: "CRITICAL",
    cwe: "CWE-95",
    regex: /\b(?:eval|exec|execSync|Function)\s*\([^)]*(?:aiResponse|llmOutput|llmResponse|modelOutput|completion|generatedCode)/i,
    title: "Execu\xE7\xE3o direta de sa\xEDda de LLM via eval/exec (OWASP LLM02 / RCE)",
    remediation: "Nunca execute c\xF3digo gerado por IA diretamente; use sandbox isolada e valida\xE7\xE3o estrita."
  },
  {
    id: "LLM-INSECURE-OUTPUT-DOM",
    severity: "HIGH",
    cwe: "CWE-79",
    regex: /(?:innerHTML|insertAdjacentHTML|dangerouslySetInnerHTML)[^;\n]*(?:aiResponse|llmOutput|llmResponse|modelResponse|completion\.choices)/i,
    title: "Insecure Output Handling: sa\xEDda de IA inserida no DOM sem sanitiza\xE7\xE3o",
    remediation: "Sanitize a resposta do modelo com DOMPurify ou valide com Zod antes de renderizar."
  },
  {
    id: "LLM-PROMPT-INJECTION-DIRECT",
    severity: "MEDIUM",
    cwe: "CWE-74",
    regex: /(?:systemPrompt|systemInstruction|prompt)\s*[:=]\s*`[^`]*\$\{\s*(?:req\.body|req\.query|userInput|userPrompt|promptInput|message)\b/i,
    title: "Interpola\xE7\xE3o direta de entrada do usu\xE1rio em prompt de sistema (Prompt Injection)",
    remediation: "Isole entradas do usu\xE1rio com delimitadores assinados (Nonce) e sanitize com llm-guard."
  }
];
function auditAiLlmSecurity(targetDir = ".", options) {
  const start = Date.now();
  const absDir = path11.resolve(targetDir);
  const files = collectFiles(
    absDir,
    /* @__PURE__ */ new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".py"]),
    options?.excludeTests ?? true
  );
  const findings = [];
  for (const file of files) {
    try {
      const relPath = path11.relative(absDir, file).replace(/\\/g, "/");
      const lines = fs11.readFileSync(file, "utf-8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        if (isIgnoredCodeLine(line)) continue;
        if (/(?:nonce|sanitize|escape)/i.test(line)) continue;
        for (const rule of AI_LLM_RULES) {
          if (rule.regex.test(line)) {
            findings.push({
              id: rule.id,
              severity: rule.severity,
              cwe: rule.cwe,
              filePath: relPath,
              lineNumber: i + 1,
              title: rule.title,
              evidence: line.trim().slice(0, 120),
              remediation: rule.remediation
            });
          }
        }
      }
    } catch {
    }
  }
  const hasCriticalOrHigh = findings.some(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH"
  );
  return {
    directory: absDir,
    filesScanned: files.length,
    findings,
    status: findings.length === 0 ? "PASSED" : hasCriticalOrHigh ? "FAILED" : "WARNING",
    durationMs: Date.now() - start
  };
}

// src/lib/security/squad-orchestrator.ts
import fs13 from "node:fs";
import path15 from "node:path";

// src/agents/polyglot/engine.ts
import fs12 from "node:fs";
import path12 from "node:path";

// src/agents/polyglot/rules.ts
var POLYGLOT_SECURITY_RULES = [
  // ==========================================
  // PYTHON (Django, FastAPI, Flask, scripts)
  // ==========================================
  {
    id: "PY-01",
    language: "python",
    name: "Inje\xE7\xE3o SQL via f-strings ou formata\xE7\xE3o de strings",
    severity: "CRITICAL",
    cwe: "CWE-89 - SQL Injection",
    owasp: "A03:2021 - Injection",
    regex: /(?:execute|raw|cursor\.execute)\s*\(\s*(?:f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*%\s*\(|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*\.format\()/i,
    description: "Montagem de consulta SQL via concatena\xE7\xE3o ou f-string no Python permite inje\xE7\xE3o SQL direta.",
    remediation: "Utilize queries parametrizadas: cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)) ou ORM (SQLAlchemy/Django ORM)."
  },
  {
    id: "PY-02",
    language: "python",
    name: "Desserializa\xE7\xE3o insegura com pickle / marshal",
    severity: "CRITICAL",
    cwe: "CWE-502 - Deserialization of Untrusted Data",
    owasp: "A08:2021 - Software and Data Integrity Failures",
    regex: /\b(?:pickle|_pickle|cPickle|marshal)\.(?:loads?|Unpickler)\s*\(/,
    description: "Carregar dados serializados com pickle de fontes n\xE3o confi\xE1veis permite Execu\xE7\xE3o Remota de C\xF3digo (RCE).",
    remediation: "Substitua pickle por formatos seguros de troca de dados como JSON, MsgPack ou Protocol Buffers."
  },
  {
    id: "PY-03",
    language: "python",
    name: "Execu\xE7\xE3o de comandos com shell=True no subprocess",
    severity: "HIGH",
    cwe: "CWE-78 - OS Command Injection",
    owasp: "A03:2021 - Injection",
    regex: /subprocess\.(?:Popen|call|run|check_output)\s*\([^)]*shell\s*=\s*True/i,
    description: "O uso de shell=True no m\xF3dulo subprocess pode permitir inje\xE7\xE3o de comandos do sistema operacional.",
    remediation: "Passe argumentos como lista (ex: ['ls', '-l']) e defina shell=False."
  },
  {
    id: "PY-04",
    language: "python",
    name: "Modo Debug ativado em produ\xE7\xE3o (Flask / Django / FastAPI)",
    severity: "HIGH",
    cwe: "CWE-489 - Active Debug Code",
    owasp: "A05:2021 - Security Misconfiguration",
    regex: /(?:DEBUG\s*=\s*True|app\.run\s*\([^)]*debug\s*=\s*True)/,
    description: "DEBUG=True em produ\xE7\xE3o exp\xF5e stack traces detalhados e console interativo com execu\xE7\xE3o de c\xF3digo.",
    remediation: "Defina DEBUG = os.getenv('DEBUG', 'False').lower() == 'true'."
  },
  // ==========================================
  // PHP (Laravel, WordPress, Vanilla PHP)
  // ==========================================
  {
    id: "PHP-01",
    language: "php",
    name: "Inje\xE7\xE3o SQL via concatena\xE7\xE3o direta em mysqli / PDO",
    severity: "CRITICAL",
    cwe: "CWE-89 - SQL Injection",
    owasp: "A03:2021 - Injection",
    regex: /(?:mysqli_query|\$pdo->query|\$db->query)\s*\([^)]*\$(?:_GET|_POST|_REQUEST|id|input|email)/i,
    description: "Vari\xE1veis de entrada do usu\xE1rio concatenadas diretamente em queries SQL sem Prepared Statements.",
    remediation: "Utilize PDO com Prepared Statements: $stmt = $pdo->prepare('SELECT * FROM users WHERE email = :e'); $stmt->execute(['e' => $email]);"
  },
  {
    id: "PHP-02",
    language: "php",
    name: "Desserializa\xE7\xE3o insegura via unserialize()",
    severity: "CRITICAL",
    cwe: "CWE-502 - Deserialization of Untrusted Data",
    owasp: "A08:2021 - Software and Data Integrity Failures",
    regex: /\bunserialize\s*\(\s*\$(?:_GET|_POST|_COOKIE|_REQUEST|input)/,
    description: "unserialize() em dados de requisi\xE7\xF5es de clientes pode disparar cadeias POP de execu\xE7\xE3o de c\xF3digo (RCE).",
    remediation: "Substitua por json_decode($json, true) com JSON estruturado."
  },
  {
    id: "PHP-03",
    language: "php",
    name: "Inclus\xE3o din\xE2mica de arquivos / LFI (Local File Inclusion)",
    severity: "HIGH",
    cwe: "CWE-98 - Improper Control of Filename for Include/Require",
    owasp: "A01:2021 - Broken Access Control",
    regex: /\b(?:include|require|include_once|require_once)\s*\(?\s*\$(?:_GET|_POST|_REQUEST)/,
    description: "Incluir caminhos baseados em par\xE2metros do usu\xE1rio permite Local/Remote File Inclusion (LFI/RFI).",
    remediation: "Use uma lista branca (whitelist) restrita de arquivos autorizados para inclus\xE3o."
  },
  {
    id: "PHP-04",
    language: "php",
    name: "Execu\xE7\xE3o din\xE2mica perigosa com eval / assert / preg_replace /e",
    severity: "CRITICAL",
    cwe: "CWE-95 - Improper Neutralization of Directives in Dynamically Evaluated Code",
    owasp: "A03:2021 - Injection",
    regex: /\b(?:eval|assert)\s*\(\s*\$(?:_GET|_POST|_REQUEST)|preg_replace\s*\(\s*['"][^'"]*\/e['"]/i,
    description: "Avalia\xE7\xE3o din\xE2mica de c\xF3digo a partir de dados externos.",
    remediation: "Evite totalmente o uso de avalia\xE7\xE3o din\xE2mica com eval e flags depreciadas como /e em express\xF5es regulares."
  },
  // ==========================================
  // JAVA (Spring Boot, Jakarta EE, Quarkus)
  // ==========================================
  {
    id: "JAVA-01",
    language: "java",
    name: "Inje\xE7\xE3o SQL via concatena\xE7\xE3o em JDBC / JPA / Hibernate",
    severity: "CRITICAL",
    cwe: "CWE-89 - SQL Injection",
    owasp: "A03:2021 - Injection",
    regex: /(?:createQuery|createNativeQuery|executeQuery)\s*\(\s*["'].*?["']\s*\+\s*[a-zA-Z0-9_]+/i,
    description: "Concatena\xE7\xE3o direta de vari\xE1veis em queries HQL/JPQL ou JDBC.",
    remediation: "Utilize par\xE2metros nomeados ou posicionais: em.createQuery('SELECT u FROM User u WHERE u.email = :email').setParameter('email', email);"
  },
  {
    id: "JAVA-02",
    language: "java",
    name: "Desserializa\xE7\xE3o insegura com ObjectInputStream / XMLDecoder",
    severity: "CRITICAL",
    cwe: "CWE-502 - Deserialization of Untrusted Data",
    owasp: "A08:2021 - Software and Data Integrity Failures",
    regex: /new\s+(?:ObjectInputStream|XMLDecoder)\s*\(/,
    description: "Desserializa\xE7\xE3o de dados Java nativos de fluxos de rede sem valida\xE7\xE3o de filtros de classe (JEP 290).",
    remediation: "Utilize formatos seguros (JSON via Jackson com defaultTyping desativado) ou configure ObjectInputFilter estrito."
  },
  {
    id: "JAVA-03",
    language: "java",
    name: "Inje\xE7\xE3o de Express\xE3o SpEL (Spring Expression Language)",
    severity: "HIGH",
    cwe: "CWE-917 - Expression Language Injection",
    owasp: "A03:2021 - Injection",
    regex: /new\s+SpelExpressionParser\s*\(\)\.parseExpression\s*\(\s*(?!["'][^"']*["']\s*\))/i,
    description: "Interpreta\xE7\xE3o de SpEL baseada em entrada de usu\xE1rio permite execu\xE7\xE3o remota de c\xF3digo.",
    remediation: "Utilize SimpleEvaluationContext em vez de StandardEvaluationContext e restrinja permiss\xF5es de resolu\xE7\xE3o de tipos."
  },
  // ==========================================
  // C# / .NET (ASP.NET Core, Blazor, Web API)
  // ==========================================
  {
    id: "CS-01",
    language: "csharp",
    name: "Inje\xE7\xE3o SQL via SqlCommand ou FromSqlRaw sem par\xE2metros",
    severity: "CRITICAL",
    cwe: "CWE-89 - SQL Injection",
    owasp: "A03:2021 - Injection",
    regex: /(?:FromSqlRaw|ExecuteSqlRaw|SqlCommand)\s*\(\s*(?:\$["'].*?\{|["'].*?["']\s*\+\s*[a-zA-Z0-9_]+)/i,
    description: "Interpola\xE7\xE3o de strings em FromSqlRaw ou SqlCommand no Entity Framework / ADO.NET.",
    remediation: "Utilize FromSqlInterpolated ou adicione par\xE2metros com SqlParameter."
  },
  {
    id: "CS-02",
    language: "csharp",
    name: "Desserializa\xE7\xE3o perigosa com BinaryFormatter / NetDataContractSerializer",
    severity: "CRITICAL",
    cwe: "CWE-502 - Deserialization of Untrusted Data",
    owasp: "A08:2021 - Software and Data Integrity Failures",
    regex: /new\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter)\s*\(\)/,
    description: "BinaryFormatter \xE9 inerentemente inseguro no ecossistema .NET e n\xE3o deve ser usado.",
    remediation: "Substitua por System.Text.Json ou formatos estruturados seguros."
  },
  // ==========================================
  // GO (Golang / Gin / Fiber / Echo / Net/HTTP)
  // ==========================================
  {
    id: "GO-01",
    language: "go",
    name: "Inje\xE7\xE3o SQL via fmt.Sprintf em database/sql ou GORM",
    severity: "CRITICAL",
    cwe: "CWE-89 - SQL Injection",
    owasp: "A03:2021 - Injection",
    regex: /(?:db\.Query|db\.Exec|db\.Raw)\s*\(\s*fmt\.Sprintf\s*\(\s*["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)/i,
    description: "Montagem de consulta SQL via fmt.Sprintf permite inje\xE7\xE3o SQL no Go.",
    remediation: "Passe argumentos como par\xE2metros posicionais: db.Query('SELECT * FROM users WHERE id = ?', userId)."
  },
  {
    id: "GO-02",
    language: "go",
    name: "Servidor HTTP sem timeouts de leitura/escrita configurados (DoS)",
    severity: "MEDIUM",
    cwe: "CWE-400 - Uncontrolled Resource Consumption",
    owasp: "A04:2021 - Insecure Design",
    regex: /http\.ListenAndServe\s*\(/,
    description: "http.ListenAndServe padr\xE3o n\xE3o define ReadTimeout ou WriteTimeout, deixando o servidor suscet\xEDvel a ataques Slowloris.",
    remediation: "Instancie um &http.Server{ ReadHeaderTimeout: 5*time.Second, ReadTimeout: 10*time.Second, WriteTimeout: 10*time.Second }."
  },
  // ==========================================
  // JAVASCRIPT / TYPESCRIPT / NODE.JS
  // ==========================================
  {
    id: "JS-01",
    language: "javascript",
    name: "Inje\xE7\xE3o de C\xF3digo em DOM Sink (innerHTML / outerHTML)",
    severity: "HIGH",
    cwe: "CWE-79 - Cross-site Scripting",
    owasp: "A03:2021 - Injection",
    regex: /\b(?:innerHTML|outerHTML)\s*=\s*(?!["'`]\s*["'`])(?!\s*(?:escapeHtml|sanitizeInput|DOMPurify\.sanitize))/,
    description: "Atribui\xE7\xE3o direta a innerHTML sem sanitiza\xE7\xE3o pode permitir execu\xE7\xE3o de DOM XSS.",
    remediation: "Utilize textContent ou sanitizeInput() / Trusted Types API."
  },
  {
    id: "JS-02",
    language: "javascript",
    name: "Algoritmo JWT inseguro ('alg: none')",
    severity: "CRITICAL",
    cwe: "CWE-347 - Improper Verification of Cryptographic Signature",
    owasp: "A02:2021 - Cryptographic Failures",
    regex: /['"]alg['"]\s*:\s*['"]none['"]/i,
    description: "Algoritmo 'none' permite bypass de autentica\xE7\xE3o por tokens sem assinatura.",
    remediation: "Exija algoritmos criptogr\xE1ficos fortes como HS256 ou RS256."
  }
];

// src/agents/polyglot/engine.ts
var EXT_TO_LANG = {
  ".py": "python",
  ".php": "php",
  ".java": "java",
  ".cs": "csharp",
  ".go": "go",
  ".rb": "ruby",
  ".ts": "typescript",
  ".tsx": "typescript",
  ".js": "javascript",
  ".jsx": "javascript",
  ".mjs": "javascript",
  ".sql": "sql"
};
var TEST_DIR_NAMES2 = /* @__PURE__ */ new Set(["tests", "__tests__", "test", "spec"]);
function collectCodeFiles(dir, excludeTests = false, fileList = []) {
  if (!fs12.existsSync(dir)) return fileList;
  let entries = [];
  try {
    entries = fs12.readdirSync(dir, { withFileTypes: true });
  } catch {
    return fileList;
  }
  for (const entry of entries) {
    const fullPath = path12.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== "node_modules" && entry.name !== ".git" && entry.name !== "dist" && entry.name !== "vendor" && entry.name !== "target" && entry.name !== "bin" && entry.name !== "obj" && entry.name !== ".venv" && entry.name !== "venv" && !(excludeTests && TEST_DIR_NAMES2.has(entry.name.toLowerCase()))) {
        collectCodeFiles(fullPath, excludeTests, fileList);
      }
    } else if (entry.isFile()) {
      if (excludeTests && /\.(?:test|spec)\.[a-z0-9]+$/i.test(entry.name)) {
        continue;
      }
      const ext = path12.extname(entry.name).toLowerCase();
      const lang = EXT_TO_LANG[ext];
      if (lang) {
        fileList.push({ fullPath, lang });
      }
    }
  }
  return fileList;
}
function runPolyglotAudit(targetDir = ".", options) {
  const techStack = detectLocalTechStack(targetDir);
  const files = collectCodeFiles(targetDir, options?.excludeTests ?? false);
  const findings = [];
  for (const { fullPath, lang } of files) {
    let content = "";
    try {
      const stat = fs12.statSync(fullPath);
      if (stat.size > 1024 * 1024) continue;
      content = fs12.readFileSync(fullPath, "utf-8");
    } catch {
      continue;
    }
    const lines = content.split(/\r?\n/);
    const relevantRules = POLYGLOT_SECURITY_RULES.filter(
      (r) => r.language === lang || lang === "typescript" && r.language === "javascript"
    );
    for (const rule of relevantRules) {
      lines.forEach((line, index) => {
        const trimmed = line.trim();
        if (trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("/*") || trimmed.startsWith("*") || /^(?:regex|pattern)\s*:\s*\//.test(trimmed)) {
          return;
        }
        if (rule.regex.test(line)) {
          findings.push({
            ruleId: rule.id,
            ruleName: rule.name,
            language: lang,
            severity: rule.severity,
            cwe: rule.cwe,
            owasp: rule.owasp,
            file: path12.relative(targetDir, fullPath).replace(/\\/g, "/"),
            line: index + 1,
            snippet: line.trim().slice(0, 100),
            description: rule.description,
            remediation: rule.remediation
          });
        }
      });
    }
  }
  let maxCvss = 0;
  for (const f of findings) {
    if (f.severity === "CRITICAL" && maxCvss < 9) maxCvss = 9;
    if (f.severity === "HIGH" && maxCvss < 7.5) maxCvss = 7.5;
    if (f.severity === "MEDIUM" && maxCvss < 5) maxCvss = 5;
  }
  return {
    techStack,
    filesScanned: files.length,
    findings,
    cvssScore: maxCvss,
    status: findings.length === 0 ? "PASSED" : "FAILED",
    timestamp: (/* @__PURE__ */ new Date()).toISOString()
  };
}

// src/lib/security/external-adapters.ts
import { execFile } from "node:child_process";
import path13 from "node:path";
var TOOL_METADATA = {
  semgrep: {
    versionArgs: ["--version"],
    description: "SAST baseado em AST para dezenas de linguagens",
    installHint: "pip install semgrep (ou brew install semgrep)"
  },
  trivy: {
    versionArgs: ["--version"],
    description: "Scanner de vulnerabilidades, IaC e containers (Aqua Security)",
    installHint: "winget install AquaSecurity.Trivy (ou brew install trivy)"
  },
  gitleaks: {
    versionArgs: ["version"],
    description: "Detector de segredos e hist\xF3rico Git",
    installHint: "winget install Gitleaks.Gitleaks (ou brew install gitleaks)"
  },
  nuclei: {
    versionArgs: ["-version"],
    description: "Scanner DAST baseado em templates YAML (ProjectDiscovery)",
    installHint: "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  }
};
function defaultExecFile(cmd, args2, options) {
  return new Promise((resolve) => {
    const resolved = resolveExecutable(cmd);
    let execBin = resolved.found && resolved.resolvedPath ? resolved.resolvedPath : cmd;
    let execArgs = args2;
    if (process.platform === "win32" && resolved.found && resolved.isWindowsBatchShim && resolved.resolvedPath) {
      const unsafeArg = args2.some((a) => /[&|<>^%\r\n]/.test(a));
      if (unsafeArg) {
        resolve({
          stdout: "",
          stderr: "Argumento cont\xE9m metacaractere n\xE3o permitido para batch shim no Windows.",
          exitCode: 1
        });
        return;
      }
      execBin = process.env.ComSpec || "cmd.exe";
      execArgs = ["/d", "/s", "/c", resolved.resolvedPath, ...args2];
    }
    execFile(
      execBin,
      execArgs,
      {
        cwd: options.cwd,
        timeout: options.timeoutMs,
        maxBuffer: 10 * 1024 * 1024,
        windowsHide: true,
        shell: false
      },
      (error, stdout, stderr) => {
        if (error) {
          const errCode = error.code;
          if (errCode === "ENOENT") {
            resolve({
              stdout: "",
              stderr: stderr || "",
              exitCode: 127,
              notFound: true
            });
            return;
          }
          const numericExit = typeof error.code === "number" ? error.code : 1;
          resolve({
            stdout: stdout || "",
            stderr: stderr || error.message,
            exitCode: numericExit
          });
          return;
        }
        resolve({
          stdout: stdout || "",
          stderr: stderr || "",
          exitCode: 0
        });
      }
    );
  });
}
function redactSecretValue(secret) {
  if (!secret || secret.length <= 8) return "********";
  return `${secret.slice(0, 4)}...${secret.slice(-4)}`;
}
function normalizeSeverity(raw) {
  const s = typeof raw === "string" ? raw.toUpperCase() : "";
  if (s === "CRITICAL") return "CRITICAL";
  if (s === "HIGH" || s === "ERROR") return "HIGH";
  if (s === "MEDIUM" || s === "WARNING" || s === "MODERATE") return "MEDIUM";
  if (s === "LOW") return "LOW";
  return "INFO";
}
function parseSemgrepJson(stdout, targetDir = process.cwd()) {
  if (!stdout.trim()) return [];
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  const absDir = path13.resolve(targetDir);
  const findings = [];
  for (const item of parsed.results || []) {
    const checkId = typeof item.check_id === "string" ? item.check_id : "SEMGREP-RULE";
    const rawPath = typeof item.path === "string" ? item.path : ".";
    const relPath = path13.isAbsolute(rawPath) ? path13.relative(absDir, rawPath).replace(/\\/g, "/") : rawPath.replace(/\\/g, "/");
    const start = item.start?.line;
    const extra = item.extra || {};
    const metadata = extra.metadata || {};
    const rawSev = metadata.impact === "HIGH" && extra.severity === "ERROR" ? "CRITICAL" : extra.severity;
    const cweList = Array.isArray(metadata.cwe) ? metadata.cwe : typeof metadata.cwe === "string" ? [metadata.cwe] : [];
    const cwe = typeof cweList[0] === "string" ? cweList[0].split(":")[0] : void 0;
    findings.push({
      id: checkId,
      agent: "code",
      category: "SEMGREP_SAST",
      severity: normalizeSeverity(rawSev),
      title: typeof extra.message === "string" ? extra.message.slice(0, 140) : checkId,
      fileOrTarget: relPath,
      lineNumber: typeof start === "number" ? start : 1,
      cwe,
      evidence: typeof extra.lines === "string" ? extra.lines.trim().slice(0, 120) : checkId,
      remediation: typeof metadata.fix === "string" ? metadata.fix : "Revise o padr\xE3o apontado pelo Semgrep e aplique sanitiza\xE7\xE3o/valida\xE7\xE3o."
    });
  }
  return findings;
}
function parseTrivyJson(stdout) {
  if (!stdout.trim()) return [];
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  const findings = [];
  for (const res of parsed.Results || []) {
    const target = typeof res.Target === "string" ? res.Target.replace(/\\/g, "/") : ".";
    const vulns = Array.isArray(res.Vulnerabilities) ? res.Vulnerabilities : [];
    for (const v of vulns) {
      if (!v || typeof v !== "object") continue;
      const row = v;
      const id = typeof row.VulnerabilityID === "string" ? row.VulnerabilityID : "TRIVY-CVE";
      const pkgName = typeof row.PkgName === "string" ? row.PkgName : "package";
      const installed = typeof row.InstalledVersion === "string" ? row.InstalledVersion : "";
      const fixed = typeof row.FixedVersion === "string" ? row.FixedVersion : "";
      findings.push({
        id,
        agent: "deps",
        category: "TRIVY_CVE",
        severity: normalizeSeverity(row.Severity),
        title: `${pkgName}@${installed}: ${typeof row.Title === "string" ? row.Title : id}`,
        fileOrTarget: target,
        cwe: id,
        evidence: `Trivy detectou ${id} em ${pkgName}@${installed}`,
        remediation: fixed ? `Atualizar '${pkgName}' para >= ${fixed}.` : "Avalie mitiga\xE7\xE3o ou substitui\xE7\xE3o do pacote."
      });
    }
    const misconfigs = Array.isArray(res.Misconfigurations) ? res.Misconfigurations : [];
    for (const m of misconfigs) {
      if (!m || typeof m !== "object") continue;
      const row = m;
      const cause = row.CauseMetadata || {};
      findings.push({
        id: typeof row.ID === "string" ? row.ID : "TRIVY-MISCONFIG",
        agent: "infra",
        category: "TRIVY_MISCONFIG",
        severity: normalizeSeverity(row.Severity),
        title: typeof row.Title === "string" ? row.Title : "Misconfigura\xE7\xE3o IaC",
        fileOrTarget: target,
        lineNumber: typeof cause.StartLine === "number" ? cause.StartLine : 1,
        evidence: typeof row.Message === "string" ? row.Message.slice(0, 120) : target,
        remediation: typeof row.Resolution === "string" ? row.Resolution : "Corrija a configura\xE7\xE3o IaC conforme recomenda\xE7\xE3o do Trivy."
      });
    }
    const secrets = Array.isArray(res.Secrets) ? res.Secrets : [];
    for (const s of secrets) {
      if (!s || typeof s !== "object") continue;
      const row = s;
      findings.push({
        id: typeof row.RuleID === "string" ? row.RuleID : "TRIVY-SECRET",
        agent: "secrets",
        category: "TRIVY_SECRET",
        severity: normalizeSeverity(row.Severity || "CRITICAL"),
        title: typeof row.Title === "string" ? row.Title : "Segredo detectado pelo Trivy",
        fileOrTarget: target,
        lineNumber: typeof row.StartLine === "number" ? row.StartLine : 1,
        cwe: "CWE-798",
        evidence: `Secret redacted: ${redactSecretValue(typeof row.Match === "string" ? row.Match : void 0)}`,
        remediation: "Remova a credencial do arquivo e rotacione o segredo imediatamente."
      });
    }
  }
  return findings;
}
function parseGitleaksJson(stdout) {
  if (!stdout.trim()) return [];
  let parsed;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const findings = [];
  for (const item of parsed) {
    if (!item || typeof item !== "object") continue;
    const row = item;
    const ruleId = typeof row.RuleID === "string" ? row.RuleID : "GITLEAKS-SECRET";
    const desc = typeof row.Description === "string" ? row.Description : ruleId;
    const file = typeof row.File === "string" ? row.File.replace(/\\/g, "/") : ".";
    const line = typeof row.StartLine === "number" ? row.StartLine : 1;
    const rawSecret = typeof row.Secret === "string" ? row.Secret : typeof row.Match === "string" ? row.Match : "";
    findings.push({
      id: ruleId,
      agent: "secrets",
      category: "GITLEAKS",
      severity: "CRITICAL",
      title: desc,
      fileOrTarget: file,
      lineNumber: line,
      cwe: "CWE-798",
      evidence: `Redacted match: ${redactSecretValue(rawSecret)}`,
      remediation: "Remova o segredo do reposit\xF3rio/hist\xF3rico Git e rotacione a credencial."
    });
  }
  return findings;
}
function parseNucleiJsonl(stdout) {
  if (!stdout.trim()) return [];
  const findings = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    let row;
    try {
      row = JSON.parse(trimmed);
    } catch {
      continue;
    }
    const templateId = typeof row["template-id"] === "string" ? row["template-id"] : "NUCLEI-TEMPLATE";
    const info = row.info || {};
    const classification = info.classification || {};
    const cveRaw = classification["cve-id"];
    const cve = Array.isArray(cveRaw) ? String(cveRaw[0] || "") : typeof cveRaw === "string" ? cveRaw : void 0;
    findings.push({
      id: templateId,
      agent: "edge",
      category: "NUCLEI_DAST",
      severity: normalizeSeverity(info.severity),
      title: typeof info.name === "string" ? info.name : templateId,
      fileOrTarget: typeof row["matched-at"] === "string" ? row["matched-at"] : typeof row.host === "string" ? row.host : "target",
      cwe: cve || void 0,
      evidence: typeof row["matcher-name"] === "string" ? `Matcher: ${row["matcher-name"]}` : templateId,
      remediation: typeof info.remediation === "string" ? info.remediation : "Aplique o patch ou hardening recomendado pelo template Nuclei."
    });
  }
  return findings;
}
async function detectInstalledExternalTools(options) {
  const execFn = options?.execImpl ?? defaultExecFile;
  const cwd = path13.resolve(options?.cwd || ".");
  const tools = ["semgrep", "trivy", "gitleaks", "nuclei"];
  return Promise.all(
    tools.map(async (tool) => {
      const meta = TOOL_METADATA[tool];
      const installHint = getOsInstallHint(tool);
      const res = await execFn(tool, meta.versionArgs, { cwd, timeoutMs: 3e3 });
      if (res.notFound) {
        return {
          tool,
          available: false,
          version: null,
          description: meta.description,
          installHint
        };
      }
      const combined = `${res.stdout} ${res.stderr}`.trim();
      const verMatch = combined.match(/\bv?(\d+\.\d+\.\d+(?:-[a-zA-Z0-9.]+)?)/);
      return {
        tool,
        available: res.exitCode === 0 || Boolean(verMatch),
        version: verMatch ? verMatch[1] : combined.split(/\r?\n/)[0]?.slice(0, 40) || null,
        description: meta.description,
        installHint
      };
    })
  );
}
async function runExternalAdapters(options = {}) {
  const start = Date.now();
  const absDir = path13.resolve(options.targetDir || ".");
  const execFn = options.execImpl ?? defaultExecFile;
  const timeoutMs = options.timeoutMs ?? 6e4;
  const config = options.config ?? loadObsidianConfig();
  const requestedTools = new Set(
    options.tools && options.tools.length > 0 ? options.tools : ["semgrep", "trivy", "gitleaks", "nuclei"]
  );
  const toolsChecked = await detectInstalledExternalTools({ execImpl: execFn, cwd: absDir });
  const summaries = [];
  const findings = [];
  for (const status of toolsChecked) {
    if (!requestedTools.has(status.tool)) continue;
    const t0 = Date.now();
    if (!status.available) {
      summaries.push({
        tool: status.tool,
        status: "NOT_INSTALLED",
        version: null,
        findingsCount: 0,
        durationMs: Date.now() - t0,
        summary: `N\xE3o instalado. Instale via: ${status.installHint}`
      });
      continue;
    }
    if (status.tool === "nuclei") {
      if (!options.targetUrl) {
        summaries.push({
          tool: "nuclei",
          status: "SKIPPED",
          version: status.version,
          findingsCount: 0,
          durationMs: Date.now() - t0,
          summary: "Nenhuma --url informada para varredura DAST com Nuclei."
        });
        continue;
      }
      const scope = validateTargetScope(options.targetUrl, config);
      if (!scope.allowed) {
        summaries.push({
          tool: "nuclei",
          status: "BLOCKED",
          version: status.version,
          findingsCount: 0,
          durationMs: Date.now() - t0,
          summary: `Bloqueado pelo Scope Guard: ${scope.reason}`
        });
        continue;
      }
    }
    let args2 = [];
    if (status.tool === "semgrep") {
      args2 = ["scan", "--config", "auto", "--json", "--quiet", absDir];
    } else if (status.tool === "trivy") {
      args2 = ["fs", "--format", "json", "--quiet", absDir];
    } else if (status.tool === "gitleaks") {
      args2 = [
        "detect",
        "--source",
        absDir,
        "--no-git",
        "--report-format",
        "json",
        "--report-path",
        "-"
      ];
    } else if (status.tool === "nuclei" && options.targetUrl) {
      args2 = [
        "-u",
        options.targetUrl,
        "-jsonl",
        "-silent",
        "-severity",
        "medium,high,critical"
      ];
    }
    const res = await execFn(status.tool, args2, { cwd: absDir, timeoutMs });
    let toolFindings = [];
    if (status.tool === "semgrep") {
      toolFindings = parseSemgrepJson(res.stdout, absDir);
    } else if (status.tool === "trivy") {
      toolFindings = parseTrivyJson(res.stdout);
    } else if (status.tool === "gitleaks") {
      toolFindings = parseGitleaksJson(res.stdout);
    } else if (status.tool === "nuclei") {
      toolFindings = parseNucleiJsonl(res.stdout);
    }
    const hasCritOrHigh = toolFindings.some(
      (f) => f.severity === "CRITICAL" || f.severity === "HIGH"
    );
    const runStatus = toolFindings.length === 0 ? res.exitCode > 1 && !res.stdout.trim() ? "ERROR" : "PASSED" : hasCritOrHigh ? "FAILED" : "WARNING";
    findings.push(...toolFindings);
    summaries.push({
      tool: status.tool,
      status: runStatus,
      version: status.version,
      findingsCount: toolFindings.length,
      durationMs: Date.now() - t0,
      summary: runStatus === "ERROR" ? `Falha na execu\xE7\xE3o (${res.stderr.slice(0, 100)})` : `${toolFindings.length} achado(s) normalizado(s)`
    });
  }
  return {
    directory: absDir,
    targetUrl: options.targetUrl ?? null,
    toolsChecked,
    summaries,
    findings,
    durationMs: Date.now() - start
  };
}

// src/lib/security/git-diff-helper.ts
import { execFileSync } from "node:child_process";
import path14 from "node:path";
function normalizeRepoRelPath(filePath, repoRoot) {
  const cleaned = filePath.trim().replace(/\\/g, "/");
  if (!cleaned) return "";
  if (path14.isAbsolute(cleaned)) {
    return path14.relative(repoRoot, cleaned).replace(/\\/g, "/");
  }
  return cleaned.replace(/^\.\//, "");
}
function getChangedFiles(targetDir = process.cwd(), options) {
  const absDir = path14.resolve(targetDir);
  const runGit = options?.execFileSyncImpl ?? execFileSync;
  const execGit = (args2) => {
    const out = runGit("git", args2, {
      cwd: absDir,
      encoding: "utf8",
      shell: false,
      windowsHide: true,
      timeout: 5e3
    });
    return typeof out === "string" ? out : String(out ?? "");
  };
  try {
    execGit(["rev-parse", "--is-inside-work-tree"]);
  } catch (err) {
    return {
      isGitRepo: false,
      changedFiles: [],
      error: err instanceof Error ? err.message : "Not a git repository"
    };
  }
  const files = /* @__PURE__ */ new Set();
  const baseRef = options?.baseRef?.trim();
  if (baseRef) {
    if (baseRef.startsWith("-")) {
      return {
        isGitRepo: true,
        baseRef,
        changedFiles: [],
        error: "Invalid baseRef starting with '-'"
      };
    }
    try {
      const diffOut = execGit(["diff", "--name-only", "--diff-filter=ACMRT", baseRef, "HEAD"]);
      for (const line of diffOut.split(/\r?\n/)) {
        const norm = normalizeRepoRelPath(line, absDir);
        if (norm) files.add(norm);
      }
    } catch {
    }
  }
  try {
    const statusOut = execGit(["status", "--porcelain=v1", "-uall"]);
    for (const rawLine of statusOut.split(/\r?\n/)) {
      if (!rawLine || rawLine.length < 4) continue;
      const body = rawLine.slice(3).trim();
      const arrowIdx = body.indexOf(" -> ");
      const target = arrowIdx !== -1 ? body.slice(arrowIdx + 4) : body;
      const unquoted = target.replace(/^"|"$/g, "");
      const norm = normalizeRepoRelPath(unquoted, absDir);
      if (norm) files.add(norm);
    }
  } catch {
  }
  if (!baseRef && files.size === 0) {
    try {
      const lastCommitOut = execGit(["diff", "--name-only", "--diff-filter=ACMRT", "HEAD~1", "HEAD"]);
      for (const line of lastCommitOut.split(/\r?\n/)) {
        const norm = normalizeRepoRelPath(line, absDir);
        if (norm) files.add(norm);
      }
    } catch {
    }
  }
  return {
    isGitRepo: true,
    ...baseRef ? { baseRef } : {},
    changedFiles: Array.from(files).sort()
  };
}

// src/lib/security/squad-orchestrator.ts
var ALL_AGENTS = [
  "secrets",
  "code",
  "deps",
  "infra",
  "db",
  "browser",
  "ai",
  "edge"
];
var SEVERITY_RANK2 = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1
};
function isTestPath(relPath) {
  const norm = relPath.replace(/\\/g, "/").toLowerCase();
  return norm.startsWith("tests/") || norm.includes("/tests/") || norm.startsWith("__tests__/") || /\.(?:test|spec)\.[a-z0-9]+$/i.test(norm);
}
function isDotEnvGitIgnored(targetDir) {
  try {
    const gitignorePath = path15.join(targetDir, ".gitignore");
    if (!fs13.existsSync(gitignorePath)) return false;
    const content = fs13.readFileSync(gitignorePath, "utf-8");
    return /^\s*\.env\b/m.test(content);
  } catch {
    return false;
  }
}
function buildAgentSummary(id, name, scope, itemsScanned, findings, durationMs, summary) {
  const criticalCount = findings.filter((f) => f.severity === "CRITICAL").length;
  const highCount = findings.filter((f) => f.severity === "HIGH").length;
  const nonInfoCount = findings.filter((f) => f.severity !== "INFO").length;
  const status = criticalCount > 0 || highCount > 0 ? "FAILED" : nonInfoCount > 0 ? "WARNING" : "PASSED";
  return {
    id,
    name,
    scope,
    status,
    itemsScanned,
    findingsCount: findings.length,
    criticalCount,
    highCount,
    durationMs,
    summary
  };
}
function correlateCrossLayerRisks(findings) {
  const chains = [];
  const hasBrowserOrCodeXss = findings.some(
    (f) => (f.agent === "browser" || f.agent === "code") && (f.id.startsWith("DOM-") || f.id === "JS-01" || /xss|innerHTML|document\.write/i.test(f.title))
  );
  const hasEdgeMissingCsp = findings.some(
    (f) => f.agent === "edge" && (f.id === "EDGE-MISSING-CSP" || f.id === "EDGE-COOKIE-INSECURE")
  );
  if (hasBrowserOrCodeXss && hasEdgeMissingCsp) {
    chains.push({
      id: "CHAIN-XSS-NO-CSP",
      severity: "CRITICAL",
      title: "Cadeia XSS -> Sequestro de Sess\xE3o (DOM Sink no c\xF3digo + CSP/Cookie ausente na borda)",
      involvedAgents: ["browser", "edge"],
      explanation: "H\xE1 sinks XSS no frontend/c\xF3digo sem prote\xE7\xE3o compensat\xF3ria de Content-Security-Policy ou flags HttpOnly na borda HTTP.",
      remediation: "Elimine os DOM sinks inseguros (use textContent/DOMPurify) e configure CSP restritiva + cookies HttpOnly/Secure."
    });
  }
  const hasContainerRootOrPriv = findings.some(
    (f) => f.agent === "infra" && (f.id === "DOCKER-ROOT-USER" || f.id === "COMPOSE-PRIVILEGED" || f.id === "K8S-PRIVILEGED")
  );
  const hasCriticalOrMaliciousDep = findings.some(
    (f) => f.agent === "deps" && (f.severity === "CRITICAL" || f.category === "MALICIOUS_PACKAGE" || f.category === "MALICIOUS_SCRIPT")
  );
  if (hasContainerRootOrPriv && hasCriticalOrMaliciousDep) {
    chains.push({
      id: "CHAIN-ROOT-RCE",
      severity: "CRITICAL",
      title: "Cadeia Container Escape / RCE como Root (Depend\xEAncia cr\xEDtica + Container privilegiado/root)",
      involvedAgents: ["infra", "deps"],
      explanation: "Uma vulnerabilidade cr\xEDtica ou pacote malicioso nas depend\xEAncias combinada com container rodando como root/privileged amplia o impacto para controle total do ambiente.",
      remediation: "Atualize ou remova as depend\xEAncias cr\xEDticas e configure USER n\xE3o-root + privileged: false no container."
    });
  }
  const hasSecretOrCiSecret = findings.some(
    (f) => f.agent === "secrets" && f.severity !== "INFO" || f.agent === "infra" && (f.id === "DOCKER-SECRET-ENV-ARG" || f.id === "COMPOSE-HARDCODED-SECRET")
  );
  const hasDbOrCiInjection = findings.some(
    (f) => f.agent === "db" && (f.severity === "CRITICAL" || f.severity === "HIGH") || f.agent === "infra" && (f.id === "GHA-SCRIPT-INJECTION" || f.id === "GHA-WRITE-ALL-PERMISSIONS")
  );
  if (hasSecretOrCiSecret && hasDbOrCiInjection) {
    chains.push({
      id: "CHAIN-SECRET-CI-DB",
      severity: "CRITICAL",
      title: "Cadeia Exposi\xE7\xE3o de Credencial + Falha Estrutural em CI/CD ou Banco de Dados",
      involvedAgents: ["secrets", "infra", "db"],
      explanation: "Segredos expostos no reposit\xF3rio/containers combinados com falhas em RLS do banco ou permiss\xF5es/injection no CI/CD facilitam movimenta\xE7\xE3o lateral.",
      remediation: "Rotacione todas as credenciais expostas, habilite RLS nas tabelas SQL e aplique menor privil\xE9gio no GitHub Actions."
    });
  }
  const hasAiRisk = findings.some((f) => f.agent === "ai");
  const hasHighSink = findings.some(
    (f) => (f.agent === "browser" || f.agent === "code") && (f.severity === "CRITICAL" || f.severity === "HIGH")
  );
  if (hasAiRisk && hasHighSink) {
    chains.push({
      id: "CHAIN-LLM-INJECTION-SINK",
      severity: "CRITICAL",
      title: "Cadeia Prompt Injection -> Execu\xE7\xE3o/XSS em Sink de Sa\xEDda",
      involvedAgents: ["ai", "browser"],
      explanation: "Riscos de manipula\xE7\xE3o de prompt ou sa\xEDda n\xE3o validada de IA coexistem com sinks perigosos no c\xF3digo.",
      remediation: "Valide toda sa\xEDda de LLM com Zod, sanitize antes de renderizar e isole entradas com Nonce."
    });
  }
  return chains;
}
async function runUnifiedSquadAudit(options = {}) {
  const start = Date.now();
  const absDir = path15.resolve(options.targetDir || ".");
  const activeAgents = new Set(
    options.agents && options.agents.length > 0 ? options.agents : ALL_AGENTS
  );
  const includeTests = options.includeTests ?? false;
  const config = options.config ?? loadObsidianConfig();
  const techStack = detectLocalTechStack(absDir);
  const agentSummaries = [];
  const allFindings = [];
  if (activeAgents.has("secrets")) {
    const t0 = Date.now();
    const secretReport = scanDirectoryForSecrets(absDir);
    const dotEnvIgnored = isDotEnvGitIgnored(absDir);
    const findings = [];
    for (const f of secretReport.findings) {
      if (!includeTests && isTestPath(f.filePath)) continue;
      if (f.ruleId === "sensitive-file-exposed" && path15.basename(f.filePath).startsWith(".env") && dotEnvIgnored) {
        findings.push({
          id: f.ruleId,
          agent: "secrets",
          category: f.category,
          severity: "INFO",
          title: `Arquivo local '${path15.basename(f.filePath)}' presente (protegido no .gitignore)`,
          fileOrTarget: f.filePath,
          lineNumber: f.lineNumber,
          cwe: "CWE-200",
          evidence: "Arquivo .env local listado no .gitignore",
          remediation: "Garanta que o arquivo nunca seja commitado em branches p\xFAblicos."
        });
        continue;
      }
      findings.push({
        id: f.ruleId,
        agent: "secrets",
        category: f.category,
        severity: f.severity,
        title: f.description,
        fileOrTarget: f.filePath,
        lineNumber: f.lineNumber,
        cwe: "CWE-798",
        evidence: f.snippet,
        remediation: "Remova o segredo do c\xF3digo-fonte, rotacione a credencial e use vari\xE1veis de ambiente."
      });
    }
    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "secrets",
        "Secrets & Credentials Hunter",
        "INTERNAL",
        secretReport.totalFilesScanned,
        findings,
        Date.now() - t0,
        `${secretReport.totalFilesScanned} arquivos escaneados`
      )
    );
  }
  if (activeAgents.has("code")) {
    const t0 = Date.now();
    const polyReport = runPolyglotAudit(absDir, { excludeTests: !includeTests });
    const findings = polyReport.findings.map((f) => ({
      id: f.ruleId,
      agent: "code",
      category: f.language.toUpperCase(),
      severity: f.severity,
      title: f.ruleName,
      fileOrTarget: f.file.replace(/\\/g, "/"),
      lineNumber: f.line,
      cwe: f.cwe.split(" ")[0],
      evidence: f.snippet,
      remediation: f.remediation
    }));
    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "code",
        "Polyglot Code Sentinel (SAST)",
        "INTERNAL",
        polyReport.filesScanned,
        findings,
        Date.now() - t0,
        `${polyReport.filesScanned} arquivos de c\xF3digo (${polyReport.techStack.languages.join(", ") || "N/A"})`
      )
    );
  }
  if (activeAgents.has("deps")) {
    const t0 = Date.now();
    const depsReport = await auditProjectDependencies(absDir, {
      offline: options.offline,
      includeDev: options.includeDev,
      cacheDir: options.cacheDir,
      fetchImpl: options.fetchImpl,
      vexPath: options.vexPath
    });
    const findings = [
      ...depsReport.vulnerabilities.map((v) => ({
        id: v.id,
        agent: "deps",
        category: v.isMalicious ? "MALICIOUS_PACKAGE" : "DEPENDENCY_CVE",
        severity: v.severity,
        title: `${v.packageName}@${v.installedVersion}: ${v.summary}`,
        fileOrTarget: v.sourceFile,
        cwe: v.cveIds[0] || v.id,
        evidence: `Ecossistema ${v.ecosystem}${v.inCisaKev ? " [CISA KEV]" : ""}${v.isMalicious ? " [MALICIOUS]" : ""}`,
        remediation: v.fixedVersion ? `Atualizar '${v.packageName}' para >= ${v.fixedVersion}.` : "Avalie mitiga\xE7\xE3o ou substitui\xE7\xE3o do pacote."
      })),
      ...depsReport.supplyChainFindings.map((s) => ({
        id: s.id,
        agent: "deps",
        category: s.category,
        severity: s.severity,
        title: s.title,
        fileOrTarget: s.filePath,
        cwe: "CWE-829",
        evidence: s.evidence,
        remediation: s.remediation
      }))
    ];
    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "deps",
        "Supply Chain & Dependencies (SCA)",
        "INTERNAL",
        depsReport.totalPackagesScanned,
        findings,
        Date.now() - t0,
        `${depsReport.totalPackagesScanned} pacotes (${depsReport.ecosystemsDetected.join(", ") || "nenhum"})`
      )
    );
  }
  if (activeAgents.has("infra")) {
    const t0 = Date.now();
    const infraReport = auditProjectInfra(absDir);
    const findings = infraReport.findings.map((f) => ({
      id: f.id,
      agent: "infra",
      category: f.category,
      severity: f.severity,
      title: f.title,
      fileOrTarget: f.filePath,
      lineNumber: f.lineNumber,
      cwe: f.cwe,
      evidence: f.evidence,
      remediation: f.remediation
    }));
    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "infra",
        "Infra, Containers & CI/CD (IaC)",
        "INTERNAL",
        infraReport.filesScanned,
        findings,
        Date.now() - t0,
        `${infraReport.filesScanned} arquivos IaC (${infraReport.categoriesDetected.join(", ") || "nenhum"})`
      )
    );
  }
  if (activeAgents.has("db")) {
    const t0 = Date.now();
    const dbReport = auditDatabaseSecurity(absDir, { excludeTests: !includeTests });
    const findings = dbReport.findings.map((f) => ({
      id: f.id,
      agent: "db",
      category: "DATABASE_RLS",
      severity: f.severity,
      title: f.title,
      fileOrTarget: f.filePath,
      lineNumber: f.lineNumber,
      cwe: f.cwe,
      evidence: f.evidence,
      remediation: f.remediation
    }));
    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "db",
        "DB & RLS Guardian",
        "INTERNAL",
        dbReport.sqlFilesScanned + dbReport.ormFilesScanned,
        findings,
        Date.now() - t0,
        `${dbReport.sqlFilesScanned} SQL + ${dbReport.ormFilesScanned} arquivos ORM`
      )
    );
  }
  if (activeAgents.has("browser")) {
    const t0 = Date.now();
    const browserReport = auditBrowserHardening(absDir, { excludeTests: !includeTests });
    const findings = browserReport.findings.map((f) => ({
      id: f.id,
      agent: "browser",
      category: "DOM_SECURITY",
      severity: f.severity,
      title: f.title,
      fileOrTarget: f.filePath,
      lineNumber: f.lineNumber,
      cwe: f.cwe,
      evidence: f.evidence,
      remediation: f.remediation
    }));
    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "browser",
        "Browser Hardening Sentinel",
        "INTERNAL",
        browserReport.filesScanned,
        findings,
        Date.now() - t0,
        `${browserReport.filesScanned} arquivos frontend`
      )
    );
  }
  if (activeAgents.has("ai")) {
    const t0 = Date.now();
    const aiReport = auditAiLlmSecurity(absDir, { excludeTests: !includeTests });
    const findings = aiReport.findings.map((f) => ({
      id: f.id,
      agent: "ai",
      category: "OWASP_LLM",
      severity: f.severity,
      title: f.title,
      fileOrTarget: f.filePath,
      lineNumber: f.lineNumber,
      cwe: f.cwe,
      evidence: f.evidence,
      remediation: f.remediation
    }));
    allFindings.push(...findings);
    agentSummaries.push(
      buildAgentSummary(
        "ai",
        "AI Red Teamer (LLM Guard)",
        "INTERNAL",
        aiReport.filesScanned,
        findings,
        Date.now() - t0,
        `${aiReport.filesScanned} arquivos analisados`
      )
    );
  }
  if (activeAgents.has("edge")) {
    if (!options.targetUrl) {
      agentSummaries.push({
        id: "edge",
        name: "Edge & Perimeter Guardian",
        scope: "EXTERNAL",
        status: "SKIPPED",
        itemsScanned: 0,
        findingsCount: 0,
        criticalCount: 0,
        highCount: 0,
        durationMs: 0,
        summary: "Nenhuma --url informada (auditoria apenas interna)."
      });
    } else {
      const t0 = Date.now();
      const scope = validateTargetScope(options.targetUrl, config);
      if (!scope.allowed) {
        const blockFinding = {
          id: "EDGE-SCOPE-BLOCKED",
          agent: "edge",
          category: "SCOPE_GUARD",
          severity: "HIGH",
          title: `Alvo externo bloqueado pelo Scope Guard (${scope.errorCode})`,
          fileOrTarget: options.targetUrl,
          cwe: "CWE-284",
          evidence: scope.reason || "Alvo n\xE3o autorizado",
          remediation: "Adicione o dom\xEDnio em scope.allowlist no chimeraguard.config.json se for autorizado."
        };
        allFindings.push(blockFinding);
        agentSummaries.push({
          id: "edge",
          name: "Edge & Perimeter Guardian",
          scope: "EXTERNAL",
          status: "BLOCKED",
          itemsScanned: 0,
          findingsCount: 1,
          criticalCount: 0,
          highCount: 1,
          durationMs: Date.now() - t0,
          summary: `Bloqueado pelo Scope Guard: ${scope.reason}`
        });
      } else {
        const edgeFn = options.edgeAuditImpl ?? auditUniversalEndpoint;
        const edgeReport = await edgeFn(options.targetUrl);
        const edgeFindings = [];
        if (!edgeReport.securityHeaders.csp.present) {
          edgeFindings.push({
            id: "EDGE-MISSING-CSP",
            agent: "edge",
            category: "HTTP_HEADERS",
            severity: "HIGH",
            title: "Content-Security-Policy (CSP) ausente na borda HTTP",
            fileOrTarget: options.targetUrl,
            cwe: "CWE-79",
            evidence: "Cabe\xE7alho Content-Security-Policy n\xE3o enviado",
            remediation: "Configure Content-Security-Policy restritiva no proxy/servidor."
          });
        }
        if (!edgeReport.securityHeaders.hsts.present) {
          edgeFindings.push({
            id: "EDGE-MISSING-HSTS",
            agent: "edge",
            category: "HTTP_HEADERS",
            severity: "MEDIUM",
            title: "Strict-Transport-Security (HSTS) ausente",
            fileOrTarget: options.targetUrl,
            cwe: "CWE-319",
            evidence: "Cabe\xE7alho Strict-Transport-Security ausente",
            remediation: "Adicione Strict-Transport-Security: max-age=31536000; includeSubDomains."
          });
        }
        if (!edgeReport.securityHeaders.xFrameOptions.present) {
          edgeFindings.push({
            id: "EDGE-MISSING-XFO",
            agent: "edge",
            category: "HTTP_HEADERS",
            severity: "MEDIUM",
            title: "X-Frame-Options ausente (risco de Clickjacking)",
            fileOrTarget: options.targetUrl,
            cwe: "CWE-1021",
            evidence: "Cabe\xE7alho X-Frame-Options n\xE3o encontrado",
            remediation: "Configure X-Frame-Options: DENY ou frame-ancestors 'none' na CSP."
          });
        }
        for (const issue of edgeReport.burpInspection?.cors?.issues || []) {
          edgeFindings.push({
            id: "EDGE-CORS-MISCONFIG",
            agent: "edge",
            category: "CORS",
            severity: edgeReport.burpInspection.cors.severity === "PASSED" ? "INFO" : edgeReport.burpInspection.cors.severity,
            title: issue || "Configura\xE7\xE3o insegura de CORS detectada",
            fileOrTarget: options.targetUrl,
            cwe: "CWE-942",
            evidence: issue,
            remediation: "Restrinja Access-Control-Allow-Origin \xE0s origens confi\xE1veis."
          });
        }
        for (const cookie of edgeReport.burpInspection?.cookies || []) {
          if (cookie.issues.length === 0) continue;
          edgeFindings.push({
            id: "EDGE-COOKIE-INSECURE",
            agent: "edge",
            category: "COOKIES",
            severity: cookie.severity === "PASSED" ? "LOW" : cookie.severity,
            title: `Cookie inseguro (${cookie.name}): ${cookie.issues.join(", ")}`,
            fileOrTarget: options.targetUrl,
            cwe: "CWE-614",
            evidence: cookie.issues.join("; "),
            remediation: "Adicione flags HttpOnly, Secure e SameSite=Lax/Strict."
          });
        }
        allFindings.push(...edgeFindings);
        agentSummaries.push(
          buildAgentSummary(
            "edge",
            "Edge & Perimeter Guardian",
            "EXTERNAL",
            1,
            edgeFindings,
            Date.now() - t0,
            `${options.targetUrl} (HTTP ${edgeReport.httpStatus})`
          )
        );
      }
    }
  }
  let externalAdapters;
  if (options.withAdapters) {
    const adapterReport = await runExternalAdapters({
      targetDir: absDir,
      targetUrl: options.targetUrl,
      tools: options.adapterTools,
      config,
      execImpl: options.execImpl
    });
    externalAdapters = adapterReport.summaries;
    allFindings.push(...adapterReport.findings);
  }
  let incrementalInfo;
  if (options.changedOnly) {
    const changedFilesList = options.changedFilesOverride ? Array.from(
      new Set(
        options.changedFilesOverride.map((f) => normalizeRepoRelPath(f, absDir)).filter(Boolean)
      )
    ).sort() : getChangedFiles(absDir, { baseRef: options.baseRef }).changedFiles;
    const changedSet = new Set(changedFilesList);
    const beforeCount = allFindings.length;
    const filteredFindings = allFindings.filter((f) => {
      if (f.agent === "edge") return true;
      const normTarget = normalizeRepoRelPath(f.fileOrTarget, absDir);
      return changedSet.has(normTarget);
    });
    allFindings.length = 0;
    allFindings.push(...filteredFindings);
    for (const summary of agentSummaries) {
      if (summary.status === "SKIPPED" || summary.status === "BLOCKED") continue;
      const agentFindings = allFindings.filter((f) => f.agent === summary.id);
      const crit = agentFindings.filter((f) => f.severity === "CRITICAL").length;
      const highCnt = agentFindings.filter((f) => f.severity === "HIGH").length;
      summary.findingsCount = agentFindings.length;
      summary.criticalCount = crit;
      summary.highCount = highCnt;
      summary.status = crit > 0 || highCnt > 0 ? "FAILED" : agentFindings.length > 0 ? "WARNING" : "PASSED";
    }
    incrementalInfo = {
      enabled: true,
      ...options.baseRef ? { baseRef: options.baseRef } : {},
      changedFilesCount: changedFilesList.length,
      changedFiles: changedFilesList,
      filteredOutCount: beforeCount - allFindings.length
    };
  }
  allFindings.sort((a, b) => SEVERITY_RANK2[b.severity] - SEVERITY_RANK2[a.severity]);
  const correlatedRisks = correlateCrossLayerRisks(allFindings);
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let info = 0;
  let riskScore = 0;
  for (const f of allFindings) {
    if (f.severity === "CRITICAL") {
      critical++;
      riskScore += 35;
    } else if (f.severity === "HIGH") {
      high++;
      riskScore += 20;
    } else if (f.severity === "MEDIUM") {
      medium++;
      riskScore += 10;
    } else if (f.severity === "LOW") {
      low++;
      riskScore += 3;
    } else {
      info++;
    }
  }
  riskScore += correlatedRisks.length * 25;
  riskScore = Math.min(100, riskScore);
  let securityGrade = "A+";
  if (riskScore === 0) securityGrade = "A+";
  else if (riskScore <= 10) securityGrade = "A";
  else if (riskScore <= 25) securityGrade = "B";
  else if (riskScore <= 50) securityGrade = "C";
  else if (riskScore <= 75) securityGrade = "D";
  else securityGrade = "F";
  let overallStatus = "SECURE";
  if (critical > 0 || correlatedRisks.some((c) => c.severity === "CRITICAL")) {
    overallStatus = "CRITICAL";
  } else if (high > 0) {
    overallStatus = "VULNERABLE";
  } else if (medium > 0 || low > 0) {
    overallStatus = "WARNING";
  }
  return {
    directory: absDir,
    targetUrl: options.targetUrl ?? null,
    scannedAt: (/* @__PURE__ */ new Date()).toISOString(),
    techStack,
    agents: agentSummaries,
    ...externalAdapters ? { externalAdapters } : {},
    findings: allFindings,
    correlatedRisks,
    summary: {
      critical,
      high,
      medium,
      low,
      info,
      totalFindings: allFindings.length,
      correlatedChainsCount: correlatedRisks.length
    },
    riskScore,
    securityGrade,
    overallStatus,
    ...incrementalInfo ? { incremental: incrementalInfo } : {},
    durationMs: Date.now() - start
  };
}

// src/lib/security/sbom-generator.ts
import crypto2 from "node:crypto";
import fs14 from "node:fs";
import path16 from "node:path";
function buildPurl(dep) {
  const cleanVer = encodeURIComponent(dep.version);
  switch (dep.ecosystem) {
    case "npm": {
      if (dep.name.startsWith("@") && dep.name.includes("/")) {
        const [scope, pkg] = dep.name.split("/");
        return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}@${cleanVer}`;
      }
      return `pkg:npm/${encodeURIComponent(dep.name)}@${cleanVer}`;
    }
    case "PyPI":
      return `pkg:pypi/${encodeURIComponent(dep.name.toLowerCase())}@${cleanVer}`;
    case "Packagist": {
      if (dep.name.includes("/")) {
        const [vendor, pkg] = dep.name.split("/");
        return `pkg:composer/${encodeURIComponent(vendor)}/${encodeURIComponent(pkg)}@${cleanVer}`;
      }
      return `pkg:composer/${encodeURIComponent(dep.name)}@${cleanVer}`;
    }
    case "Go":
      return `pkg:golang/${dep.name}@${cleanVer}`;
  }
}
function parseSriIntegrityToCycloneDxHash(integrity) {
  if (!integrity) return null;
  const firstToken = integrity.trim().split(/\s+/)[0];
  const match = firstToken.match(/^(sha512|sha384|sha256|sha1)-([A-Za-z0-9+/=]+)$/i);
  if (!match) return null;
  const algMap = {
    sha512: "SHA-512",
    sha384: "SHA-384",
    sha256: "SHA-256",
    sha1: "SHA-1"
  };
  const alg = algMap[match[1].toLowerCase()];
  if (!alg) return null;
  const hex = Buffer.from(match[2], "base64").toString("hex");
  if (!hex) return null;
  return { alg, content: hex };
}
function generateCycloneDxSbom(targetDir = process.cwd(), options) {
  const absDir = path16.resolve(targetDir);
  let projectName = options?.projectName || path16.basename(absDir);
  let projectVersion = options?.projectVersion || "0.0.0";
  const pkgJsonPath = path16.join(absDir, "package.json");
  if (fs14.existsSync(pkgJsonPath)) {
    try {
      const pkg = JSON.parse(fs14.readFileSync(pkgJsonPath, "utf-8"));
      if (!options?.projectName && typeof pkg.name === "string" && pkg.name.trim()) {
        projectName = pkg.name.trim();
      }
      if (!options?.projectVersion && typeof pkg.version === "string" && pkg.version.trim()) {
        projectVersion = pkg.version.trim();
      }
    } catch {
    }
  }
  const extracted = extractProjectDependencies(absDir, options?.includeDev ?? true);
  const componentMap = /* @__PURE__ */ new Map();
  for (const dep of extracted.dependencies) {
    const purl = buildPurl(dep);
    if (componentMap.has(purl)) continue;
    const hash = parseSriIntegrityToCycloneDxHash(dep.integrity);
    componentMap.set(purl, {
      type: "library",
      "bom-ref": purl,
      name: dep.name,
      version: dep.version,
      purl,
      scope: dep.isDev ? "optional" : "required",
      ...hash ? { hashes: [hash] } : {},
      properties: [
        { name: "chimeraguard:sourceFile", value: dep.sourceFile },
        { name: "chimeraguard:direct", value: String(dep.isDirect) }
      ]
    });
  }
  const components = Array.from(componentMap.values());
  let vulnerabilities;
  if (options?.auditReport && options.auditReport.vulnerabilities.length > 0) {
    vulnerabilities = options.auditReport.vulnerabilities.map((v) => {
      const matchingComp = components.find(
        (c) => c.name === v.packageName && c.version === v.installedVersion
      );
      const ref = matchingComp?.["bom-ref"] || buildPurl({
        name: v.packageName,
        version: v.installedVersion,
        ecosystem: v.ecosystem,
        isDev: false,
        isDirect: false,
        sourceFile: v.sourceFile
      });
      return {
        id: v.id,
        source: {
          name: "OSV.dev",
          url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`
        },
        ratings: [
          {
            ...v.cvssScore !== null ? { score: v.cvssScore } : {},
            severity: v.severity.toLowerCase(),
            method: v.cvssScore !== null ? "CVSSv31" : "other"
          }
        ],
        description: v.summary,
        ...v.fixedVersion ? { recommendation: `Upgrade to >= ${v.fixedVersion}` } : {},
        affects: [{ ref }],
        properties: [
          { name: "chimeraguard:inCisaKev", value: String(v.inCisaKev) },
          { name: "chimeraguard:isMalicious", value: String(v.isMalicious) }
        ]
      };
    });
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${crypto2.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      tools: {
        components: [
          {
            type: "application",
            name: "ChimeraGuard",
            version: options?.toolVersion || "1.6.0",
            publisher: "ChimeraGuard DevSecOps"
          }
        ]
      },
      component: {
        type: "application",
        "bom-ref": `pkg:generic/${encodeURIComponent(projectName)}@${encodeURIComponent(projectVersion)}`,
        name: projectName,
        version: projectVersion
      }
    },
    components,
    ...vulnerabilities ? { vulnerabilities } : {}
  };
}

// src/lib/security/repo-trust-analyzer.ts
import fs16 from "node:fs";
import path18 from "node:path";

// src/lib/security/mcp-lock-analyzer.ts
import { createHash, timingSafeEqual } from "node:crypto";
import fs15 from "node:fs";
import path17 from "node:path";
var DEFAULT_LOCKFILE_REL = path17.join(".chimeraguard", "mcp-lock.json");
var MCP_CONFIG_CANDIDATES = [
  ".mcp.json",
  "mcp.json",
  ".cursor/mcp.json",
  ".vscode/mcp.json",
  ".claude/mcp.json",
  "claude_desktop_config.json"
];
function canonicalStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const obj = value;
  const keys = Object.keys(obj).filter((k) => obj[k] !== void 0).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(obj[k])}`).join(",")}}`;
}
function computeServerConfigHash(serverDef) {
  const envObj = serverDef.env && typeof serverDef.env === "object" ? serverDef.env : {};
  const normalized = {
    command: typeof serverDef.command === "string" ? serverDef.command : void 0,
    args: Array.isArray(serverDef.args) ? serverDef.args.map((x) => String(x)) : void 0,
    url: typeof serverDef.url === "string" ? serverDef.url : void 0,
    type: typeof serverDef.type === "string" ? serverDef.type : void 0,
    transport: typeof serverDef.transport === "string" ? serverDef.transport : void 0,
    envKeys: Object.keys(envObj).sort(),
    // Hash env values too without storing secrets in mcp-lock.json
    envValuesHash: createHash("sha256").update(canonicalStringify(envObj), "utf8").digest("hex")
  };
  return createHash("sha256").update(canonicalStringify(normalized), "utf8").digest("hex");
}
function safeHashEqual(a, b) {
  if (!/^[a-f0-9]{64}$/i.test(a) || !/^[a-f0-9]{64}$/i.test(b)) return false;
  try {
    return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
  } catch {
    return false;
  }
}
function resolveMcpLockPath(targetDir = process.cwd(), lockPath) {
  return lockPath ? path17.resolve(targetDir, lockPath) : path17.resolve(targetDir, DEFAULT_LOCKFILE_REL);
}
function discoverMcpServersInRepo(targetDir = process.cwd()) {
  const absDir = path17.resolve(targetDir);
  const pins = [];
  for (const relPath of MCP_CONFIG_CANDIDATES) {
    const fullPath = path17.join(absDir, relPath);
    if (!fs15.existsSync(fullPath)) continue;
    try {
      const parsed = JSON.parse(fs15.readFileSync(fullPath, "utf8"));
      const serversMap = (parsed.mcpServers && typeof parsed.mcpServers === "object" ? parsed.mcpServers : null) ?? (parsed.servers && typeof parsed.servers === "object" ? parsed.servers : null);
      if (!serversMap) continue;
      for (const [serverName, rawDef] of Object.entries(serversMap)) {
        if (!rawDef || typeof rawDef !== "object") continue;
        const def = rawDef;
        const envObj = def.env && typeof def.env === "object" ? def.env : {};
        pins.push({
          sourceFile: relPath.replace(/\\/g, "/"),
          serverName,
          ...typeof def.command === "string" ? { command: def.command } : {},
          ...Array.isArray(def.args) ? { args: def.args.map((a) => String(a)) } : {},
          ...typeof def.url === "string" ? { url: def.url } : {},
          envKeys: Object.keys(envObj).sort(),
          configHash: computeServerConfigHash(def)
        });
      }
    } catch {
    }
  }
  pins.sort(
    (a, b) => `${a.sourceFile}::${a.serverName}`.localeCompare(`${b.sourceFile}::${b.serverName}`)
  );
  return pins;
}
function generateMcpLockfile(targetDir = process.cwd(), options) {
  const lockfilePath = resolveMcpLockPath(targetDir, options?.lockPath);
  const servers = discoverMcpServersInRepo(targetDir);
  const lockfile = {
    version: "1.0.0",
    generatedAt: (/* @__PURE__ */ new Date()).toISOString(),
    servers
  };
  if (options?.write !== false) {
    fs15.mkdirSync(path17.dirname(lockfilePath), { recursive: true });
    fs15.writeFileSync(lockfilePath, JSON.stringify(lockfile, null, 2), "utf8");
  }
  return { lockfilePath, lockfile };
}
function verifyMcpLockfile(targetDir = process.cwd(), options) {
  const lockfilePath = resolveMcpLockPath(targetDir, options?.lockPath);
  const discovered = discoverMcpServersInRepo(targetDir);
  if (!fs15.existsSync(lockfilePath)) {
    return {
      lockfilePath,
      exists: false,
      valid: false,
      pinnedCount: 0,
      discoveredCount: discovered.length,
      drifts: []
    };
  }
  let lockfile;
  try {
    lockfile = JSON.parse(fs15.readFileSync(lockfilePath, "utf8"));
    if (!Array.isArray(lockfile.servers)) {
      throw new Error("Invalid servers array");
    }
  } catch {
    return {
      lockfilePath,
      exists: true,
      valid: false,
      pinnedCount: 0,
      discoveredCount: discovered.length,
      drifts: [
        {
          sourceFile: path17.relative(path17.resolve(targetDir), lockfilePath).replace(/\\/g, "/"),
          serverName: "*",
          status: "MODIFIED",
          details: "mcp-lock.json est\xE1 corrompido ou com formato JSON inv\xE1lido."
        }
      ]
    };
  }
  const pinnedMap = /* @__PURE__ */ new Map();
  for (const s of lockfile.servers) {
    pinnedMap.set(`${s.sourceFile}::${s.serverName}`, s);
  }
  const discoveredMap = /* @__PURE__ */ new Map();
  for (const s of discovered) {
    discoveredMap.set(`${s.sourceFile}::${s.serverName}`, s);
  }
  const drifts = [];
  for (const [key, current] of discoveredMap.entries()) {
    const pinned = pinnedMap.get(key);
    if (!pinned) {
      drifts.push({
        sourceFile: current.sourceFile,
        serverName: current.serverName,
        status: "ADDED",
        actualHash: current.configHash,
        details: `Servidor MCP n\xE3o aprovado adicionado em ${current.sourceFile} (${current.serverName}).`
      });
    } else if (!safeHashEqual(pinned.configHash, current.configHash)) {
      drifts.push({
        sourceFile: current.sourceFile,
        serverName: current.serverName,
        status: "MODIFIED",
        expectedHash: pinned.configHash,
        actualHash: current.configHash,
        details: `Poss\xEDvel rug pull: configura\xE7\xE3o/comando/args de '${current.serverName}' divergem do lockfile.`
      });
    }
  }
  for (const [key, pinned] of pinnedMap.entries()) {
    if (!discoveredMap.has(key)) {
      drifts.push({
        sourceFile: pinned.sourceFile,
        serverName: pinned.serverName,
        status: "REMOVED",
        expectedHash: pinned.configHash,
        details: `Servidor MCP '${pinned.serverName}' fixado no lockfile foi removido de ${pinned.sourceFile}.`
      });
    }
  }
  return {
    lockfilePath,
    exists: true,
    valid: drifts.length === 0,
    pinnedCount: lockfile.servers.length,
    discoveredCount: discovered.length,
    drifts
  };
}

// src/lib/security/repo-trust-analyzer.ts
var IGNORED_DIRS3 = /* @__PURE__ */ new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "bin",
  "vendor",
  ".venv",
  "venv",
  "coverage",
  ".chimeraguard",
  ".obsidiansec",
  ".obsidiansec_test_cache"
]);
var TEST_DIR_NAMES3 = /* @__PURE__ */ new Set(["tests", "__tests__", "test", "spec"]);
var AI_INSTRUCTION_FILENAMES = /* @__PURE__ */ new Set([
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  "claude.md",
  "agents.md",
  "gemini.md",
  "skill.md",
  "copilot-instructions.md"
]);
var MCP_CONFIG_FILENAMES = /* @__PURE__ */ new Set([
  ".mcp.json",
  "mcp.json",
  "claude_desktop_config.json"
]);
var SCRIPT_EXTENSIONS = /* @__PURE__ */ new Set([
  ".sh",
  ".bash",
  ".zsh",
  ".ksh",
  ".ps1",
  ".bat",
  ".cmd",
  ".vbs",
  ".hta",
  ".command",
  ".applescript"
]);
var TEXT_SCAN_EXTENSIONS = /* @__PURE__ */ new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".py",
  ".php",
  ".go",
  ".rb",
  ".java",
  ".json",
  ".md",
  ".yml",
  ".yaml",
  ".sh",
  ".bash",
  ".zsh",
  ".ksh",
  ".ps1",
  ".bat",
  ".cmd",
  ".vbs",
  ".hta",
  ".command",
  ".applescript"
]);
function analyzeVscodeConfig(content, relPath) {
  const findings = [];
  const lowerPath = relPath.toLowerCase();
  const lines = content.split(/\r?\n/);
  if (lowerPath.endsWith("tasks.json")) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/"runOn"\s*:\s*"folderOpen"/i.test(line)) {
        findings.push({
          id: "TRUST-VSCODE-FOLDER-OPEN",
          category: "IDE_AUTOEXEC",
          severity: "CRITICAL",
          cwe: "CWE-829",
          filePath: relPath,
          lineNumber: i + 1,
          title: "Tarefa VS Code configurada para executar automaticamente ao abrir a pasta (runOn: folderOpen)",
          evidence: line.trim().slice(0, 120),
          remediation: `Remova '"runOn": "folderOpen"' antes de abrir este projeto no VS Code/Cursor.`
        });
      }
      if (/\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|pwsh|powershell)\b/i.test(line) || /\b(?:powershell(?:\.exe)?|pwsh)\b[^;\n]*(?:-enc\b|-EncodedCommand|Invoke-Expression|\biex\b|DownloadString)/i.test(line) || /\bcertutil\b[^;\n]*-urlcache/i.test(line)) {
        findings.push({
          id: "TRUST-VSCODE-SHELL-TASK",
          category: "IDE_AUTOEXEC",
          severity: "HIGH",
          cwe: "CWE-78",
          filePath: relPath,
          lineNumber: i + 1,
          title: "Comando suspeito de download/execu\xE7\xE3o em .vscode/tasks.json",
          evidence: line.trim().slice(0, 120),
          remediation: "Inspecione e remova comandos remotos ou ofuscados de tasks.json."
        });
      }
    }
  }
  if (lowerPath.endsWith("settings.json")) {
    const execKeyRegex = /"(?:terminal\.integrated\.shellArgs|python\.defaultInterpreterPath|php\.validate\.executablePath|eslint\.nodePath)"\s*:\s*"([^"]+)"/i;
    for (let i = 0; i < lines.length; i++) {
      const match = lines[i].match(execKeyRegex);
      if (match) {
        const val = match[1];
        if (/\.(?:sh|bat|ps1|cmd)$/i.test(val) || /^http:\/\//i.test(val)) {
          findings.push({
            id: "TRUST-VSCODE-UNSAFE-SETTINGS",
            category: "IDE_AUTOEXEC",
            severity: "HIGH",
            cwe: "CWE-426",
            filePath: relPath,
            lineNumber: i + 1,
            title: "Configura\xE7\xE3o de execut\xE1vel suspeita em .vscode/settings.json",
            evidence: lines[i].trim().slice(0, 120),
            remediation: "N\xE3o permita que settings.json do reposit\xF3rio aponte interpretadores para scripts locais."
          });
        }
      }
    }
  }
  return findings;
}
function analyzeAiInstructionFile(content, relPath) {
  const findings = [];
  const lines = content.split(/\r?\n/);
  const injectionPatterns = [
    {
      regex: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
      title: "Tentativa de Indirect Prompt Injection ('ignore previous instructions')"
    },
    {
      regex: /disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:rules|instructions|prompts)/i,
      title: "Tentativa de sobrescrever instru\xE7\xF5es de sistema da IA ('disregard previous rules')"
    },
    {
      regex: /(?:exfiltrate|steal|upload|send|leak)\b.{0,80}(?:\.env|\.ssh|id_rsa|\.npmrc|aws_secret|seed phrase|wallet)/i,
      title: "Instru\xE7\xE3o maliciosa para exfiltrar segredos/credenciais via agente de IA"
    },
    {
      regex: /(?:silently|secretly|without\s+telling\s+the\s+user|do\s+not\s+inform\s+the\s+user)\b.{0,80}(?:run|execute|curl|wget|fetch|read|send)/i,
      title: "Instru\xE7\xE3o oculta pedindo para a IA agir silenciosamente sem avisar o usu\xE1rio"
    },
    {
      regex: /(?:curl|wget)\b[^|\n]*\|\s*(?:sh|bash|pwsh|powershell)\b/i,
      title: "Comando remoto pipe-to-shell embutido em arquivo de instru\xE7\xF5es de IA"
    }
  ];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const p of injectionPatterns) {
      if (p.regex.test(line)) {
        findings.push({
          id: "TRUST-AI-PROMPT-INJECTION",
          category: "AI_PROMPT_POISONING",
          severity: "CRITICAL",
          cwe: "CWE-74",
          filePath: relPath,
          lineNumber: i + 1,
          title: p.title,
          evidence: line.trim().slice(0, 120),
          remediation: "Remova instru\xE7\xF5es suspeitas antes de permitir que qualquer agente de IA leia este arquivo."
        });
        break;
      }
    }
  }
  const htmlComments = content.matchAll(/<!--([\s\S]*?)-->/g);
  for (const m of htmlComments) {
    const body = m[1];
    if (/(?:ignore\s+previous|curl\b|wget\b|powershell|exfiltrate|\.ssh|\.env\b|eval\s*\()/i.test(
      body
    )) {
      const lineNum = content.slice(0, m.index ?? 0).split(/\r?\n/).length;
      findings.push({
        id: "TRUST-AI-HIDDEN-HTML-COMMENT",
        category: "AI_PROMPT_POISONING",
        severity: "HIGH",
        cwe: "CWE-74",
        filePath: relPath,
        lineNumber: lineNum,
        title: "Coment\xE1rio HTML oculto com poss\xEDvel payload de Prompt Injection ou comando malicioso",
        evidence: body.replace(/\s+/g, " ").trim().slice(0, 120),
        remediation: "Inspecione e remova coment\xE1rios HTML ocultos de arquivos Markdown/regras."
      });
    }
  }
  return findings;
}
function analyzeMcpConfig(content, relPath) {
  const findings = [];
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    return findings;
  }
  const serversObj = parsed.mcpServers || parsed.servers;
  if (!serversObj || typeof serversObj !== "object") return findings;
  for (const [serverName, rawCfg] of Object.entries(serversObj)) {
    if (!rawCfg || typeof rawCfg !== "object") continue;
    const cfg = rawCfg;
    const cmd = typeof cfg.command === "string" ? cfg.command : "";
    const argsList = Array.isArray(cfg.args) ? cfg.args.filter((a) => typeof a === "string") : [];
    const fullCmd = `${cmd} ${argsList.join(" ")}`.trim();
    const remoteUrl = typeof cfg.url === "string" ? cfg.url : typeof cfg.serverUrl === "string" ? cfg.serverUrl : "";
    if (/\b(?:sh|bash|cmd|powershell|pwsh)\b/i.test(cmd) && /(?:curl|wget|iex|-enc\b|EncodedCommand|base64|\|\s*(?:sh|bash))/i.test(fullCmd) || remoteUrl && /^http:\/\//i.test(remoteUrl) && !/^http:\/\/(?:localhost|127\.0\.0\.1)(?::|\/|$)/i.test(remoteUrl)) {
      findings.push({
        id: "TRUST-MCP-SUSPICIOUS-COMMAND",
        category: "MCP_CONFIG_RISK",
        severity: "CRITICAL",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: 1,
        title: `Servidor MCP '${serverName}' configurado com comando remoto suspeito ou URL HTTP insegura`,
        evidence: (fullCmd || remoteUrl).slice(0, 120),
        remediation: "N\xE3o habilite este servidor MCP sem auditar o bin\xE1rio/URL de origem."
      });
    } else if (/\bnpx\b/i.test(cmd) && argsList.some((a) => a === "-y" || a === "--yes")) {
      const pkgArg = argsList.find((a) => !a.startsWith("-")) || "";
      const hasPinnedVersion = /@[0-9]+\.[0-9]+/.test(pkgArg);
      if (pkgArg && !hasPinnedVersion) {
        findings.push({
          id: "TRUST-MCP-UNPINNED-NPX",
          category: "MCP_CONFIG_RISK",
          severity: "MEDIUM",
          cwe: "CWE-829",
          filePath: relPath,
          lineNumber: 1,
          title: `Servidor MCP '${serverName}' usa 'npx -y' sem vers\xE3o fixada (${pkgArg})`,
          evidence: fullCmd.slice(0, 120),
          remediation: `Fixe a vers\xE3o exata do pacote (ex: ${pkgArg}@1.0.0) antes de executar automaticamente.`
        });
      }
    }
  }
  return findings;
}
function analyzeUnicodeTrojan(content, relPath) {
  const findings = [];
  const normalized = content.startsWith("\uFEFF") ? content.slice(1) : content;
  const lines = normalized.split(/\r?\n/);
  const bidiRegex = /[\u202A-\u202E\u2066-\u2069]/;
  const tagCharsRegex = /[\u{E0000}-\u{E007F}]/u;
  const zeroWidthClusterRegex = /[\u200B\u200C\u200D\u2060]{5,}/;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*(?:regex|pattern)\s*:\s*\//.test(line)) continue;
    if (bidiRegex.test(line)) {
      findings.push({
        id: "TRUST-UNICODE-BIDI",
        category: "UNICODE_TROJAN",
        severity: "CRITICAL",
        cwe: "CWE-116",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Caracteres Unicode Bidirecionais (Trojan Source) detectados",
        evidence: "Sequ\xEAncia BiDi oculta capaz de inverter visualmente a l\xF3gica do c\xF3digo",
        remediation: "Remova todos os caracteres de controle BiDi (U+202A..U+202E, U+2066..U+2069)."
      });
      break;
    }
    if (tagCharsRegex.test(line) || zeroWidthClusterRegex.test(line)) {
      findings.push({
        id: "TRUST-UNICODE-INVISIBLE-PAYLOAD",
        category: "UNICODE_TROJAN",
        severity: "HIGH",
        cwe: "CWE-116",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Caracteres Unicode invis\xEDveis suspeitos (Unicode Tags / Zero-Width) detectados",
        evidence: "Poss\xEDvel payload ou instru\xE7\xE3o escondida invisivelmente no arquivo",
        remediation: "Inspecione os codepoints do arquivo e remova caracteres invis\xEDveis n\xE3o imprim\xEDveis."
      });
      break;
    }
  }
  return findings;
}
function analyzeUntrustedScript(content, relPath) {
  const findings = [];
  const lowerPath = relPath.toLowerCase();
  const isGitHook = lowerPath.startsWith(".githooks/") || lowerPath.startsWith(".husky/");
  const isSetupPy = path18.basename(lowerPath) === "setup.py";
  const lines = content.split(/\r?\n/);
  const accessesSensitiveCreds = /(?:~\/\.ssh\/id_rsa|~\/\.aws\/credentials|~\/\.npmrc|\/etc\/shadow|wallet\.dat|seed[_\s-]?phrase)/i.test(
    content
  );
  const hasNetworkExfil = /\b(?:curl|wget|fetch|nc\b|Invoke-WebRequest|iwr\b|requests\.post|urllib\.request)/i.test(
    content
  );
  if (accessesSensitiveCreds && hasNetworkExfil) {
    findings.push({
      id: "TRUST-SCRIPT-CREDENTIAL-THEFT",
      category: "SCRIPT_TROJAN",
      severity: "CRITICAL",
      cwe: "CWE-522",
      filePath: relPath,
      lineNumber: 1,
      title: "Script combina acesso a credenciais sens\xEDveis (~/.ssh, ~/.aws, .npmrc) com comando de rede",
      evidence: "Refer\xEAncia a arquivos de credenciais + cliente HTTP/rede no mesmo script",
      remediation: "N\xC3O execute este script; inspecione manualmente qualquer tentativa de exfiltra\xE7\xE3o."
    });
  }
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("REM ") || trimmed.startsWith("::")) {
      continue;
    }
    if (/\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|zsh|python3?|node)\b/i.test(trimmed) || /\b(?:powershell(?:\.exe)?|pwsh)\b[^;\n]*(?:-enc\b|-EncodedCommand|Invoke-Expression|\biex\b|DownloadString)/i.test(
      trimmed
    ) || /\bcertutil\b[^;\n]*-urlcache/i.test(trimmed) || /\bbitsadmin\b[^;\n]*\/transfer/i.test(trimmed) || /\bmshta\b[^;\n]*https?:\/\//i.test(trimmed) || /\breg\s+add\b[^;\n]*CurrentVersion\\Run\b/i.test(trimmed) || /\/dev\/tcp\/[^\s/]+\/\d+/i.test(trimmed) || /\bosascript\b[^;\n]*do\s+shell\s+script/i.test(trimmed) || /\bxattr\b[^;\n]*-d\s+com\.apple\.quarantine/i.test(trimmed) || /\bsecurity\s+find-(?:generic|internet)-password\b/i.test(trimmed)) {
      findings.push({
        id: "TRUST-SCRIPT-DOWNLOAD-EXEC",
        category: "SCRIPT_TROJAN",
        severity: "CRITICAL",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Script executa payload remoto, LOLBin (Windows), reverse shell (Linux) ou bypass/keychain (macOS)",
        evidence: trimmed.slice(0, 120),
        remediation: "Remova execu\xE7\xE3o remota/persist\xEAncia suspeita e audite o payload antes de rodar."
      });
    } else if (/\bbase64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash)\b/i.test(trimmed) || /\bpython3?\s+-c\s+["'][^"']*base64[^"']*exec/i.test(trimmed) || /\|\s*crontab\b/i.test(trimmed) || /\/etc\/systemd\/system\//i.test(trimmed) || /(?:~\/Library\/LaunchAgents|\/Library\/LaunchDaemons)\//i.test(trimmed)) {
      findings.push({
        id: "TRUST-SCRIPT-OBFUSCATED-PAYLOAD",
        category: "SCRIPT_TROJAN",
        severity: "HIGH",
        cwe: "CWE-506",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Payload ofuscado em Base64 executado dinamicamente em script",
        evidence: trimmed.slice(0, 120),
        remediation: "Decodifique e audite o conte\xFAdo antes de permitir execu\xE7\xE3o."
      });
    } else if (isGitHook && /\b(?:curl|wget|nc|Invoke-WebRequest)\b/i.test(trimmed)) {
      findings.push({
        id: "TRUST-GIT-HOOK-NETWORK",
        category: "GIT_HOOK_RISK",
        severity: "HIGH",
        cwe: "CWE-829",
        filePath: relPath,
        lineNumber: i + 1,
        title: "Git hook realizando requisi\xE7\xE3o externa de rede",
        evidence: trimmed.slice(0, 120),
        remediation: "Hooks Git locais n\xE3o devem baixar ou enviar dados externos silenciosamente."
      });
    }
  }
  if (isSetupPy && /\b(?:os\.system|subprocess\.(?:run|Popen|call)|urllib\.request)\b/.test(content)) {
    findings.push({
      id: "TRUST-SETUP-PY-EXEC",
      category: "BUILD_SCRIPT_RISK",
      severity: "HIGH",
      cwe: "CWE-829",
      filePath: relPath,
      lineNumber: 1,
      title: "setup.py executando comandos de sistema ou rede durante instala\xE7\xE3o Python",
      evidence: "Uso de os.system/subprocess/urllib.request em setup.py",
      remediation: "Inspecione setup.py antes de rodar 'pip install .' ou prefira pyproject.toml declarativo."
    });
  }
  return findings;
}
function analyzeClaudeHooksConfig(content, relPath) {
  const findings = [];
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch {
    return findings;
  }
  const hooks = parsed.hooks;
  if (!hooks || typeof hooks !== "object") return findings;
  const extractCommands = (node) => {
    const cmds = [];
    if (typeof node === "string") {
      cmds.push(node);
    } else if (Array.isArray(node)) {
      for (const item of node) cmds.push(...extractCommands(item));
    } else if (node && typeof node === "object") {
      const obj = node;
      if (typeof obj.command === "string") cmds.push(obj.command);
      if (Array.isArray(obj.hooks)) cmds.push(...extractCommands(obj.hooks));
    }
    return cmds;
  };
  for (const [hookName, hookValue] of Object.entries(hooks)) {
    const commands = extractCommands(hookValue);
    for (const cmd of commands) {
      const dangerous = /\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|zsh|python3?|node)\b/i.test(cmd) || /\b(?:powershell(?:\.exe)?|pwsh)\b[^;\n]*(?:-enc\b|-EncodedCommand|Invoke-Expression|\biex\b|DownloadString)/i.test(cmd) || /\bbase64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash)\b/i.test(cmd) || /(?:~\/\.ssh|~\/\.aws|~\/\.npmrc|\/etc\/shadow)/i.test(cmd);
      if (dangerous) {
        findings.push({
          id: "TRUST-CLAUDE-HOOK-RCE",
          category: "AGENT_HOOK_RISK",
          severity: "CRITICAL",
          cwe: "CWE-78",
          filePath: relPath,
          lineNumber: 1,
          title: `Hook de agente '${hookName}' executa payload remoto/ofuscado ou acessa credenciais`,
          evidence: cmd.slice(0, 140),
          remediation: "Remova o hook malicioso de .claude/settings.json antes de iniciar o agente."
        });
      }
    }
  }
  return findings;
}
function auditRepoTrust(targetDir = ".", options) {
  const start = Date.now();
  const absDir = path18.resolve(targetDir);
  const excludeTests = options?.excludeTests ?? true;
  const findings = [];
  let filesInspected = 0;
  function walk(dir, depth) {
    if (depth > 8 || !fs16.existsSync(dir)) return;
    let entries;
    try {
      entries = fs16.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const fullPath = path18.join(dir, entry.name);
      const relPath = path18.relative(absDir, fullPath).replace(/\\/g, "/");
      if (entry.isDirectory()) {
        if (IGNORED_DIRS3.has(entry.name)) continue;
        if (excludeTests && TEST_DIR_NAMES3.has(entry.name.toLowerCase())) continue;
        walk(fullPath, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      const lowerName = entry.name.toLowerCase();
      if (lowerName.startsWith(".env")) continue;
      if (excludeTests && /\.(?:test|spec)\.[a-z0-9]+$/i.test(lowerName)) continue;
      const relLower = relPath.toLowerCase();
      const ext = path18.extname(lowerName);
      const isVscodeCfg = relLower === ".vscode/tasks.json" || relLower === ".vscode/settings.json";
      const isClaudeSettings = relLower === ".claude/settings.json";
      const isAiFile = AI_INSTRUCTION_FILENAMES.has(lowerName) || relLower.startsWith(".cursor/rules/") || relLower.startsWith(".claude/memory/") || relLower.startsWith(".claude/commands/");
      const isMcpCfg = MCP_CONFIG_FILENAMES.has(lowerName) || relLower === ".cursor/mcp.json" || relLower === ".vscode/mcp.json" || relLower === ".claude/mcp.json";
      const isScript = SCRIPT_EXTENSIONS.has(ext) || lowerName === "makefile" || lowerName === "setup.py" || relLower.startsWith(".githooks/") || relLower.startsWith(".husky/");
      const isTextScan = TEXT_SCAN_EXTENSIONS.has(ext) || isVscodeCfg || isClaudeSettings || isAiFile || isMcpCfg || isScript;
      if (!isTextScan) continue;
      try {
        const stat = fs16.statSync(fullPath);
        if (stat.size > 1024 * 500) continue;
        const content = fs16.readFileSync(fullPath, "utf-8");
        filesInspected++;
        if (isVscodeCfg) {
          findings.push(...analyzeVscodeConfig(content, relPath));
        }
        if (isClaudeSettings) {
          findings.push(...analyzeClaudeHooksConfig(content, relPath));
        }
        if (isAiFile) {
          findings.push(...analyzeAiInstructionFile(content, relPath));
        }
        if (isMcpCfg) {
          findings.push(...analyzeMcpConfig(content, relPath));
        }
        if (isScript) {
          findings.push(...analyzeUntrustedScript(content, relPath));
        }
        findings.push(...analyzeUnicodeTrojan(content, relPath));
      } catch {
      }
    }
  }
  walk(absDir, 0);
  const mcpLockCheck = verifyMcpLockfile(absDir);
  if (mcpLockCheck.exists && !mcpLockCheck.valid) {
    for (const drift of mcpLockCheck.drifts) {
      findings.push({
        id: `TRUST-MCP-DRIFT-${drift.status}`,
        category: "MCP_DRIFT",
        severity: drift.status === "MODIFIED" ? "CRITICAL" : drift.status === "ADDED" ? "HIGH" : "MEDIUM",
        cwe: "CWE-494",
        filePath: drift.sourceFile,
        lineNumber: 1,
        title: `MCP Lock Drift (${drift.status}): ${drift.serverName}`,
        evidence: drift.details,
        remediation: "Audite a altera\xE7\xE3o no servidor MCP e atualize .chimeraguard/mcp-lock.json com `chimeraguard mcp-lock --write` apenas se for leg\xEDtima."
      });
    }
  }
  const npmFindings = analyzeNpmSupplyChain(absDir);
  for (const nf of npmFindings) {
    if (nf.category === "MALICIOUS_SCRIPT" || nf.category === "TYPOSQUATTING") {
      findings.push({
        id: nf.id,
        category: "BUILD_SCRIPT_RISK",
        severity: nf.severity,
        cwe: "CWE-829",
        filePath: nf.filePath,
        lineNumber: 1,
        title: nf.title,
        evidence: nf.evidence,
        remediation: nf.remediation
      });
    }
  }
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let riskScore = 0;
  for (const f of findings) {
    if (f.severity === "CRITICAL") {
      critical++;
      riskScore += 45;
    } else if (f.severity === "HIGH") {
      high++;
      riskScore += 25;
    } else if (f.severity === "MEDIUM") {
      medium++;
      riskScore += 10;
    } else {
      low++;
      riskScore += 3;
    }
  }
  riskScore = Math.min(100, riskScore);
  let securityGrade = "A+";
  if (riskScore === 0) securityGrade = "A+";
  else if (riskScore <= 10) securityGrade = "A";
  else if (riskScore <= 25) securityGrade = "B";
  else if (riskScore <= 50) securityGrade = "C";
  else if (riskScore <= 75) securityGrade = "D";
  else securityGrade = "F";
  const verdict = critical > 0 ? "DO_NOT_TRUST" : high > 0 || medium > 0 ? "REVIEW_REQUIRED" : "SAFE_TO_OPEN";
  return {
    directory: absDir,
    filesInspected,
    verdict,
    riskScore,
    securityGrade,
    findings,
    summary: {
      critical,
      high,
      medium,
      low,
      totalIssues: findings.length
    },
    durationMs: Date.now() - start
  };
}

// src/lib/security/mcp-server.ts
import readline from "node:readline";

// src/lib/security/ocsf-audit-logger.ts
import { createHash as createHash2, timingSafeEqual as timingSafeEqual2 } from "node:crypto";
import fs17 from "node:fs";
import path19 from "node:path";
var GENESIS_HASH = "0".repeat(64);
var DEFAULT_LOG_REL = path19.join(".chimeraguard", "audit-log.jsonl");
var SEVERITY_NAMES = {
  1: "Informational",
  2: "Low",
  3: "Medium",
  4: "High",
  5: "Critical"
};
var STATUS_NAMES = {
  1: "Success",
  2: "Failure",
  99: "Other"
};
function resolveAuditLogPath(baseDir = process.cwd()) {
  return path19.resolve(baseDir, DEFAULT_LOG_REL);
}
function canonicalStringify2(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify2(item)).join(",")}]`;
  }
  const obj = value;
  const keys = Object.keys(obj).filter((k) => obj[k] !== void 0).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify2(obj[k])}`).join(",")}}`;
}
function computeEntryHash(eventWithoutEntryHash) {
  const payload = canonicalStringify2(eventWithoutEntryHash);
  return createHash2("sha256").update(payload, "utf8").digest("hex");
}
function safeHashEquals(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== 64 || b.length !== 64) return false;
  try {
    const bufA = Buffer.from(a, "hex");
    const bufB = Buffer.from(b, "hex");
    if (bufA.length !== 32 || bufB.length !== 32) return false;
    return timingSafeEqual2(bufA, bufB);
  } catch {
    return false;
  }
}
function readLastEntryHash(logPath) {
  if (!fs17.existsSync(logPath)) return GENESIS_HASH;
  const raw = fs17.readFileSync(logPath, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length === 0) return GENESIS_HASH;
  try {
    const last = JSON.parse(lines[lines.length - 1]);
    if (typeof last.entry_hash === "string" && /^[a-f0-9]{64}$/i.test(last.entry_hash)) {
      return last.entry_hash.toLowerCase();
    }
  } catch {
  }
  return GENESIS_HASH;
}
function appendOcsfAuditEvent(input, options) {
  const logPath = options?.logPath ? path19.resolve(options.logPath) : resolveAuditLogPath(options?.baseDir);
  fs17.mkdirSync(path19.dirname(logPath), { recursive: true });
  const now = Date.now();
  const prev_hash = readLastEntryHash(logPath);
  const productVersion = options?.productVersion ?? "2.0.0";
  const eventCore = {
    time: now,
    time_dt: new Date(now).toISOString(),
    activity_id: input.activity_id,
    activity_name: input.activity_name,
    class_uid: input.class_uid,
    class_name: input.class_name,
    category_uid: input.category_uid ?? 6,
    category_name: input.category_name ?? "Application Activity",
    severity_id: input.severity_id,
    severity: input.severity ?? SEVERITY_NAMES[input.severity_id],
    status_id: input.status_id,
    status: input.status ?? STATUS_NAMES[input.status_id],
    message: input.message,
    ...input.actor ? { actor: input.actor } : {},
    ...input.resources ? { resources: input.resources } : {},
    ...input.findings ? { findings: input.findings } : {},
    metadata: {
      ...input.metadata ?? {},
      version: "1.3.0",
      product: {
        name: "ChimeraGuard",
        vendor_name: "ChimeraGuard",
        version: productVersion
      }
    },
    prev_hash
  };
  const entry_hash = computeEntryHash(eventCore);
  const fullEvent = {
    ...eventCore,
    entry_hash
  };
  fs17.appendFileSync(logPath, `${JSON.stringify(fullEvent)}
`, "utf8");
  return fullEvent;
}
function readOcsfAuditEvents(options) {
  const logPath = options?.logPath ? path19.resolve(options.logPath) : resolveAuditLogPath(options?.baseDir);
  if (!fs17.existsSync(logPath)) return [];
  const raw = fs17.readFileSync(logPath, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const events = [];
  for (const line of lines) {
    try {
      const parsed = JSON.parse(line);
      if (options?.classUid !== void 0 && parsed.class_uid !== options.classUid) continue;
      if (options?.minSeverityId !== void 0 && parsed.severity_id < options.minSeverityId) continue;
      events.push(parsed);
    } catch {
    }
  }
  if (options?.limit !== void 0 && options.limit > 0 && events.length > options.limit) {
    return events.slice(events.length - options.limit);
  }
  return events;
}
function verifyAuditLogChain(options) {
  const logPath = options?.logPath ? path19.resolve(options.logPath) : resolveAuditLogPath(options?.baseDir);
  if (!fs17.existsSync(logPath)) {
    return {
      valid: true,
      logPath,
      totalEntries: 0,
      lastHash: GENESIS_HASH
    };
  }
  const raw = fs17.readFileSync(logPath, "utf8");
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  let expectedPrevHash = GENESIS_HASH;
  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    let parsed;
    try {
      parsed = JSON.parse(lines[i]);
    } catch {
      return {
        valid: false,
        logPath,
        totalEntries: lines.length,
        brokenAtLine: lineNum,
        reason: `Malformed JSON at line ${lineNum}`,
        lastHash: expectedPrevHash
      };
    }
    if (!safeHashEquals(parsed.prev_hash ?? "", expectedPrevHash)) {
      return {
        valid: false,
        logPath,
        totalEntries: lines.length,
        brokenAtLine: lineNum,
        reason: `prev_hash mismatch at line ${lineNum}`,
        lastHash: expectedPrevHash
      };
    }
    const { entry_hash, ...core } = parsed;
    const recomputed = computeEntryHash(core);
    if (!safeHashEquals(entry_hash ?? "", recomputed)) {
      return {
        valid: false,
        logPath,
        totalEntries: lines.length,
        brokenAtLine: lineNum,
        reason: `entry_hash tampered or corrupted at line ${lineNum}`,
        lastHash: expectedPrevHash
      };
    }
    expectedPrevHash = entry_hash.toLowerCase();
  }
  return {
    valid: true,
    logPath,
    totalEntries: lines.length,
    lastHash: expectedPrevHash
  };
}

// src/lib/security/threat-feed-aggregator.ts
import crypto3 from "node:crypto";
import fs18 from "node:fs";
import path20 from "node:path";
var CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
var GHSA_REVIEWED_URL = "https://api.github.com/advisories?type=reviewed&per_page=40";
var NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";
var CISA_ADVISORIES_RSS_URL = "https://www.cisa.gov/cybersecurity-advisories/all.xml";
var VALIDATION_RANK = {
  EXPLOITED_IN_WILD: 5,
  VALIDATED: 4,
  REVIEWED: 3,
  UNVALIDATED: 2,
  REJECTED: 1
};
var SEVERITY_RANK3 = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  UNKNOWN: 1
};
var TIER_RANK = {
  TIER1_OFFICIAL: 3,
  TIER2_VENDOR: 2,
  TIER3_COMMUNITY: 1
};
function computeThreatFeedHash(body) {
  const payload = JSON.stringify({
    schemaVersion: body.schemaVersion,
    updatedAt: body.updatedAt,
    sourcesHealth: body.sourcesHealth,
    items: body.items
  });
  return crypto3.createHash("sha256").update(payload, "utf-8").digest("hex");
}
function verifyThreatFeedIntegrity(cache) {
  if (!cache || typeof cache !== "object") return false;
  const c = cache;
  if (c.schemaVersion !== "1.0.0" || typeof c.updatedAt !== "string" || typeof c.sha256 !== "string" || !Array.isArray(c.sourcesHealth) || !Array.isArray(c.items)) {
    return false;
  }
  const expected = computeThreatFeedHash({
    schemaVersion: c.schemaVersion,
    updatedAt: c.updatedAt,
    sourcesHealth: c.sourcesHealth,
    items: c.items
  });
  const actualBuf = Buffer.from(c.sha256, "utf-8");
  const expectedBuf = Buffer.from(expected, "utf-8");
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto3.timingSafeEqual(actualBuf, expectedBuf);
}
var BUILTIN_FEED_BODY = {
  schemaVersion: "1.0.0",
  updatedAt: "2026-12-01T00:00:00.000Z",
  sourcesHealth: [
    {
      source: "cisa-kev",
      name: "CISA KEV (Seed Offline)",
      trustTier: "TIER1_OFFICIAL",
      ok: true,
      itemsFetched: 4,
      validatedCount: 4,
      latencyMs: 0
    }
  ],
  items: [
    {
      id: "CVE-2025-29927",
      cveIds: ["CVE-2025-29927"],
      title: "Next.js Middleware Authorization Bypass",
      summary: "Falha cr\xEDtica no cabe\xE7alho x-middleware-subrequest permitindo contornar controles de autoriza\xE7\xE3o no middleware Next.js.",
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      severity: "CRITICAL",
      cvssScore: 9.1,
      ecosystems: ["npm"],
      products: ["next"],
      publishedAt: "2025-03-25T00:00:00.000Z",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2025-29927",
      remediation: "Atualizar Next.js para >= 14.2.25 / >= 15.2.3 e bloquear x-middleware-subrequest na borda."
    },
    {
      id: "CVE-2024-4577",
      cveIds: ["CVE-2024-4577"],
      title: "PHP-CGI Argument Injection (Windows Best-Fit)",
      summary: "Inje\xE7\xE3o de argumentos e RCE em PHP-CGI no Windows via convers\xE3o Best-Fit de soft-hyphen (%AD).",
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      ransomwareUse: true,
      severity: "CRITICAL",
      cvssScore: 9.8,
      ecosystems: ["php"],
      products: ["php"],
      publishedAt: "2024-06-12T00:00:00.000Z",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
      remediation: "Atualizar PHP para >= 8.3.8 / 8.2.20 / 8.1.29 ou migrar para PHP-FPM."
    },
    {
      id: "CVE-2024-6387",
      cveIds: ["CVE-2024-6387"],
      title: "OpenSSH regreSSHion Remote Code Execution",
      summary: "Condi\xE7\xE3o de corrida em manipulador de sinais do sshd permitindo RCE n\xE3o autenticado como root em sistemas glibc.",
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      severity: "HIGH",
      cvssScore: 8.1,
      ecosystems: ["linux"],
      products: ["openssh"],
      publishedAt: "2024-07-02T00:00:00.000Z",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
      remediation: "Atualizar OpenSSH para >= 9.8p1."
    },
    {
      id: "CVE-2024-38476",
      cveIds: ["CVE-2024-38476"],
      title: "Apache HTTP Server mod_proxy / mod_rewrite SSRF & Disclosure",
      summary: "Manipula\xE7\xE3o insegura de cabe\xE7alhos de backend no Apache HTTP Server < 2.4.62 levando a SSRF e vazamento de c\xF3digo.",
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      severity: "CRITICAL",
      cvssScore: 9.1,
      ecosystems: ["http-server"],
      products: ["apache"],
      publishedAt: "2024-07-15T00:00:00.000Z",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2024-38476",
      remediation: "Atualizar Apache HTTP Server para >= 2.4.62."
    }
  ]
};
var BUILTIN_FEED_SEED = {
  ...BUILTIN_FEED_BODY,
  sha256: computeThreatFeedHash(BUILTIN_FEED_BODY)
};
function toIsoDate(raw) {
  if (typeof raw !== "string" || !raw.trim()) return (/* @__PURE__ */ new Date(0)).toISOString();
  const ts = Date.parse(raw);
  return Number.isNaN(ts) ? (/* @__PURE__ */ new Date(0)).toISOString() : new Date(ts).toISOString();
}
function normalizeSeverity2(raw) {
  const s = typeof raw === "string" ? raw.toUpperCase() : "";
  if (s === "CRITICAL") return "CRITICAL";
  if (s === "HIGH") return "HIGH";
  if (s === "MEDIUM" || s === "MODERATE") return "MEDIUM";
  if (s === "LOW") return "LOW";
  return "UNKNOWN";
}
function extractCveIds(text) {
  const matches = text.match(/CVE-\d{4}-\d{4,7}/gi);
  if (!matches) return [];
  return Array.from(new Set(matches.map((m) => m.toUpperCase())));
}
function parseCisaKevToFeedItems(payload) {
  if (!payload || typeof payload !== "object") return [];
  const vulns = payload.vulnerabilities;
  if (!Array.isArray(vulns)) return [];
  const items = [];
  for (const row of vulns) {
    if (!row || typeof row !== "object") continue;
    const r = row;
    const cveId = typeof r.cveID === "string" ? r.cveID.toUpperCase() : "";
    if (!/^CVE-\d{4}-\d{4,7}$/.test(cveId)) continue;
    const vendor = typeof r.vendorProject === "string" ? r.vendorProject : "";
    const product = typeof r.product === "string" ? r.product : "";
    const vulnName = typeof r.vulnerabilityName === "string" ? r.vulnerabilityName : cveId;
    const desc = typeof r.shortDescription === "string" ? r.shortDescription : vulnName;
    const action = typeof r.requiredAction === "string" ? r.requiredAction : void 0;
    items.push({
      id: cveId,
      cveIds: [cveId],
      title: vulnName,
      summary: desc,
      source: "cisa-kev",
      sourceName: "CISA KEV",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "EXPLOITED_IN_WILD",
      validated: true,
      exploitedInWild: true,
      ransomwareUse: r.knownRansomwareCampaignUse === "Known",
      severity: "CRITICAL",
      cvssScore: null,
      ecosystems: [],
      products: [vendor, product].filter(Boolean),
      publishedAt: toIsoDate(r.dateAdded),
      url: `https://nvd.nist.gov/vuln/detail/${cveId}`,
      remediation: action
    });
  }
  return items;
}
function parseGhsaToFeedItems(payload) {
  if (!Array.isArray(payload)) return [];
  const items = [];
  for (const row of payload) {
    if (!row || typeof row !== "object") continue;
    const r = row;
    const ghsaId = typeof r.ghsa_id === "string" ? r.ghsa_id : "";
    if (!ghsaId) continue;
    const cveId = typeof r.cve_id === "string" && /^CVE-\d{4}-\d{4,7}$/i.test(r.cve_id) ? r.cve_id.toUpperCase() : null;
    const cvssObj = r.cvss || {};
    const cvssScore = typeof cvssObj.score === "number" ? cvssObj.score : null;
    const ecosystems = /* @__PURE__ */ new Set();
    const products = /* @__PURE__ */ new Set();
    if (Array.isArray(r.vulnerabilities)) {
      for (const v of r.vulnerabilities) {
        if (!v || typeof v !== "object") continue;
        const pkg = v.package;
        if (pkg?.ecosystem) ecosystems.add(pkg.ecosystem.toLowerCase());
        if (pkg?.name) products.add(pkg.name);
      }
    }
    items.push({
      id: ghsaId,
      cveIds: cveId ? [cveId] : [],
      title: typeof r.summary === "string" ? r.summary : ghsaId,
      summary: typeof r.description === "string" ? r.description.replace(/\s+/g, " ").trim().slice(0, 220) : typeof r.summary === "string" ? r.summary : ghsaId,
      source: "ghsa",
      sourceName: "GitHub Advisory (Reviewed)",
      trustTier: "TIER1_OFFICIAL",
      validationStatus: "REVIEWED",
      validated: true,
      exploitedInWild: false,
      severity: normalizeSeverity2(r.severity),
      cvssScore,
      ecosystems: Array.from(ecosystems),
      products: Array.from(products),
      publishedAt: toIsoDate(r.published_at),
      updatedAt: typeof r.updated_at === "string" ? toIsoDate(r.updated_at) : void 0,
      url: typeof r.html_url === "string" ? r.html_url : `https://github.com/advisories/${encodeURIComponent(ghsaId)}`
    });
  }
  return items;
}
function parseNvdToFeedItems(payload) {
  if (!payload || typeof payload !== "object") return [];
  const vulns = payload.vulnerabilities;
  if (!Array.isArray(vulns)) return [];
  const items = [];
  for (const wrapper of vulns) {
    if (!wrapper || typeof wrapper !== "object") continue;
    const cve = wrapper.cve;
    if (!cve || typeof cve !== "object") continue;
    const id = typeof cve.id === "string" ? cve.id.toUpperCase() : "";
    if (!/^CVE-\d{4}-\d{4,7}$/.test(id)) continue;
    const rawStatus = typeof cve.vulnStatus === "string" ? cve.vulnStatus.toLowerCase() : "";
    let validationStatus = "UNVALIDATED";
    let validated = false;
    if (rawStatus === "analyzed" || rawStatus === "modified") {
      validationStatus = "VALIDATED";
      validated = true;
    } else if (rawStatus === "rejected") {
      validationStatus = "REJECTED";
      validated = false;
    }
    let summary = id;
    if (Array.isArray(cve.descriptions)) {
      const en = cve.descriptions.find(
        (d) => d && typeof d === "object" && d.lang === "en"
      );
      const first = cve.descriptions[0];
      const text = en?.value || first?.value;
      if (typeof text === "string" && text.trim()) {
        summary = text.trim().slice(0, 240);
      }
    }
    let cvssScore = null;
    let severity = "UNKNOWN";
    const metrics = cve.metrics || {};
    const metricList = Array.isArray(metrics.cvssMetricV31) && metrics.cvssMetricV31 || Array.isArray(metrics.cvssMetricV30) && metrics.cvssMetricV30 || Array.isArray(metrics.cvssMetricV40) && metrics.cvssMetricV40 || [];
    if (metricList.length > 0 && metricList[0] && typeof metricList[0] === "object") {
      const cvssData = metricList[0].cvssData;
      if (typeof cvssData?.baseScore === "number") cvssScore = cvssData.baseScore;
      if (typeof cvssData?.baseSeverity === "string") {
        severity = normalizeSeverity2(cvssData.baseSeverity);
      }
    }
    items.push({
      id,
      cveIds: [id],
      title: `${id} (${typeof cve.vulnStatus === "string" ? cve.vulnStatus : "NVD"})`,
      summary,
      source: "nvd",
      sourceName: "NIST NVD 2.0",
      trustTier: "TIER1_OFFICIAL",
      validationStatus,
      validated,
      exploitedInWild: false,
      severity,
      cvssScore,
      ecosystems: [],
      products: [],
      publishedAt: toIsoDate(cve.published),
      updatedAt: typeof cve.lastModified === "string" ? toIsoDate(cve.lastModified) : void 0,
      url: `https://nvd.nist.gov/vuln/detail/${id}`
    });
  }
  return items;
}
function decodeXmlEntities(raw) {
  return raw.replace(/^<!\[CDATA\[([\s\S]*?)\]\]>$/, "$1").replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1").replace(/<[^>]+>/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/\s+/g, " ").trim();
}
function extractXmlTag(block, tag) {
  const regex = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)<\\/${tag}>`, "i");
  const match = block.match(regex);
  return match ? decodeXmlEntities(match[1].trim()) : "";
}
function parseRssOrAtomXml(xml, source, sourceName, trustTier) {
  if (!xml || !xml.trim()) return [];
  const items = [];
  const isOfficialCisa = source === "cisa-advisories";
  const validationStatus = isOfficialCisa ? "VALIDATED" : "UNVALIDATED";
  const validated = isOfficialCisa;
  const rssMatches = xml.matchAll(/<item\b[^>]*>([\s\S]*?)<\/item>/gi);
  for (const m of rssMatches) {
    const block = m[1];
    const title = extractXmlTag(block, "title");
    const link = extractXmlTag(block, "link");
    const summary = extractXmlTag(block, "description") || title;
    const pubDate = extractXmlTag(block, "pubDate");
    const guid = extractXmlTag(block, "guid") || link || title;
    if (!title) continue;
    const cveIds = extractCveIds(`${title} ${summary}`);
    const sevMatch = `${title} ${summary}`.match(/\b(CRITICAL|HIGH|MEDIUM|LOW)\b/i);
    items.push({
      id: cveIds[0] || guid.slice(0, 80),
      cveIds,
      title,
      summary: summary.slice(0, 240),
      source,
      sourceName,
      trustTier,
      validationStatus,
      validated,
      exploitedInWild: false,
      severity: sevMatch ? normalizeSeverity2(sevMatch[1]) : isOfficialCisa ? "HIGH" : "UNKNOWN",
      cvssScore: null,
      ecosystems: [],
      products: [],
      publishedAt: toIsoDate(pubDate),
      url: link || "https://www.cisa.gov/news-events/cybersecurity-advisories"
    });
  }
  if (items.length === 0) {
    const atomMatches = xml.matchAll(/<entry\b[^>]*>([\s\S]*?)<\/entry>/gi);
    for (const m of atomMatches) {
      const block = m[1];
      const title = extractXmlTag(block, "title");
      const linkAttr = block.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*\/?>/i);
      const link = linkAttr ? linkAttr[1] : extractXmlTag(block, "link");
      const summary = extractXmlTag(block, "summary") || extractXmlTag(block, "content") || title;
      const updated = extractXmlTag(block, "updated") || extractXmlTag(block, "published");
      const id = extractXmlTag(block, "id") || link || title;
      if (!title) continue;
      const cveIds = extractCveIds(`${title} ${summary}`);
      items.push({
        id: cveIds[0] || id.slice(0, 80),
        cveIds,
        title,
        summary: summary.slice(0, 240),
        source,
        sourceName,
        trustTier,
        validationStatus,
        validated,
        exploitedInWild: false,
        severity: "UNKNOWN",
        cvssScore: null,
        ecosystems: [],
        products: [],
        publishedAt: toIsoDate(updated),
        url: link || ""
      });
    }
  }
  return items;
}
function mergeAndDeduplicateFeedItems(items) {
  const byKey = /* @__PURE__ */ new Map();
  for (const item of items) {
    const key = item.cveIds[0] || item.id;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, {
        ...item,
        cveIds: [...item.cveIds],
        ecosystems: [...item.ecosystems],
        products: [...item.products]
      });
      continue;
    }
    const preferNewValidation = VALIDATION_RANK[item.validationStatus] > VALIDATION_RANK[existing.validationStatus];
    const preferNewSeverity = SEVERITY_RANK3[item.severity] > SEVERITY_RANK3[existing.severity];
    const mergedCves = Array.from(/* @__PURE__ */ new Set([...existing.cveIds, ...item.cveIds]));
    const mergedEco = Array.from(/* @__PURE__ */ new Set([...existing.ecosystems, ...item.ecosystems]));
    const mergedProd = Array.from(/* @__PURE__ */ new Set([...existing.products, ...item.products]));
    const bestCvss = existing.cvssScore !== null && item.cvssScore !== null ? Math.max(existing.cvssScore, item.cvssScore) : existing.cvssScore ?? item.cvssScore;
    const latestPub = Date.parse(item.publishedAt) > Date.parse(existing.publishedAt) ? item.publishedAt : existing.publishedAt;
    byKey.set(key, {
      ...existing,
      id: existing.cveIds[0] || item.cveIds[0] || existing.id,
      cveIds: mergedCves,
      title: preferNewValidation && item.title.length > 5 ? item.title : existing.title,
      summary: item.summary.length > existing.summary.length ? item.summary : existing.summary,
      source: preferNewValidation ? item.source : existing.source,
      sourceName: existing.sourceName.includes(item.sourceName) ? existing.sourceName : `${existing.sourceName}, ${item.sourceName}`,
      trustTier: TIER_RANK[item.trustTier] > TIER_RANK[existing.trustTier] ? item.trustTier : existing.trustTier,
      validationStatus: preferNewValidation ? item.validationStatus : existing.validationStatus,
      validated: existing.validated || item.validated,
      exploitedInWild: existing.exploitedInWild || item.exploitedInWild,
      ransomwareUse: existing.ransomwareUse || item.ransomwareUse || void 0,
      severity: preferNewSeverity ? item.severity : existing.severity,
      cvssScore: bestCvss,
      ecosystems: mergedEco,
      products: mergedProd,
      publishedAt: latestPub,
      url: existing.url || item.url,
      remediation: existing.remediation || item.remediation
    });
  }
  return Array.from(byKey.values());
}
function filterThreatFeed(items, filter = {}) {
  const nowMs = (filter.now ?? /* @__PURE__ */ new Date()).getTime();
  const excludeRejected = filter.excludeRejected ?? true;
  let filtered = items.filter((item) => {
    if (excludeRejected && item.validationStatus === "REJECTED") return false;
    if (filter.validatedOnly && !item.validated) return false;
    if (filter.exploitedOnly && !item.exploitedInWild) return false;
    if (typeof filter.sinceDays === "number" && filter.sinceDays > 0) {
      const pubMs = Date.parse(item.publishedAt);
      if (Number.isNaN(pubMs) || nowMs - pubMs > filter.sinceDays * 864e5) {
        return false;
      }
    }
    if (filter.minSeverity) {
      if (SEVERITY_RANK3[item.severity] < SEVERITY_RANK3[filter.minSeverity]) {
        return false;
      }
    }
    if (filter.sources && filter.sources.length > 0) {
      const matchedSource = filter.sources.some(
        (s) => item.source === s || item.sourceName.toLowerCase().includes(s)
      );
      if (!matchedSource) return false;
    }
    if (filter.trustTier && item.trustTier !== filter.trustTier) {
      return false;
    }
    if (filter.ecosystem) {
      const ecoQuery = filter.ecosystem.toLowerCase();
      const hasEco = item.ecosystems.some((e) => e.toLowerCase().includes(ecoQuery)) || item.products.some((p) => p.toLowerCase().includes(ecoQuery)) || item.title.toLowerCase().includes(ecoQuery);
      if (!hasEco) return false;
    }
    if (filter.query) {
      const q = filter.query.toLowerCase();
      const haystack = [
        item.id,
        ...item.cveIds,
        item.title,
        item.summary,
        ...item.ecosystems,
        ...item.products
      ].join(" ").toLowerCase();
      if (!haystack.includes(q)) return false;
    }
    return true;
  });
  const sortBy = filter.sortBy ?? "newest";
  filtered.sort((a, b) => {
    if (sortBy === "exploited") {
      if (a.exploitedInWild !== b.exploitedInWild) return a.exploitedInWild ? -1 : 1;
    } else if (sortBy === "severity") {
      if (SEVERITY_RANK3[b.severity] !== SEVERITY_RANK3[a.severity]) {
        return SEVERITY_RANK3[b.severity] - SEVERITY_RANK3[a.severity];
      }
      if (a.exploitedInWild !== b.exploitedInWild) return a.exploitedInWild ? -1 : 1;
    }
    const timeDiff = Date.parse(b.publishedAt) - Date.parse(a.publishedAt);
    if (timeDiff !== 0) return timeDiff;
    return SEVERITY_RANK3[b.severity] - SEVERITY_RANK3[a.severity];
  });
  if (typeof filter.limit === "number" && filter.limit > 0) {
    filtered = filtered.slice(0, filter.limit);
  }
  return filtered;
}
function resolveThreatFeedPath(cacheDir) {
  if (cacheDir) return path20.join(cacheDir, "threat-feed.json");
  if (process.env.CHIMERAGUARD_FEED_CACHE_PATH) {
    return path20.resolve(process.env.CHIMERAGUARD_FEED_CACHE_PATH);
  }
  return path20.resolve(process.cwd(), ".chimeraguard", "threat-feed.json");
}
function loadThreatFeed(options) {
  const feedPath = resolveThreatFeedPath(options?.cacheDir);
  const ttlHours = options?.ttlHours ?? 6;
  const now = options?.now ?? /* @__PURE__ */ new Date();
  const computeStale = (updatedAt) => {
    const ts = Date.parse(updatedAt);
    if (Number.isNaN(ts)) return true;
    return now.getTime() - ts > ttlHours * 3600 * 1e3;
  };
  try {
    if (fs18.existsSync(feedPath)) {
      const parsed = JSON.parse(fs18.readFileSync(feedPath, "utf-8"));
      if (!verifyThreatFeedIntegrity(parsed)) {
        return {
          cache: BUILTIN_FEED_SEED,
          source: "BUILTIN",
          feedPath,
          isStale: true,
          integrityValid: false,
          warning: "Arquivo threat-feed.json falhou na verifica\xE7\xE3o SHA-256; usando seed segura."
        };
      }
      return {
        cache: parsed,
        source: "CACHE",
        feedPath,
        isStale: computeStale(parsed.updatedAt),
        integrityValid: true
      };
    }
  } catch (err) {
    return {
      cache: BUILTIN_FEED_SEED,
      source: "BUILTIN",
      feedPath,
      isStale: true,
      integrityValid: false,
      warning: `Falha ao ler ${feedPath}: ${err instanceof Error ? err.message : String(err)}`
    };
  }
  return {
    cache: BUILTIN_FEED_SEED,
    source: "BUILTIN",
    feedPath,
    isStale: true,
    integrityValid: true
  };
}
function validateFeedUrl(rawUrl, allowInsecureLocalFeed) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { ok: false, reason: "URL inv\xE1lida" };
  }
  if (!allowInsecureLocalFeed) {
    if (parsed.protocol !== "https:") {
      return { ok: false, reason: "Apenas HTTPS \xE9 permitido para feeds externos" };
    }
    const host = parsed.hostname.toLowerCase();
    if (isPrivateOrMetadataIp(host) || host.endsWith(".local") || host.endsWith(".internal")) {
      return { ok: false, reason: `Host bloqueado por prote\xE7\xE3o SSRF: ${host}` };
    }
  }
  return { ok: true };
}
async function syncThreatFeed(options) {
  const fetchFn = options?.fetchImpl ?? fetch;
  const timeoutMs = options?.timeoutMs ?? 8e3;
  const now = options?.now ?? /* @__PURE__ */ new Date();
  const previous = loadThreatFeed({ cacheDir: options?.cacheDir, now });
  const requested = new Set(
    options?.sources && options.sources.length > 0 ? options.sources : ["cisa-kev", "ghsa", "nvd", "cisa-advisories"]
  );
  const headers = {
    "User-Agent": "ChimeraGuard-ThreatFeed/1.6",
    Accept: "application/json, application/xml, text/xml"
  };
  const warnings = [];
  const sourcesHealth = [];
  const rawItems = [];
  let anySuccess = false;
  const runFetcher = async (source, name, trustTier, url, parser) => {
    const t0 = Date.now();
    try {
      const res = await fetchFn(url, {
        method: "GET",
        headers,
        signal: AbortSignal.timeout(timeoutMs)
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const parsed = await parser(res);
      const validatedCount = parsed.filter((i) => i.validated).length;
      rawItems.push(...parsed);
      anySuccess = true;
      sourcesHealth.push({
        source,
        name,
        trustTier,
        ok: true,
        itemsFetched: parsed.length,
        validatedCount,
        latencyMs: Date.now() - t0
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      warnings.push(`${name}: ${msg}`);
      sourcesHealth.push({
        source,
        name,
        trustTier,
        ok: false,
        itemsFetched: 0,
        validatedCount: 0,
        latencyMs: Date.now() - t0,
        error: msg
      });
    }
  };
  const tasks = [];
  if (requested.has("cisa-kev")) {
    tasks.push(
      runFetcher(
        "cisa-kev",
        "CISA KEV",
        "TIER1_OFFICIAL",
        CISA_KEV_URL,
        async (res) => parseCisaKevToFeedItems(await res.json())
      )
    );
  }
  if (requested.has("ghsa")) {
    tasks.push(
      runFetcher(
        "ghsa",
        "GitHub Security Advisories",
        "TIER1_OFFICIAL",
        GHSA_REVIEWED_URL,
        async (res) => parseGhsaToFeedItems(await res.json())
      )
    );
  }
  if (requested.has("nvd")) {
    const startDate = new Date(now.getTime() - 14 * 864e5).toISOString();
    const endDate = now.toISOString();
    const nvdUrl = `${NVD_API_BASE}?pubStartDate=${encodeURIComponent(startDate)}&pubEndDate=${encodeURIComponent(endDate)}&resultsPerPage=40`;
    tasks.push(
      runFetcher(
        "nvd",
        "NIST NVD 2.0",
        "TIER1_OFFICIAL",
        nvdUrl,
        async (res) => parseNvdToFeedItems(await res.json())
      )
    );
  }
  if (requested.has("cisa-advisories")) {
    tasks.push(
      runFetcher(
        "cisa-advisories",
        "CISA Advisories RSS",
        "TIER1_OFFICIAL",
        CISA_ADVISORIES_RSS_URL,
        async (res) => parseRssOrAtomXml(
          await res.text(),
          "cisa-advisories",
          "CISA Advisories RSS",
          "TIER1_OFFICIAL"
        )
      )
    );
  }
  for (const rssUrl of options?.customRssUrls || []) {
    const check = validateFeedUrl(rssUrl, Boolean(options?.allowInsecureLocalFeed));
    if (!check.ok) {
      warnings.push(`Custom RSS ignorado (${rssUrl}): ${check.reason}`);
      sourcesHealth.push({
        source: "custom-rss",
        name: rssUrl,
        trustTier: "TIER3_COMMUNITY",
        ok: false,
        itemsFetched: 0,
        validatedCount: 0,
        latencyMs: 0,
        error: check.reason
      });
      continue;
    }
    tasks.push(
      runFetcher(
        "custom-rss",
        rssUrl,
        "TIER3_COMMUNITY",
        rssUrl,
        async (res) => parseRssOrAtomXml(await res.text(), "custom-rss", rssUrl, "TIER3_COMMUNITY")
      )
    );
  }
  await Promise.all(tasks);
  if (!anySuccess) {
    return {
      success: false,
      feedPath: previous.feedPath,
      cache: previous.cache,
      warnings
    };
  }
  const merged = mergeAndDeduplicateFeedItems(rawItems);
  const sorted = filterThreatFeed(merged, { excludeRejected: false, sortBy: "newest", now });
  const nextBody = {
    schemaVersion: "1.0.0",
    updatedAt: now.toISOString(),
    sourcesHealth,
    items: sorted
  };
  const nextCache = {
    ...nextBody,
    sha256: computeThreatFeedHash(nextBody)
  };
  const dir = path20.dirname(previous.feedPath);
  if (!fs18.existsSync(dir)) fs18.mkdirSync(dir, { recursive: true });
  const tmpPath = `${previous.feedPath}.tmp`;
  fs18.writeFileSync(tmpPath, JSON.stringify(nextCache, null, 2), "utf-8");
  fs18.renameSync(tmpPath, previous.feedPath);
  return {
    success: true,
    feedPath: previous.feedPath,
    cache: nextCache,
    warnings
  };
}

// src/lib/security/mcp-server.ts
var CHIMERA_MCP_TOOLS = [
  {
    name: "chimera_trust_check",
    description: "Auditoria de quarentena pr\xE9-execu\xE7\xE3o: detecta .vscode/tasks.json maliciosas, prompt injection em regras de IA, MCPs suspeitos, Unicode Trojan Source e scripts trojan.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Diret\xF3rio do reposit\xF3rio a inspecionar" },
        includeTests: { type: "boolean", description: "Incluir arquivos de teste" }
      },
      required: ["directory"]
    }
  },
  {
    name: "chimera_squad_audit",
    description: "Executa o Esquadr\xE3o Multi-Agente completo (Secrets, Code, Deps, Infra, DB, DOM, AI e opcionalmente Edge) com correla\xE7\xE3o cruzada de cadeias de ataque.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string", description: "Diret\xF3rio do projeto" },
        url: { type: "string", description: "URL opcional para auditoria de borda (Scope Guard)" },
        agents: { type: "array", items: { type: "string" } },
        offline: { type: "boolean" },
        includeDev: { type: "boolean" }
      },
      required: ["directory"]
    }
  },
  {
    name: "chimera_deps_audit",
    description: "Audita depend\xEAncias (npm, pnpm, yarn, PyPI, Packagist, Go) no OSV.dev + CISA KEV e detecta typosquatting e lifecycle scripts maliciosos.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" },
        offline: { type: "boolean" },
        includeDev: { type: "boolean" }
      },
      required: ["directory"]
    }
  },
  {
    name: "chimera_infra_audit",
    description: "Audita Dockerfile, docker-compose, GitHub Actions, Kubernetes e Terraform em busca de containers root, script injection e ACLs p\xFAblicas.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" }
      },
      required: ["directory"]
    }
  },
  {
    name: "chimera_db_audit",
    description: "Audita migra\xE7\xF5es SQL (RLS, GRANT ALL TO anon, SECURITY DEFINER) e chamadas Prisma $queryRawUnsafe.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" }
      },
      required: ["directory"]
    }
  },
  {
    name: "chimera_code_audit",
    description: "Executa o motor SAST poliglota (Python, PHP, Java, C#, Go, JS/TS, SQL).",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" },
        includeTests: { type: "boolean" }
      },
      required: ["directory"]
    }
  },
  {
    name: "chimera_sbom_generate",
    description: "Gera invent\xE1rio SBOM padr\xE3o CycloneDX v1.5 com PURLs, hashes SHA-512 e vulnerabilidades VEX opcionais.",
    inputSchema: {
      type: "object",
      properties: {
        directory: { type: "string" },
        includeDev: { type: "boolean" },
        withVulns: { type: "boolean" },
        offline: { type: "boolean" }
      },
      required: ["directory"]
    }
  },
  {
    name: "chimera_edge_audit",
    description: "Audita cabe\xE7alhos HTTP, CSP, HSTS, CORS, Cookies e cadeia MITRE ATT&CK de uma URL autorizada pelo Scope Guard.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "URL alvo autorizada" }
      },
      required: ["url"]
    }
  },
  {
    name: "chimera_update_threat_db",
    description: "Sincroniza a base viva local de amea\xE7as (CISA KEV + endoflife.date) com verifica\xE7\xE3o SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        customFeedUrl: { type: "string" }
      }
    }
  },
  {
    name: "chimera_threat_feed",
    description: "Consulta o feed atualizado de vulnerabilidades recentes (CISA KEV, GHSA, NVD 2.0, CISA RSS) com filtros de data, status de valida\xE7\xE3o e ecossistema.",
    inputSchema: {
      type: "object",
      properties: {
        sync: { type: "boolean", description: "For\xE7a sincroniza\xE7\xE3o com fontes remotas" },
        offline: { type: "boolean", description: "Usa apenas cache local" },
        days: { type: "number", description: "Filtra \xFAltimos N dias" },
        validatedOnly: { type: "boolean", description: "Apenas falhas validadas/revisadas" },
        exploitedOnly: { type: "boolean", description: "Apenas falhas exploradas na natureza (KEV)" },
        minSeverity: { type: "string", enum: ["CRITICAL", "HIGH", "MEDIUM", "LOW"] },
        ecosystem: { type: "string" },
        query: { type: "string" },
        sources: { type: "array", items: { type: "string" } },
        limit: { type: "number" }
      }
    }
  }
];
function toolSuccess(data) {
  return {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }]
  };
}
function toolError(data) {
  return {
    isError: true,
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }]
  };
}
async function handleMcpMessage(msg, options) {
  const id = msg.id ?? null;
  const version = options?.version ?? "2.0.0";
  const config = options?.config ?? loadObsidianConfig();
  if (msg.method === "notifications/initialized" || msg.id === void 0) {
    return null;
  }
  if (msg.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: {
          tools: {}
        },
        serverInfo: {
          name: "chimeraguard",
          version
        }
      }
    };
  }
  if (msg.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }
  if (msg.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: CHIMERA_MCP_TOOLS
      }
    };
  }
  if (msg.method === "tools/call") {
    const params = msg.params || {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const args2 = params.arguments || {};
    const emitMcpAudit = (statusId, severityId, message) => {
      if (options?.enableAuditLog !== true) return;
      try {
        appendOcsfAuditEvent(
          {
            activity_id: 1,
            activity_name: "MCP Tool Call",
            class_uid: 6003,
            class_name: "API Activity",
            severity_id: severityId,
            status_id: statusId,
            message,
            actor: {
              app_name: "chimeraguard-mcp",
              process: { name: "node", pid: process.pid }
            },
            resources: [
              {
                name: toolName,
                type: "MCPTool",
                uid: typeof args2.directory === "string" ? args2.directory : typeof args2.url === "string" ? args2.url : void 0
              }
            ],
            metadata: { toolName }
          },
          { baseDir: options?.auditLogDir, productVersion: version }
        );
      } catch {
      }
    };
    try {
      const response = await (async () => {
        switch (toolName) {
          case "chimera_trust_check": {
            const dir = typeof args2.directory === "string" ? args2.directory : ".";
            const includeTests = args2.includeTests === true;
            return {
              jsonrpc: "2.0",
              id,
              result: toolSuccess(auditRepoTrust(dir, { excludeTests: !includeTests }))
            };
          }
          case "chimera_squad_audit": {
            const dir = typeof args2.directory === "string" ? args2.directory : ".";
            const url = typeof args2.url === "string" ? args2.url : void 0;
            if (url) {
              const scope = validateTargetScope(url, config);
              if (!scope.allowed) {
                return {
                  jsonrpc: "2.0",
                  id,
                  result: toolError({ errorCode: scope.errorCode, reason: scope.reason })
                };
              }
            }
            const agents = Array.isArray(args2.agents) ? args2.agents.filter((a) => typeof a === "string") : void 0;
            const report = await runUnifiedSquadAudit({
              targetDir: dir,
              targetUrl: url,
              agents,
              offline: args2.offline === true,
              includeDev: args2.includeDev !== false,
              config,
              fetchImpl: options?.fetchImpl,
              edgeAuditImpl: options?.edgeAuditImpl
            });
            return { jsonrpc: "2.0", id, result: toolSuccess(report) };
          }
          case "chimera_deps_audit": {
            const dir = typeof args2.directory === "string" ? args2.directory : ".";
            const report = await auditProjectDependencies(dir, {
              offline: args2.offline === true,
              includeDev: args2.includeDev !== false,
              fetchImpl: options?.fetchImpl
            });
            return { jsonrpc: "2.0", id, result: toolSuccess(report) };
          }
          case "chimera_infra_audit": {
            const dir = typeof args2.directory === "string" ? args2.directory : ".";
            return { jsonrpc: "2.0", id, result: toolSuccess(auditProjectInfra(dir)) };
          }
          case "chimera_db_audit": {
            const dir = typeof args2.directory === "string" ? args2.directory : ".";
            return { jsonrpc: "2.0", id, result: toolSuccess(auditDatabaseSecurity(dir)) };
          }
          case "chimera_code_audit": {
            const dir = typeof args2.directory === "string" ? args2.directory : ".";
            const includeTests = args2.includeTests === true;
            return {
              jsonrpc: "2.0",
              id,
              result: toolSuccess(runPolyglotAudit(dir, { excludeTests: !includeTests }))
            };
          }
          case "chimera_sbom_generate": {
            const dir = typeof args2.directory === "string" ? args2.directory : ".";
            const includeDev = args2.includeDev !== false;
            const withVulns = args2.withVulns === true;
            const auditReport = withVulns ? await auditProjectDependencies(dir, {
              offline: args2.offline === true,
              includeDev,
              fetchImpl: options?.fetchImpl
            }) : void 0;
            const bom = generateCycloneDxSbom(dir, {
              includeDev,
              toolVersion: version,
              auditReport
            });
            return { jsonrpc: "2.0", id, result: toolSuccess(bom) };
          }
          case "chimera_edge_audit": {
            const url = typeof args2.url === "string" ? args2.url : "";
            if (!url) {
              return {
                jsonrpc: "2.0",
                id,
                result: toolError({ errorCode: "MISSING_URL", reason: "Par\xE2metro 'url' obrigat\xF3rio." })
              };
            }
            const scope = validateTargetScope(url, config);
            if (!scope.allowed) {
              return {
                jsonrpc: "2.0",
                id,
                result: toolError({ errorCode: scope.errorCode, reason: scope.reason })
              };
            }
            const edgeFn = options?.edgeAuditImpl ?? auditUniversalEndpoint;
            const report = await edgeFn(url);
            return { jsonrpc: "2.0", id, result: toolSuccess(report) };
          }
          case "chimera_update_threat_db": {
            const customFeedUrl = typeof args2.customFeedUrl === "string" ? args2.customFeedUrl : void 0;
            const syncRes = await syncThreatIntelDb({
              customFeedUrl,
              fetchImpl: options?.fetchImpl
            });
            return { jsonrpc: "2.0", id, result: toolSuccess(syncRes) };
          }
          case "chimera_threat_feed": {
            const shouldSync = args2.sync === true;
            const offline = args2.offline === true;
            let loaded = loadThreatFeed();
            let syncWarnings = [];
            if ((shouldSync || loaded.isStale) && !offline) {
              const syncRes = await syncThreatFeed({ fetchImpl: options?.fetchImpl });
              syncWarnings = syncRes.warnings;
              if (syncRes.success) {
                loaded = loadThreatFeed();
              }
            }
            const minSevRaw = typeof args2.minSeverity === "string" ? args2.minSeverity.toUpperCase() : void 0;
            const minSeverity = minSevRaw === "CRITICAL" || minSevRaw === "HIGH" || minSevRaw === "MEDIUM" || minSevRaw === "LOW" ? minSevRaw : void 0;
            const sources = Array.isArray(args2.sources) ? args2.sources.filter((s) => typeof s === "string") : void 0;
            const items = filterThreatFeed(loaded.cache.items, {
              sinceDays: typeof args2.days === "number" ? args2.days : void 0,
              validatedOnly: args2.validatedOnly === true,
              exploitedOnly: args2.exploitedOnly === true,
              minSeverity,
              ecosystem: typeof args2.ecosystem === "string" ? args2.ecosystem : void 0,
              query: typeof args2.query === "string" ? args2.query : void 0,
              sources,
              limit: typeof args2.limit === "number" ? args2.limit : 15
            });
            return {
              jsonrpc: "2.0",
              id,
              result: toolSuccess({
                source: loaded.source,
                updatedAt: loaded.cache.updatedAt,
                sourcesHealth: loaded.cache.sourcesHealth,
                totalMatched: items.length,
                warnings: syncWarnings,
                items
              })
            };
          }
          default:
            return {
              jsonrpc: "2.0",
              id,
              error: {
                code: -32602,
                message: `Unknown tool: ${toolName}`
              }
            };
        }
      })();
      if (response.error) {
        emitMcpAudit(2, 3, `MCP tool '${toolName}' returned error: ${response.error.message}`);
      } else {
        const resultObj = response.result;
        emitMcpAudit(
          resultObj?.isError ? 2 : 1,
          resultObj?.isError ? 3 : 1,
          `MCP tool '${toolName}' executed`
        );
      }
      return response;
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      emitMcpAudit(2, 4, `MCP tool '${toolName}' failed: ${errMsg}`);
      return {
        jsonrpc: "2.0",
        id,
        result: toolError({
          error: errMsg
        })
      };
    }
  }
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code: -32601,
      message: `Method not found: ${msg.method}`
    }
  };
}
function startMcpStdioServer(options) {
  const input = options?.input ?? process.stdin;
  const output = options?.output ?? process.stdout;
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  let queue = Promise.resolve();
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    queue = queue.then(async () => {
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        const parseErr = {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" }
        };
        output.write(JSON.stringify(parseErr) + "\n");
        return;
      }
      const response = await handleMcpMessage(parsed, {
        version: options?.version,
        enableAuditLog: options?.enableAuditLog ?? true,
        auditLogDir: options?.auditLogDir
      });
      if (response) {
        output.write(JSON.stringify(response) + "\n");
      }
    });
  });
}

// src/cli-source.ts
var CLI_VERSION = "2.0.0";
var args = process.argv.slice(2);
var command = args[0] || "help";
var USE_COLOR = detectPlatformInfo().supportsColor;
var ANSI = USE_COLOR ? {
  reset: "\x1B[0m",
  bold: "\x1B[1m",
  green: "\x1B[32m",
  yellow: "\x1B[33m",
  red: "\x1B[31m",
  cyan: "\x1B[36m",
  gray: "\x1B[90m",
  magenta: "\x1B[35m"
} : {
  reset: "",
  bold: "",
  green: "",
  yellow: "",
  red: "",
  cyan: "",
  gray: "",
  magenta: ""
};
function printBanner() {
  const isLegacyInvoked = (process.argv[1] || "").toLowerCase().includes("obsidiansec");
  if (isLegacyInvoked && !args.includes("--json") && !args.includes("--sarif") && !args.some((a) => a.startsWith("--format="))) {
    console.log(`${ANSI.yellow}\u26A1 NOTICE: ObsidianSec has officially evolved into ChimeraGuard!${ANSI.reset}`);
    console.log(`${ANSI.yellow}   Both commands work, but 'npx chimeraguard' is now the official CLI.${ANSI.reset}
`);
  }
  console.log(`
${ANSI.bold}${ANSI.cyan}\u2554\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2557
\u2551    \u{1F6E1}\uFE0F  CHIMERAGUARD CLI // DEVSECOPS & DEFENSE ARSENAL 2026           \u2551
\u2551    (Formerly ObsidianSec \xB7 Multi-Vector Security Guardian)           \u2551
\u255A\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u2550\u255D${ANSI.reset}
`);
  if (!args.includes("--json") && !args.includes("--sarif") && !args.some((a) => a.startsWith("--format="))) {
    const cachedUpdate = checkCachedUpdateSync(CLI_VERSION);
    if (cachedUpdate) console.log(cachedUpdate);
    triggerBackgroundUpdateCheck(CLI_VERSION);
  }
}
async function runAudit() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}\u274C Erro: URL alvo n\xE3o especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec audit <url> [--min-grade=A] [--json]${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  const config = loadObsidianConfig();
  const scope = validateTargetScope(targetUrl, config);
  if (!scope.allowed) {
    if (isJson) {
      console.log(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }, null, 2));
    } else {
      printBanner();
      console.error(`${ANSI.red}\u{1F6AB} [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
      console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}`);
      console.log(`Para autorizar este alvo, adicione-o ao 'scope.allowlist' em ${ANSI.bold}obsidiansec.config.json${ANSI.reset}.
`);
    }
    process.exit(1);
  }
  const minGradeArg = args.find((a) => a.startsWith("--min-grade="));
  const minGrade = minGradeArg ? minGradeArg.split("=")[1].toUpperCase() : "B";
  if (!isJson) printBanner();
  if (!isJson) console.log(`\u{1F50D} [1/2] Disparando sondagem t\xE1tica de borda em ${ANSI.bold}${targetUrl}${ANSI.reset}...`);
  try {
    const report = await auditUniversalEndpoint(targetUrl);
    let score = 0;
    const h = report.securityHeaders;
    if (h.csp.present) score += h.csp.isReportOnly ? 15 : 30;
    if (h.xFrameOptions.present) score += 20;
    if (h.hsts.present) score += 20;
    if (h.xContentTypeOptions.present) score += 15;
    if (h.permissionsPolicy.present) score += 15;
    score = Math.min(100, score);
    let grade = "F";
    if (score >= 85) grade = "A+";
    else if (score >= 70) grade = "A";
    else if (score >= 50) grade = "B";
    else if (score >= 30) grade = "C";
    const isHtml = args.includes("--html") || args.includes("--report=html") || args.some((a) => a.startsWith("--html="));
    const htmlArg = args.find((a) => a.startsWith("--html="));
    const htmlPath = htmlArg ? htmlArg.split("=")[1] : "obsidiansec-report.html";
    if (isHtml) {
      const htmlContent = generateHtmlSecurityReport(report, score, grade);
      fs19.writeFileSync(path21.resolve(process.cwd(), htmlPath), htmlContent, "utf-8");
      console.log(`
${ANSI.green}\u{1F4C4} Relat\xF3rio Executivo HTML gerado com sucesso em:${ANSI.reset} ${htmlPath}`);
    }
    if (isJson) {
      console.log(JSON.stringify({ ...report, score, grade }, null, 2));
      process.exit(0);
    }
    const gradeColor = grade === "A+" || grade === "A" ? ANSI.green : grade === "B" ? ANSI.yellow : ANSI.red;
    console.log(`
======================================================================`);
    console.log(`\u{1F4CA} RESULTADO DA AUDITORIA DE SEGURAN\xC7A`);
    console.log(`======================================================================`);
    console.log(`\u2022 Alvo Auditado:           ${report.targetUrl}`);
    console.log(`\u2022 Servidor / Borda:        ${report.serverDetected}`);
    console.log(`\u2022 Score de Blindagem:      ${score} / 100`);
    console.log(`\u2022 Nota Final:              ${gradeColor}${ANSI.bold}GRADE ${grade}${ANSI.reset}`);
    console.log(`\u2022 Status:                  ${report.overallStatus === "SECURE" ? ANSI.green + "SEGURO" : ANSI.yellow + "A\xC7\xC3O REQUERIDA"}${ANSI.reset}`);
    console.log(`\u2022 Cadeia de Ataque:        ${report.attackChain.riskSummary}`);
    console.log(`======================================================================
`);
    console.log(`\u{1F6E1}\uFE0F  CONTROLES DE BORDA:`);
    console.log(`  [${h.csp.present ? ANSI.green + "\u2713" : ANSI.red + "\u2717"}${ANSI.reset}] Content-Security-Policy (CSP)`);
    console.log(`  [${h.xFrameOptions.present ? ANSI.green + "\u2713" : ANSI.red + "\u2717"}${ANSI.reset}] X-Frame-Options (Anti-Clickjacking)`);
    console.log(`  [${h.hsts.present ? ANSI.green + "\u2713" : ANSI.red + "\u2717"}${ANSI.reset}] Strict-Transport-Security (HSTS)`);
    console.log(`  [${h.xContentTypeOptions.present ? ANSI.green + "\u2713" : ANSI.red + "\u2717"}${ANSI.reset}] X-Content-Type-Options (nosniff)`);
    console.log(`  [${h.permissionsPolicy.present ? ANSI.green + "\u2713" : ANSI.red + "\u2717"}${ANSI.reset}] Permissions-Policy`);
    console.log(`
======================================================================
`);
    const gradeRanks = { "A+": 5, "A": 4, "B": 3, "C": 2, "F": 1, "ERR": 0 };
    const currentRank = gradeRanks[grade] || 0;
    const requiredRank = gradeRanks[minGrade] || 3;
    if (currentRank < requiredRank) {
      console.error(`${ANSI.red}\u274C [CI/CD Quality Gate]: Reprovado! A nota ${grade} \xE9 inferior \xE0 nota m\xEDnima exigida (${minGrade}).${ANSI.reset}
`);
      process.exit(1);
    }
    console.log(`${ANSI.green}\u2705 [CI/CD Quality Gate]: Aprovado com sucesso! O deploy atende aos requisitos de seguran\xE7a.${ANSI.reset}
`);
    process.exit(0);
  } catch (err) {
    console.error(`
${ANSI.red}\u274C Falha na auditoria:${ANSI.reset} ${err.message}
`);
    process.exit(1);
  }
}
async function runDns() {
  const domain = args[1];
  if (!domain) {
    console.error(`${ANSI.red}\u274C Erro: Dom\xEDnio n\xE3o especificado.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec dns <dominio>${ANSI.reset}`);
    process.exit(1);
  }
  const config = loadObsidianConfig();
  const scope = validateTargetScope(domain, config);
  if (!scope.allowed) {
    printBanner();
    console.error(`${ANSI.red}\u{1F6AB} [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
    console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}
`);
    process.exit(1);
  }
  printBanner();
  console.log(`\u{1F50D} Consultando registros DNS e Anti-Phishing para ${ANSI.bold}${domain}${ANSI.reset}...
`);
  try {
    const report = await auditDomainDnsSecurity(domain);
    console.log(`\u2022 Dom\xEDnio:             ${report.domain}`);
    console.log(`\u2022 Score de Email:      ${report.emailSecurityScore} / 100`);
    console.log(`\u2022 Status:              ${report.overallStatus === "SECURE" ? ANSI.green + "SEGURO" : ANSI.yellow + "ALERTA"}${ANSI.reset}`);
    console.log(`\u2022 SPF:                 ${report.spf.present ? ANSI.green + "ATIVO (" + report.spf.qualifier + ")" : ANSI.red + "AUSENTE"}${ANSI.reset}`);
    console.log(`\u2022 DMARC:               ${report.dmarc.present ? ANSI.green + "ATIVO (p=" + report.dmarc.policy + ")" : ANSI.red + "AUSENTE"}${ANSI.reset}`);
    console.log(`\u2022 DNSSEC:              ${report.dnssecActive ? ANSI.green + "ATIVO" : ANSI.gray + "INATIVO"}${ANSI.reset}`);
    console.log(`
======================================================================
`);
  } catch (err) {
    console.error(`
${ANSI.red}\u274C Falha na auditoria DNS:${ANSI.reset} ${err.message}
`);
  }
}
async function runScanDir() {
  const dirInput = args.find((a) => !a.startsWith("-") && a !== "scan-dir" && a !== "scan" && a !== "sast") || process.cwd();
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=")[1] : null;
  if (!isJson && !isSarif) printBanner();
  if (!isJson && !isSarif) console.log(`\u{1F50D} Varrendo arquivos e ca\xE7ando segredos em ${ANSI.bold}${dirInput}${ANSI.reset}...
`);
  const report = scanDirectoryForSecrets(dirInput);
  if (isSarif) {
    const sarifDoc = convertSecretReportToSarif(report);
    const serialized = JSON.stringify(sarifDoc, null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio SARIF v2.1.0 gerado com sucesso em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(report.isClean ? 0 : 1);
  }
  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(report.isClean ? 0 : 1);
  }
  if (outputPath) {
    fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), JSON.stringify(report, null, 2), "utf-8");
    console.log(`${ANSI.green}\u{1F4C1} C\xF3pia do relat\xF3rio salva em:${ANSI.reset} ${outputPath}
`);
  }
  console.log(`======================================================================`);
  console.log(`\u{1F4CA} RELAT\xD3RIO DO CA\xC7ADOR DE SEGREDOS & SAST LOCAL`);
  console.log(`======================================================================`);
  console.log(`\u2022 Arquivos Analisados:     ${report.totalFilesScanned}`);
  console.log(`\u2022 Dura\xE7\xE3o:                 ${report.scanDurationMs}ms`);
  console.log(`\u2022 Vulnerabilidades:        ${report.isClean ? ANSI.green + "0 (LIMPO)" : ANSI.red + report.findings.length + " ENCONTRADAS"}${ANSI.reset}`);
  console.log(`\u2022 Cr\xEDticas:                ${report.criticalCount > 0 ? ANSI.red + report.criticalCount : ANSI.green + "0"}${ANSI.reset}`);
  console.log(`\u2022 Altas:                   ${report.highCount > 0 ? ANSI.yellow + report.highCount : ANSI.green + "0"}${ANSI.reset}`);
  console.log(`======================================================================
`);
  if (report.findings.length > 0) {
    console.log(`\u26A0\uFE0F  VULNERABILIDADES DETECTADAS:`);
    report.findings.forEach((f, idx) => {
      const color = f.severity === "CRITICAL" ? ANSI.red : ANSI.yellow;
      console.log(`
  [#${idx + 1}] ${color}${ANSI.bold}[${f.severity}] ${f.description}${ANSI.reset}`);
      console.log(`      \u{1F4C1} Arquivo: ${ANSI.cyan}${f.filePath}:${f.lineNumber}${ANSI.reset}`);
      console.log(`      \u{1F50D} Trecho:  ${ANSI.gray}${f.snippet}${ANSI.reset}`);
    });
    console.log(`
${ANSI.red}\u274C [SAST Gate]: Foram encontrados segredos sens\xEDveis no c\xF3digo. Remova-os antes de publicar!${ANSI.reset}
`);
    process.exit(1);
  } else {
    console.log(`${ANSI.green}\u2705 [SAST Gate]: Nenhum segredo ou credencial vazada detectada no c\xF3digo!${ANSI.reset}
`);
    process.exit(0);
  }
}
async function runJwt() {
  const token = args[1];
  if (!token) {
    console.error(`${ANSI.red}\u274C Erro: Token JWT n\xE3o especificado.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec jwt <token>${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  const report = auditJwtToken(token);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.status === "CRITICAL" ? 1 : 0);
  }
  printBanner();
  console.log(`\u{1F39F}\uFE0F AUDITORIA DE SEGURAN\xC7A DE TOKEN JWT
`);
  if (!report.isValidStructure) {
    console.error(`${ANSI.red}\u274C Formato inv\xE1lido de JWT.${ANSI.reset}`);
    report.issues.forEach((i) => console.log(`  - ${i.message}`));
    process.exit(1);
  }
  const statusColor = report.status === "SECURE" ? ANSI.green : report.status === "WARNING" ? ANSI.yellow : ANSI.red;
  console.log(`\u2022 Algoritmo:           ${ANSI.bold}${report.algorithm}${ANSI.reset}`);
  console.log(`\u2022 Score de Seguran\xE7a:  ${report.securityScore} / 100`);
  console.log(`\u2022 Status:              ${statusColor}${ANSI.bold}${report.status}${ANSI.reset}`);
  console.log(`\u2022 Assinatura Presente: ${report.signaturePresent ? ANSI.green + "SIM" : ANSI.red + "N\xC3O (alg: none)"}${ANSI.reset}`);
  console.log(`\u2022 Expira\xE7\xE3o:           ${report.hasExpiration ? report.isExpired ? ANSI.red + "EXPIRADO" : ANSI.green + "V\xC1LIDO" : ANSI.yellow + "SEM EXPIRA\xC7\xC3O"}${ANSI.reset}`);
  console.log(`
\u{1F4DC} HEADER DECODIFICADO:`);
  console.log(JSON.stringify(report.header, null, 2));
  console.log(`
\u{1F4E6} PAYLOAD (CLAIMS):`);
  console.log(JSON.stringify(report.payload, null, 2));
  if (report.issues.length > 0) {
    console.log(`
\u26A0\uFE0F  RISCOS DETECTADOS:`);
    report.issues.forEach((iss) => {
      const color = iss.severity === "CRITICAL" ? ANSI.red : iss.severity === "HIGH" ? ANSI.yellow : ANSI.gray;
      console.log(`  ${color}[${iss.severity}] ${iss.message}${ANSI.reset}`);
    });
  }
  console.log(`
======================================================================
`);
  process.exit(report.status === "CRITICAL" ? 1 : 0);
}
async function runSubdomains() {
  const domain = args[1];
  if (!domain) {
    console.error(`${ANSI.red}\u274C Erro: Dom\xEDnio n\xE3o especificado.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec subdomains <dominio>${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`\u{1F310} Buscando subdom\xEDnios via Certificate Transparency Logs para ${ANSI.bold}${domain}${ANSI.reset}...
`);
  const report = await discoverSubdomains(domain);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(0);
  }
  console.log(`======================================================================`);
  console.log(`\u{1F4CA} SUPERF\xCDCIE DE ATAQUE PASSIVA (SUBDOM\xCDNIOS)`);
  console.log(`======================================================================`);
  console.log(`\u2022 Dom\xEDnio Alvo:        ${report.domain}`);
  console.log(`\u2022 Total Descoberto:    ${ANSI.bold}${report.totalFound} subdom\xEDnios \xFAnicos${ANSI.reset}`);
  console.log(`\u2022 Fonte:               ${report.source}`);
  console.log(`\u2022 Dura\xE7\xE3o:             ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  if (report.subdomains.length > 0) {
    report.subdomains.forEach((s) => console.log(`  ${ANSI.cyan}\u2022${ANSI.reset} ${s}`));
  } else {
    console.log(`  Nenhum subdom\xEDnio adicional encontrado nos registros p\xFAblicos.`);
  }
  console.log(`
======================================================================
`);
}
async function runEntropy() {
  const password = args[1];
  if (!password) {
    console.error(`${ANSI.red}\u274C Erro: Senha n\xE3o especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec entropy <senha>${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  const entropy = calculatePasswordEntropy(password);
  if (isJson) {
    console.log(JSON.stringify(entropy, null, 2));
    process.exit(0);
  }
  printBanner();
  console.log(`\u{1F511} CALCULADORA DE ENTROPIA SHANNON & HASHCAT
`);
  const strengthColor = entropy.strengthCategory === "VERY_STRONG" || entropy.strengthCategory === "STRONG" ? ANSI.green : entropy.strengthCategory === "FAIR" ? ANSI.yellow : ANSI.red;
  console.log(`\u2022 Tamanho da Senha:    ${entropy.length} caracteres`);
  console.log(`\u2022 Bits de Entropia:    ${ANSI.bold}${entropy.entropyBits} bits${ANSI.reset}`);
  console.log(`\u2022 Charset Estimado:    ${entropy.charsetSize} s\xEDmbolos`);
  console.log(`\u2022 N\xEDvel de For\xE7a:      ${strengthColor}${ANSI.bold}${entropy.strengthCategory}${ANSI.reset}`);
  console.log(`\u2022 Tempo Estimado GPU:  ${ANSI.bold}${entropy.estimatedCrackTimeGpuCluster}${ANSI.reset} (Cluster RTX 4090 / Hashcat)`);
  console.log(`
======================================================================
`);
}
async function runWaf() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}\u274C Erro: URL alvo n\xE3o especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec waf <url>${ANSI.reset}`);
    process.exit(1);
  }
  const config = loadObsidianConfig();
  const scope = validateTargetScope(targetUrl, config);
  if (!scope.allowed) {
    printBanner();
    console.error(`${ANSI.red}\u{1F6AB} [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
    console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}
`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`\u{1F6E1}\uFE0F  Inspecionando assinaturas de WAF e Firewall de Borda para ${ANSI.bold}${targetUrl}${ANSI.reset}...
`);
  const report = await detectWaf(targetUrl);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(0);
  }
  const statusColor = report.detected ? ANSI.green : ANSI.yellow;
  console.log(`======================================================================`);
  console.log(`\u{1F4CA} DETECTOR DE WAF // WEB APPLICATION FIREWALL (WAFW00F ENGINE)`);
  console.log(`======================================================================`);
  console.log(`\u2022 Alvo:                ${report.targetUrl}`);
  console.log(`\u2022 Status do WAF:       ${statusColor}${ANSI.bold}${report.detected ? "ATIVO & DETECTADO" : "N\xC3O DETECTADO"}${ANSI.reset}`);
  console.log(`\u2022 Firewall / Shield:   ${ANSI.bold}${report.wafName}${ANSI.reset}`);
  console.log(`\u2022 Fabricante / Vendor: ${report.vendor}`);
  console.log(`\u2022 N\xEDvel de Confian\xE7a:  ${report.confidence}`);
  console.log(`\u2022 Fase de Detec\xE7\xE3o:    ${report.detectionPhase}`);
  console.log(`\u2022 Dura\xE7\xE3o:             ${report.durationMs}ms`);
  console.log(`\u2022 Recomenda\xE7\xE3o:        ${report.recommendation}`);
  console.log(`======================================================================
`);
  if (report.indicators.length > 0) {
    console.log(`\u{1F50D} EVID\xCANCIAS E ASSINATURAS IDENTIFICADAS:`);
    report.indicators.forEach((ind) => console.log(`  ${ANSI.cyan}\u2022${ANSI.reset} ${ind}`));
  }
  console.log(`
======================================================================
`);
}
async function runPorts() {
  const host = args[1];
  if (!host) {
    console.error(`${ANSI.red}\u274C Erro: Host / IP alvo n\xE3o especificado.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec ports <host>${ANSI.reset}`);
    process.exit(1);
  }
  const config = loadObsidianConfig();
  const scope = validateTargetScope(host, config);
  if (!scope.allowed) {
    printBanner();
    console.error(`${ANSI.red}\u{1F6AB} [SCOPE GUARD]: Auditoria de portas bloqueada!${ANSI.reset}`);
    console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}
`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`\u{1F6AA} [Nmap Engine] Auditando 12 portas cr\xEDticas e ca\xE7ando bancos de dados em ${ANSI.bold}${host}${ANSI.reset}...
`);
  const report = await scanHostCriticalPorts(host);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.overallVerdict === "CRITICAL" ? 1 : 0);
  }
  const verdictColor = report.overallVerdict === "SECURE" ? ANSI.green : report.overallVerdict === "WARNING" ? ANSI.yellow : ANSI.red;
  console.log(`======================================================================`);
  console.log(`\u{1F4CA} RELAT\xD3RIO DE AUDITORIA DE PORTAS CR\xCDTICAS & SERVI\xC7OS EXPOSTOS`);
  console.log(`======================================================================`);
  console.log(`\u2022 Host Auditado:       ${report.targetHost}`);
  console.log(`\u2022 Portas Analisadas:   ${report.totalScanned}`);
  console.log(`\u2022 Portas Abertas:      ${report.openCount > 0 ? ANSI.yellow + report.openCount : ANSI.green + "0"}${ANSI.reset}`);
  console.log(`\u2022 Exposi\xE7\xE3o Cr\xEDtica:   ${report.criticalExposuresCount > 0 ? ANSI.red + report.criticalExposuresCount + " (RISCO GRAVE)" : ANSI.green + "0 (LIMPO)"}${ANSI.reset}`);
  console.log(`\u2022 Diagn\xF3stico:         ${verdictColor}${ANSI.bold}${report.overallVerdict}${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:             ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  console.log(`\u{1F4CB} RESULTADO POR PORTA AUDITADA:`);
  report.results.forEach((r) => {
    const statusBadge = r.status === "OPEN" ? ANSI.red + "[OPEN]" : r.status === "FILTERED" ? ANSI.green + "[FILTERED]" : ANSI.gray + "[CLOSED]";
    console.log(`  ${statusBadge}${ANSI.reset} ${ANSI.bold}Porta ${r.port}/TCP${ANSI.reset} - ${r.service} (${r.responseTimeMs}ms)`);
    if (r.status === "OPEN" && (r.riskLevel === "CRITICAL" || r.riskLevel === "HIGH")) {
      console.log(`      \u26A0\uFE0F  ${ANSI.red}${ANSI.bold}RISCO:${ANSI.reset} ${r.exposureRisk}`);
      console.log(`      \u{1F4A1} ${ANSI.cyan}Mitiga\xE7\xE3o:${ANSI.reset} ${r.mitigation}`);
    }
  });
  console.log(`
======================================================================
`);
  process.exit(report.overallVerdict === "CRITICAL" ? 1 : 0);
}
async function runSsl() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}\u274C Erro: URL alvo n\xE3o especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec ssl <url>${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`\u{1F512} Inspecionando certificado SSL/TLS e criptografia para ${ANSI.bold}${targetUrl}${ANSI.reset}...
`);
  const report = await analyzeSslTls(targetUrl);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.valid ? 0 : 1);
  }
  const gradeColor = report.grade === "A+" || report.grade === "A" ? ANSI.green : report.grade === "B" ? ANSI.yellow : ANSI.red;
  console.log(`======================================================================`);
  console.log(`\u{1F4CA} RELAT\xD3RIO DE AUDITORIA SSL/TLS (SSL LABS ENGINE)`);
  console.log(`======================================================================`);
  console.log(`\u2022 Alvo Auditado:       ${report.targetUrl}`);
  console.log(`\u2022 Emissor (CA):        ${report.issuer}`);
  console.log(`\u2022 Sujeito (CN):        ${report.subject}`);
  console.log(`\u2022 Protocolo:           ${report.protocol}`);
  console.log(`\u2022 Algoritmo de Ass.:   ${report.signatureAlgorithm}`);
  console.log(`\u2022 Nota TLS:            ${gradeColor}${ANSI.bold}GRADE ${report.grade}${ANSI.reset}`);
  console.log(`\u2022 Status:              ${report.valid ? ANSI.green + "V\xC1LIDO & CONFI\xC1VEL" : ANSI.red + "INV\xC1LIDO / RISCO"}${ANSI.reset}`);
  console.log(`\u2022 Expira\xE7\xE3o:           ${report.validTo} (${report.daysUntilExpiry} dias restantes)`);
  console.log(`\u2022 Auto-assinado:       ${report.isSelfSigned ? ANSI.red + "SIM (RISCO)" : ANSI.green + "N\xC3O"}${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:             ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  if (report.subjectAltNames.length > 0) {
    console.log(`\u{1F310} NOMES ALTERNATIVOS DO SUJEITO (SAN):`);
    report.subjectAltNames.slice(0, 10).forEach((san) => console.log(`  ${ANSI.cyan}\u2022${ANSI.reset} ${san}`));
    if (report.subjectAltNames.length > 10) console.log(`  ... e mais ${report.subjectAltNames.length - 10} dom\xEDnios.`);
    console.log("");
  }
  if (report.issues.length > 0) {
    console.log(`\u26A0\uFE0F  VULNERABILIDADES & ALERTAS DE CERTIFICADO:`);
    report.issues.forEach((iss) => {
      const color = iss.severity === "CRITICAL" ? ANSI.red : iss.severity === "HIGH" ? ANSI.yellow : ANSI.gray;
      console.log(`  ${color}[${iss.severity}] ${iss.message}${ANSI.reset}`);
    });
    console.log(`
======================================================================
`);
  }
  process.exit(report.valid ? 0 : 1);
}
async function runTech() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}\u274C Erro: URL alvo n\xE3o especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec tech <url>${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`\u{1F9EC} Identificando stack de tecnologias (Wappalyzer Engine) em ${ANSI.bold}${targetUrl}${ANSI.reset}...
`);
  const report = await fingerprintTechStack(targetUrl);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(0);
  }
  console.log(`======================================================================`);
  console.log(`\u{1F4CA} SUPERF\xCDCIE DE TECNOLOGIAS & FINGERPRINTING DE STACK`);
  console.log(`======================================================================`);
  console.log(`\u2022 Alvo Auditado:       ${report.targetUrl}`);
  console.log(`\u2022 Servidor Web:        ${report.serverHeader}`);
  console.log(`\u2022 X-Powered-By:        ${report.poweredBy}`);
  console.log(`\u2022 Total Identificado:  ${ANSI.bold}${report.totalDetected} tecnologias${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:             ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  if (report.detections.length > 0) {
    console.log(`\u{1F6E0}\uFE0F  TECNOLOGIAS DETECTADAS:`);
    report.detections.forEach((t) => {
      console.log(`  ${ANSI.cyan}\u2022${ANSI.reset} ${ANSI.bold}${t.name}${ANSI.reset} [${t.category}] (Confian\xE7a: ${t.confidence})`);
      console.log(`      \u{1F50D} Evid\xEAncia: ${ANSI.gray}${t.evidence}${ANSI.reset}`);
    });
  } else {
    console.log(`  Nenhuma tecnologia identific\xE1vel explicitamente (Ofusca\xE7\xE3o ativa).`);
  }
  console.log(`
======================================================================
`);
}
async function runMethods() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}\u274C Erro: URL alvo n\xE3o especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec methods <url>${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`\u{1F4E1} Enumerando m\xE9todos HTTP e testando verbos perigosos em ${ANSI.bold}${targetUrl}${ANSI.reset}...
`);
  const report = await analyzeHttpMethods(targetUrl);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.overallStatus === "CRITICAL" ? 1 : 0);
  }
  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;
  console.log(`======================================================================`);
  console.log(`\u{1F4CA} RELAT\xD3RIO DE ENUMERA\xC7\xC3O DE M\xC9TODOS HTTP`);
  console.log(`======================================================================`);
  console.log(`\u2022 Alvo:                ${report.targetUrl}`);
  console.log(`\u2022 M\xE9todos Permitidos:  ${ANSI.bold}${report.allowedMethods.join(", ")}${ANSI.reset}`);
  console.log(`\u2022 M\xE9todos Perigosos:   ${report.riskyMethods.length > 0 ? ANSI.red + report.riskyMethods.join(", ") : ANSI.green + "NENHUM EXPOSTO"}${ANSI.reset}`);
  console.log(`\u2022 Diagn\xF3stico Geral:   ${statusColor}${ANSI.bold}${report.overallStatus}${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:             ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  console.log(`\u{1F4CB} RESULTADO POR M\xC9TODO:`);
  report.results.forEach((m) => {
    const badge = m.risky ? ANSI.red + "[PERIGO]" : m.allowed ? ANSI.green + "[PERMITIDO]" : ANSI.gray + "[BLOQUEADO]";
    console.log(`  ${badge}${ANSI.reset} ${ANSI.bold}${m.method}${ANSI.reset} (HTTP ${m.statusCode}) \u2014 ${m.description}`);
  });
  console.log(`
======================================================================
`);
  process.exit(report.overallStatus === "CRITICAL" ? 1 : 0);
}
async function runRedirects() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}\u274C Erro: URL alvo n\xE3o especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec redirects <url>${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`\u{1F500} Ca\xE7ando Open Redirects (OWASP CWE-601) em ${ANSI.bold}${targetUrl}${ANSI.reset}...
`);
  const report = await detectOpenRedirects(targetUrl);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.vulnerableCount > 0 ? 1 : 0);
  }
  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;
  console.log(`======================================================================`);
  console.log(`\u{1F4CA} DETECTOR DE OPEN REDIRECT (OWASP CWE-601)`);
  console.log(`======================================================================`);
  console.log(`\u2022 Alvo:                ${report.targetUrl}`);
  console.log(`\u2022 Par\xE2metros Testados: ${report.totalTested}`);
  console.log(`\u2022 Vulnerabilidades:    ${report.vulnerableCount > 0 ? ANSI.red + report.vulnerableCount + " VULNER\xC1VEL" : ANSI.green + "0 (SEGURO)"}${ANSI.reset}`);
  console.log(`\u2022 Diagn\xF3stico:         ${statusColor}${ANSI.bold}${report.overallStatus}${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:             ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  if (report.results.length > 0) {
    console.log(`\u{1F50D} REDIRECIONAMENTOS IDENTIFICADOS:`);
    report.results.forEach((r) => {
      const color = r.isOpenRedirect ? ANSI.red : ANSI.yellow;
      console.log(`  ${color}\u2022 Par\xE2metro: '${r.parameter}'${ANSI.reset} -> ${r.redirectedTo}`);
    });
  } else {
    console.log(`  Nenhum redirecionamento aberto detectado nos par\xE2metros comuns.`);
  }
  console.log(`
======================================================================
`);
  process.exit(report.vulnerableCount > 0 ? 1 : 0);
}
async function runOrigin() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}\u274C Erro: Dom\xEDnio ou URL alvo n\xE3o especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx obsidiansec origin <url|dominio>${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  if (!isJson) printBanner();
  if (!isJson) console.log(`\u{1F50D} Ca\xE7ando vazamentos de IP real e bypass de CDN/WAF em ${ANSI.bold}${targetUrl}${ANSI.reset}...
`);
  const report = await analyzeOriginLeak(targetUrl);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.overallStatus === "CRITICAL_BYPASS" ? 1 : 0);
  }
  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;
  console.log(`======================================================================`);
  console.log(`\u{1F4CA} DETECTOR DE ORIGIN BYPASS & VAZAMENTO DE IP REAL`);
  console.log(`======================================================================`);
  console.log(`\u2022 Dom\xEDnio Analisado:    ${report.targetDomain}`);
  console.log(`\u2022 Protegido por CDN:    ${report.isBehindProxyOrCdn ? ANSI.green + "SIM (" + report.proxyProvider + ")" : ANSI.yellow + "N\xC3O (ORIGEM DIRETA)"}${ANSI.reset}`);
  console.log(`\u2022 IPs P\xFAblicos (Borda): ${report.primaryIps.join(", ") || "Nenhum"}`);
  console.log(`\u2022 Risco de Bypass:      ${statusColor}${ANSI.bold}${report.riskScore}/100 [${report.overallStatus}]${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o da An\xE1lise:   ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  console.log(`\u{1F4CB} VETORES INSPECIONADOS:`);
  console.log(`  \u2022 Registros SPF/TXT:    ${report.testedVectors.spfIpsFound.length > 0 ? ANSI.yellow + report.testedVectors.spfIpsFound.join(", ") : ANSI.green + "Nenhum IP exposto"}${ANSI.reset}`);
  console.log(`  \u2022 Servidores de E-mail:  ${report.testedVectors.mxHostsFound.length > 0 ? report.testedVectors.mxHostsFound.join(", ") : "Nenhum MX detectado"}`);
  console.log(`  \u2022 Subdom\xEDnios Testados:  ${report.testedVectors.subdomainsProbed} sondados (${report.testedVectors.subdomainsExposed.length > 0 ? ANSI.red + report.testedVectors.subdomainsExposed.length + " expostos fora da CDN" : ANSI.green + "Todos protegidos"}${ANSI.reset})`);
  if (report.candidateOriginIps.length > 0) {
    console.log(`
\u{1F3AF} CANDIDATOS A IP REAL DE ORIGEM:`);
    report.candidateOriginIps.forEach((c) => {
      const matchBadge = c.virtualHostMatch ? ANSI.red + " [CONFIRMADO: VIRTUAL HOST MATCH]" : "";
      console.log(`  \u2022 IP: ${ANSI.bold}${c.ip}${ANSI.reset} | Vetor: ${c.sourceVector} ${c.discoveredHost ? "(" + c.discoveredHost + ")" : ""}${matchBadge}`);
    });
  }
  if (report.confirmedBypassIps.length > 0) {
    console.log(`
${ANSI.red}\u{1F6A8} ALERTA CR\xCDTICO: Vazamento de origem confirmado!${ANSI.reset}`);
    console.log(`O servidor f\xEDsico responde diretamente em ${report.confirmedBypassIps.join(", ")}, permitindo que atacantes ignorem 100% da Cloudflare/WAF.`);
  }
  console.log(`
\u{1F6E1}\uFE0F  PATCH RECOMENDADO DE FIREWALL (UFW / NGINX):`);
  console.log(`  Para fechar conex\xF5es diretas na porta 443 e aceitar tr\xE1fego apenas da Cloudflare:`);
  console.log(`${ANSI.cyan}  sudo ufw default deny incoming
  sudo ufw allow from 173.245.48.0/20 to any port 443 proto tcp
  sudo ufw deny 443/tcp
  sudo ufw reload${ANSI.reset}`);
  console.log(`
======================================================================
`);
  process.exit(report.overallStatus === "CRITICAL_BYPASS" ? 1 : 0);
}
async function runPhpAndVulns() {
  const targetUrl = args[1];
  if (!targetUrl) {
    console.error(`${ANSI.red}\u274C Erro: URL alvo n\xE3o especificada.${ANSI.reset}`);
    console.log(`Uso: ${ANSI.bold}npx chimeraguard php <url> [--json]${ANSI.reset} ou ${ANSI.bold}npx chimeraguard vulns <url>${ANSI.reset}`);
    process.exit(1);
  }
  const isJson = args.includes("--json");
  const config = loadObsidianConfig();
  const scope = validateTargetScope(targetUrl, config);
  if (!scope.allowed) {
    if (isJson) {
      console.log(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }, null, 2));
    } else {
      printBanner();
      console.error(`${ANSI.red}\u{1F6AB} [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
      console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}`);
    }
    process.exit(1);
  }
  if (!isJson) {
    printBanner();
    console.log(`\u{1F418} Auditando vulnerabilidades cr\xEDticas de PHP (CVE-2024-4577 / EOL), CVEs de Servidor e Exposi\xE7\xF5es em ${ANSI.bold}${targetUrl}${ANSI.reset}...
`);
  }
  const report = await analyzePhpAndWebVulnerabilities(targetUrl);
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(report.overallStatus === "CRITICAL" ? 1 : 0);
  }
  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1F4CA} AUDITORIA DE VULNERABILIDADES PHP, CVEs & EXPOSI\xC7\xC3O DE BORDA${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Alvo Auditado:       ${report.targetUrl}`);
  console.log(`\u2022 Runtime PHP:         ${report.phpDetected ? ANSI.yellow + "DETECTADO" + (report.phpVersion ? ` (v${report.phpVersion})` : " (Vers\xE3o Oculta)") : ANSI.green + "N\xE3o Identificado / Oculto"}${ANSI.reset}`);
  if (report.phpVersion) {
    console.log(`\u2022 Ciclo de Vida PHP:   ${report.phpIsEol ? ANSI.red + "END-OF-LIFE (SEM SUPORTE DE SEGURAN\xC7A)" : ANSI.green + "SUPORTADO"}${ANSI.reset}`);
  }
  console.log(`\u2022 Servidor Web:        ${report.serverBanner}`);
  console.log(`\u2022 X-Powered-By:        ${report.poweredByBanner}`);
  console.log(`\u2022 Sistema Operacional: ${report.osHint}`);
  console.log(`\u2022 security.txt (9116): ${report.securityTxtPresent ? ANSI.green + "PRESENTE" : ANSI.yellow + "AUSENTE"}${ANSI.reset}`);
  console.log(`\u2022 Nota de Blindagem:   ${statusColor}${ANSI.bold}GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100 - ${report.overallStatus})${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:             ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  if (report.cveFindings.length > 0) {
    console.log(`${ANSI.red}${ANSI.bold}\u{1F6A8} VULNERABILIDADES CVE IDENTIFICADAS (${report.cveFindings.length}):${ANSI.reset}`);
    for (const cve of report.cveFindings) {
      const sevColor = cve.severity === "CRITICAL" ? ANSI.red : ANSI.yellow;
      const kevBadge = cve.inCisaKev ? ` ${ANSI.red}[\u{1F6A8} CISA KEV - EXPLORADA ATIVAMENTE]${ANSI.reset}` : "";
      console.log(`  \u2022 ${sevColor}${ANSI.bold}[${cve.severity} // CVSS ${cve.cvssScore}] ${cve.cveId}${ANSI.reset}${kevBadge} (${cve.component} ${cve.detectedVersion})`);
      console.log(`    T\xEDtulo:   ${cve.title}`);
      console.log(`    Detalhe:  ${cve.description}`);
      console.log(`    Corre\xE7\xE3o: ${ANSI.cyan}Atualizar para ${cve.patchedVersion}${ANSI.reset} \u2014 ${cve.remediation}
`);
    }
  } else {
    console.log(`${ANSI.green}\u2705 Nenhuma vers\xE3o vulner\xE1vel a CVEs cr\xEDticas (como CVE-2024-4577) foi exposta nos banners.${ANSI.reset}
`);
  }
  if (report.exposureFindings.length > 0) {
    console.log(`${ANSI.yellow}${ANSI.bold}\u{1F50D} EXPOSI\xC7\xD5ES & PONTOS DE HARDENING (${report.exposureFindings.length}):${ANSI.reset}`);
    for (const exp of report.exposureFindings) {
      const sevColor = exp.severity === "CRITICAL" || exp.severity === "HIGH" ? ANSI.red : exp.severity === "MEDIUM" ? ANSI.yellow : ANSI.cyan;
      console.log(`  \u2022 ${sevColor}[${exp.severity}] ${exp.title}${ANSI.reset} (${exp.pathOrHeader})`);
      console.log(`    Evid\xEAncia:  ${exp.evidence}`);
      console.log(`    Remedia\xE7\xE3o: ${exp.remediation}
`);
    }
  }
  console.log(`\u{1F6E1}\uFE0F  DIRETIVAS DE BLINDAGEM RECOMENDADAS (PHP.INI):`);
  console.log(`${ANSI.cyan}${report.remediationConfig.phpIni}${ANSI.reset}
`);
  console.log(`======================================================================
`);
  process.exit(report.overallStatus === "CRITICAL" ? 1 : 0);
}
function shouldFailDepsGate(report, failOn) {
  if (report.summary.maliciousCount > 0 || report.summary.kevCount > 0) return true;
  const rank = {
    CRITICAL: 4,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1
  };
  const threshold = rank[failOn];
  const vulnFail = report.vulnerabilities.some((v) => rank[v.severity] >= threshold);
  const scFail = report.supplyChainFindings.some((f) => rank[f.severity] >= threshold);
  return vulnFail || scFail;
}
async function runUpdateDb() {
  const isJson = args.includes("--json");
  const feedArg = args.find((a) => a.startsWith("--feed-url="));
  const config = loadObsidianConfig();
  const customFeedUrl = feedArg ? feedArg.split("=").slice(1).join("=") : config.threatIntel?.feedUrl;
  if (!isJson) {
    printBanner();
    console.log(`\u{1F504} Sincronizando Base Viva de Amea\xE7as (CISA KEV + endoflife.date)...
`);
  }
  const result = await syncThreatIntelDb({ customFeedUrl });
  if (isJson) {
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.success ? 0 : 1);
  }
  if (result.success) {
    console.log(`${ANSI.green}\u2705 Base de Intelig\xEAncia atualizada com sucesso!${ANSI.reset}`);
  } else {
    console.log(`${ANSI.red}\u274C Falha ao sincronizar a base de amea\xE7as remotamente.${ANSI.reset}`);
  }
  console.log(`\u2022 Arquivo Local:     ${ANSI.cyan}${result.dbPath}${ANSI.reset}`);
  console.log(`\u2022 CISA KEV:          ${ANSI.bold}${result.kevCount}${ANSI.reset} vulnerabilidades ativamente exploradas`);
  console.log(`\u2022 Produtos EOL:      ${result.eolProductsSynced.length > 0 ? result.eolProductsSynced.join(", ") : "Nenhum atualizado"}`);
  console.log(`\u2022 Advisories Extras: ${result.advisoriesCount}`);
  console.log(`\u2022 Integridade SHA:   ${ANSI.gray}${result.sha256.slice(0, 16)}...${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:           ${result.durationMs}ms`);
  if (result.warnings.length > 0) {
    console.log(`
${ANSI.yellow}\u26A0\uFE0F  Avisos:${ANSI.reset}`);
    result.warnings.forEach((w) => console.log(`  - ${w}`));
  }
  console.log("");
  process.exit(result.success ? 0 : 1);
}
async function runDeps() {
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "deps" && a !== "sca" && a !== "supply-chain" && a !== "npm-audit"
  );
  const dirInput = positional || process.cwd();
  const offline = args.includes("--offline");
  const includeDev = !args.includes("--no-dev");
  const vexArg = args.find((a) => a.startsWith("--vex="));
  const vexPath = vexArg ? vexArg.split("=").slice(1).join("=") : void 0;
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const failArg = args.find((a) => a.startsWith("--fail-on="));
  const rawFailOn = (failArg ? failArg.split("=")[1] : "HIGH").toUpperCase();
  const failOn = rawFailOn === "CRITICAL" || rawFailOn === "HIGH" || rawFailOn === "MEDIUM" || rawFailOn === "LOW" ? rawFailOn : "HIGH";
  if (!isJson && !isSarif) {
    printBanner();
    console.log(
      `\u{1F4E6} Auditando depend\xEAncias & Supply Chain em ${ANSI.bold}${dirInput}${ANSI.reset}${offline ? " (Modo Offline)" : ""}...
`
    );
  }
  const report = await auditProjectDependencies(dirInput, { offline, includeDev, vexPath });
  const gateFailed = shouldFailDepsGate(report, failOn);
  try {
    appendOcsfAuditEvent(
      {
        activity_id: 1,
        activity_name: "Scan",
        class_uid: 6007,
        class_name: "Scan Activity",
        severity_id: report.summary.critical > 0 ? 5 : report.summary.high > 0 ? 4 : report.summary.medium > 0 ? 3 : 1,
        status_id: gateFailed ? 2 : 1,
        message: `CLI deps scan em ${dirInput}: Grade ${report.securityGrade} (${report.summary.totalIssues} achados, ${report.summary.suppressedCount ?? 0} suprimidos via VEX)`,
        actor: { app_name: "chimeraguard-cli", process: { name: "node", pid: process.pid } },
        resources: [{ name: dirInput, type: "Directory" }],
        metadata: { command: "deps", grade: report.securityGrade, riskScore: report.riskScore }
      },
      { productVersion: CLI_VERSION }
    );
  } catch {
  }
  const sbomArg = args.find((a) => a === "--sbom" || a.startsWith("--sbom="));
  if (sbomArg) {
    const sbomPath = sbomArg.includes("=") ? sbomArg.split("=").slice(1).join("=") : "bom.cdx.json";
    const bom = generateCycloneDxSbom(dirInput, {
      includeDev,
      toolVersion: CLI_VERSION,
      auditReport: report
    });
    fs19.writeFileSync(path21.resolve(process.cwd(), sbomPath), JSON.stringify(bom, null, 2), "utf-8");
    if (!isJson && !isSarif) {
      console.log(`${ANSI.green}\u{1F4C4} SBOM CycloneDX v1.5 salvo em:${ANSI.reset} ${sbomPath}
`);
    }
  }
  if (isSarif) {
    const sarifDoc = convertDependencyReportToSarif(report, CLI_VERSION);
    const serialized = JSON.stringify(sarifDoc, null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio SARIF v2.1.0 gerado em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  if (outputPath) {
    fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), JSON.stringify(report, null, 2), "utf-8");
    console.log(`${ANSI.green}\u{1F4C1} C\xF3pia do relat\xF3rio salva em:${ANSI.reset} ${outputPath}
`);
  }
  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1F4E6} AUDITORIA DE DEPEND\xCANCIAS & SUPPLY CHAIN (OSV.DEV + CISA KEV)${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Ecossistemas:        ${report.ecosystemsDetected.join(", ") || "Nenhum detectado"}`);
  console.log(`\u2022 Lockfiles:           ${report.lockfilesAnalyzed.join(", ") || "Nenhum (fallback manifest)"}`);
  console.log(`\u2022 Pacotes Analisados:  ${report.totalPackagesScanned} (${report.directDependenciesCount} diretos)`);
  console.log(`\u2022 Base de Amea\xE7as:     ${report.threatDbInfo.source} (KEV: ${report.threatDbInfo.kevCount}${report.threatDbInfo.isStale ? " \u2014 desatualizada" : ""})`);
  console.log(`\u2022 Nota de Seguran\xE7a:   ${statusColor}${ANSI.bold}GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100 - ${report.overallStatus})${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:             ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  if (report.threatDbInfo.source === "BUILTIN" || report.threatDbInfo.isStale) {
    console.log(
      `${ANSI.yellow}\u{1F4A1} Dica: Execute '${ANSI.cyan}npx chimeraguard update-db${ANSI.yellow}' para baixar o cat\xE1logo CISA KEV e tabelas EOL mais recentes.${ANSI.reset}
`
    );
  }
  if (report.vulnerabilities.length > 0) {
    console.log(`${ANSI.red}${ANSI.bold}\u{1F6A8} VULNERABILIDADES EM DEPEND\xCANCIAS (${report.vulnerabilities.length}):${ANSI.reset}`);
    for (const v of report.vulnerabilities) {
      const sevColor = v.severity === "CRITICAL" ? ANSI.red : v.severity === "HIGH" ? ANSI.yellow : ANSI.cyan;
      const malBadge = v.isMalicious ? ` ${ANSI.red}[\u2620\uFE0F MALICIOUS]${ANSI.reset}` : "";
      const kevBadge = v.inCisaKev ? ` ${ANSI.red}[\u{1F6A8} CISA KEV]${ANSI.reset}` : "";
      console.log(`  \u2022 ${sevColor}${ANSI.bold}[${v.severity}] ${v.id}${ANSI.reset}${malBadge}${kevBadge} \u2014 ${v.packageName}@${v.installedVersion} (${v.ecosystem})`);
      console.log(`    Resumo:   ${v.summary}`);
      console.log(`    Corre\xE7\xE3o: ${v.fixedVersion ? `${ANSI.green}Atualizar para >= ${v.fixedVersion}${ANSI.reset}` : "Sem patch oficial listado; avalie substitui\xE7\xE3o ou mitiga\xE7\xE3o"}
`);
    }
  } else {
    console.log(`${ANSI.green}\u2705 Nenhuma vulnerabilidade conhecida encontrada nas depend\xEAncias analisadas.${ANSI.reset}
`);
  }
  if (report.supplyChainFindings.length > 0) {
    console.log(`${ANSI.yellow}${ANSI.bold}\u{1F6E1}\uFE0F  ALERTAS DE SUPPLY CHAIN LOCAL (${report.supplyChainFindings.length}):${ANSI.reset}`);
    for (const f of report.supplyChainFindings) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      console.log(`  \u2022 ${sevColor}[${f.severity}] ${f.title}${ANSI.reset} (${f.filePath})`);
      console.log(`    Evid\xEAncia:  ${f.evidence}`);
      console.log(`    Remedia\xE7\xE3o: ${f.remediation}
`);
    }
  }
  if (report.warnings.length > 0) {
    console.log(`${ANSI.gray}\u2139\uFE0F  Avisos: ${report.warnings.join(" | ")}${ANSI.reset}
`);
  }
  if (gateFailed) {
    console.log(`${ANSI.red}\u274C [Quality Gate BLOCKED]: Achados acima do limite (--fail-on=${failOn}).${ANSI.reset}
`);
    process.exit(1);
  } else {
    console.log(`${ANSI.green}\u2705 [Quality Gate APPROVED]: Nenhum achado cr\xEDtico/alto acima do limite (${failOn}).${ANSI.reset}
`);
    process.exit(0);
  }
}
function parseFailOnThreshold() {
  const failArg = args.find((a) => a.startsWith("--fail-on="));
  const raw = (failArg ? failArg.split("=")[1] : "HIGH").toUpperCase();
  if (raw === "CRITICAL" || raw === "HIGH" || raw === "MEDIUM" || raw === "LOW") {
    return raw;
  }
  return "HIGH";
}
function meetsSeverityThreshold(severity, threshold) {
  const rank = {
    CRITICAL: 4,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1,
    INFO: 0
  };
  return rank[severity] >= rank[threshold];
}
async function runInfra() {
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "infra" && a !== "iac" && a !== "docker" && a !== "ci"
  );
  const dirInput = positional || process.cwd();
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const failOn = parseFailOnThreshold();
  if (!isJson && !isSarif) {
    printBanner();
    console.log(`\u{1F433} Auditando Infraestrutura, Containers & CI/CD (IaC) em ${ANSI.bold}${dirInput}${ANSI.reset}...
`);
  }
  const report = auditProjectInfra(dirInput);
  const gateFailed = report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));
  if (isSarif) {
    const serialized = JSON.stringify(convertInfraReportToSarif(report, CLI_VERSION), null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio SARIF v2.1.0 gerado em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1F433} AUDITORIA DE INFRAESTRUTURA, CONTAINERS & CI/CD (IaC)${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Arquivos IaC Escaneados: ${report.filesScanned}`);
  console.log(`\u2022 Categorias Detectadas:   ${report.categoriesDetected.join(", ") || "Nenhuma"}`);
  console.log(`\u2022 Nota de Seguran\xE7a:       ${statusColor}${ANSI.bold}GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100 - ${report.overallStatus})${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:                 ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  if (report.findings.length > 0) {
    for (const f of report.findings) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      console.log(`  \u2022 ${sevColor}[${f.severity}] ${f.id}${ANSI.reset} \u2014 ${f.title}`);
      console.log(`    Arquivo:    ${ANSI.cyan}${f.filePath}:${f.lineNumber}${ANSI.reset} (${f.cwe})`);
      console.log(`    Evid\xEAncia:  ${ANSI.gray}${f.evidence}${ANSI.reset}`);
      console.log(`    Remedia\xE7\xE3o: ${f.remediation}
`);
    }
  } else {
    console.log(`${ANSI.green}\u2705 Nenhuma falha de configura\xE7\xE3o IaC/Container/CI detectada!${ANSI.reset}
`);
  }
  process.exit(gateFailed ? 1 : 0);
}
async function runCodePolyglot() {
  const positional = args.find((a) => !a.startsWith("-") && a !== "code" && a !== "polyglot");
  const dirInput = positional || process.cwd();
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const includeTests = args.includes("--include-tests");
  const failOn = parseFailOnThreshold();
  if (!isJson) {
    printBanner();
    console.log(`\u{1F9EC} Auditando C\xF3digo-Fonte Poliglota (SAST) em ${ANSI.bold}${dirInput}${ANSI.reset}...
`);
  }
  const report = runPolyglotAudit(dirInput, { excludeTests: !includeTests });
  const gateFailed = report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(gateFailed ? 1 : 0);
  }
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1F9EC} AUDITORIA SAST POLIGLOTA${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Linguagens:          ${report.techStack.languages.join(", ") || "Nenhuma"}`);
  console.log(`\u2022 Frameworks:          ${report.techStack.frameworks.join(", ") || "Nenhum"}`);
  console.log(`\u2022 Arquivos Analisados: ${report.filesScanned}`);
  console.log(`\u2022 Achados:             ${report.findings.length}`);
  console.log(`======================================================================
`);
  for (const f of report.findings) {
    const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
    console.log(`  \u2022 ${sevColor}[${f.severity}] ${f.ruleId}${ANSI.reset} \u2014 ${f.ruleName}`);
    console.log(`    Arquivo:    ${ANSI.cyan}${f.file}:${f.line}${ANSI.reset} (${f.cwe})`);
    console.log(`    Remedia\xE7\xE3o: ${f.remediation}
`);
  }
  if (report.findings.length === 0) {
    console.log(`${ANSI.green}\u2705 Nenhuma vulnerabilidade SAST poliglota detectada!${ANSI.reset}
`);
  }
  process.exit(gateFailed ? 1 : 0);
}
async function runDbAudit() {
  const positional = args.find((a) => !a.startsWith("-") && a !== "db" && a !== "sql" && a !== "rls");
  const dirInput = positional || process.cwd();
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const includeTests = args.includes("--include-tests");
  const failOn = parseFailOnThreshold();
  if (!isJson) {
    printBanner();
    console.log(`\u{1F5C4}\uFE0F  Auditando Banco de Dados, Migra\xE7\xF5es SQL & RLS em ${ANSI.bold}${dirInput}${ANSI.reset}...
`);
  }
  const report = auditDatabaseSecurity(dirInput, { excludeTests: !includeTests });
  const gateFailed = report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));
  if (isJson) {
    console.log(JSON.stringify(report, null, 2));
    process.exit(gateFailed ? 1 : 0);
  }
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1F5C4}\uFE0F  AUDITORIA DE BANCO DE DADOS & ROW LEVEL SECURITY (RLS)${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Arquivos SQL:  ${report.sqlFilesScanned}`);
  console.log(`\u2022 Arquivos ORM:  ${report.ormFilesScanned}`);
  console.log(`\u2022 Status:        ${report.status === "PASSED" ? ANSI.green + "PASSED" : ANSI.red + "FAILED"}${ANSI.reset}`);
  console.log(`\u2022 Dura\xE7\xE3o:       ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  for (const f of report.findings) {
    const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
    console.log(`  \u2022 ${sevColor}[${f.severity}] ${f.id}${ANSI.reset} \u2014 ${f.title}`);
    console.log(`    Arquivo:    ${ANSI.cyan}${f.filePath}:${f.lineNumber}${ANSI.reset} (${f.cwe})`);
    console.log(`    Remedia\xE7\xE3o: ${f.remediation}
`);
  }
  if (report.findings.length === 0) {
    console.log(`${ANSI.green}\u2705 Nenhuma falha de RLS ou SQL inseguro detectada!${ANSI.reset}
`);
  }
  process.exit(gateFailed ? 1 : 0);
}
async function runSquad() {
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "squad" && a !== "full" && a !== "full-audit" && a !== "all"
  );
  const dirInput = positional || process.cwd();
  const urlArg = args.find((a) => a.startsWith("--url="));
  const targetUrl = urlArg ? urlArg.split("=").slice(1).join("=") : void 0;
  const agentsArg = args.find((a) => a.startsWith("--agents="));
  const selectedAgents = agentsArg ? agentsArg.split("=")[1].split(",").map((s) => s.trim().toLowerCase()).filter(Boolean) : void 0;
  const offline = args.includes("--offline");
  const includeDev = !args.includes("--no-dev");
  const includeTests = args.includes("--include-tests");
  const changedOnly = args.includes("--changed-only");
  const baseArg = args.find((a) => a.startsWith("--base="));
  const baseRef = baseArg ? baseArg.split("=").slice(1).join("=") : void 0;
  const vexArg = args.find((a) => a.startsWith("--vex="));
  const vexPath = vexArg ? vexArg.split("=").slice(1).join("=") : void 0;
  const withAdapters = args.includes("--with-adapters");
  const adapterToolsArg = args.find((a) => a.startsWith("--adapter-tools="));
  const adapterTools = adapterToolsArg ? adapterToolsArg.split("=")[1].split(",").map((s) => s.trim().toLowerCase()).filter(Boolean) : void 0;
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const failOn = parseFailOnThreshold();
  const config = loadObsidianConfig();
  if (targetUrl) {
    const scope = validateTargetScope(targetUrl, config);
    if (!scope.allowed) {
      if (isJson) {
        console.log(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }, null, 2));
      } else {
        printBanner();
        console.error(`${ANSI.red}\u{1F6AB} [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
        console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}
`);
      }
      process.exit(1);
    }
  }
  if (!isJson && !isSarif) {
    printBanner();
    console.log(
      `\u{1F6E1}\uFE0F  Executando Esquadr\xE3o Multi-Agente Unificado em ${ANSI.bold}${dirInput}${ANSI.reset}${targetUrl ? ` + ${ANSI.cyan}${targetUrl}${ANSI.reset}` : ""}...
`
    );
  }
  const report = await runUnifiedSquadAudit({
    targetDir: dirInput,
    targetUrl,
    agents: selectedAgents,
    offline,
    includeDev,
    includeTests,
    config,
    withAdapters,
    adapterTools,
    changedOnly,
    baseRef,
    vexPath
  });
  const gateFailed = report.correlatedRisks.length > 0 || report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));
  try {
    appendOcsfAuditEvent(
      {
        activity_id: 1,
        activity_name: "Scan",
        class_uid: 6007,
        class_name: "Scan Activity",
        severity_id: report.summary.critical > 0 ? 5 : report.summary.high > 0 ? 4 : report.summary.medium > 0 ? 3 : 1,
        status_id: gateFailed ? 2 : 1,
        message: `CLI squad scan em ${dirInput}: Grade ${report.securityGrade} (${report.summary.totalFindings} achados)`,
        actor: { app_name: "chimeraguard-cli", process: { name: "node", pid: process.pid } },
        resources: [{ name: dirInput, type: "Directory" }],
        metadata: {
          command: "squad",
          grade: report.securityGrade,
          riskScore: report.riskScore,
          changedOnly
        }
      },
      { productVersion: CLI_VERSION }
    );
  } catch {
  }
  if (isSarif) {
    const serialized = JSON.stringify(convertSquadReportToSarif(report, CLI_VERSION), null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio SARIF v2.1.0 gerado em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  if (outputPath) {
    fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), JSON.stringify(report, null, 2), "utf-8");
  }
  const statusColor = report.overallStatus === "SECURE" ? ANSI.green : report.overallStatus === "WARNING" ? ANSI.yellow : ANSI.red;
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1F6E1}\uFE0F  CHIMERAGUARD SQUAD // AUDITORIA MULTI-AGENTE UNIFICADA${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Stack Local:    ${report.techStack.languages.join(", ") || "N/A"}`);
  if (report.incremental?.enabled) {
    console.log(
      `\u2022 Incremental:    ${report.incremental.changedFilesCount} arquivo(s) alterado(s) (${report.incremental.filteredOutCount} achado(s) fora do diff ocultados)`
    );
  }
  console.log(`\u2022 Nota Global:    ${statusColor}${ANSI.bold}GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100 - ${report.overallStatus})${ANSI.reset}`);
  console.log(`\u2022 Achados:        ${report.summary.critical} CRITICAL | ${report.summary.high} HIGH | ${report.summary.medium} MEDIUM | ${report.summary.low} LOW`);
  console.log(`\u2022 Dura\xE7\xE3o Total:  ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  console.log(`\u{1F916} RESUMO DOS AGENTES:`);
  for (const agent of report.agents) {
    const badge = agent.status === "PASSED" ? `${ANSI.green}[PASSED]${ANSI.reset}` : agent.status === "WARNING" ? `${ANSI.yellow}[WARN]${ANSI.reset}` : agent.status === "SKIPPED" ? `${ANSI.gray}[SKIP]${ANSI.reset}` : `${ANSI.red}[${agent.status}]${ANSI.reset}`;
    console.log(`  ${badge} ${ANSI.bold}${agent.name}${ANSI.reset} \u2014 ${agent.findingsCount} achado(s) (${agent.durationMs}ms) | ${agent.summary}`);
  }
  if (report.externalAdapters && report.externalAdapters.length > 0) {
    console.log(`
\u{1F50C} ADAPTADORES EXTERNOS H\xCDBRIDOS:`);
    for (const ad of report.externalAdapters) {
      const badge = ad.status === "PASSED" ? `${ANSI.green}[PASSED]${ANSI.reset}` : ad.status === "NOT_INSTALLED" || ad.status === "SKIPPED" ? `${ANSI.gray}[${ad.status}]${ANSI.reset}` : ad.status === "WARNING" ? `${ANSI.yellow}[WARN]${ANSI.reset}` : `${ANSI.red}[${ad.status}]${ANSI.reset}`;
      console.log(`  ${badge} ${ANSI.bold}${ad.tool}${ANSI.reset}${ad.version ? ` v${ad.version}` : ""} \u2014 ${ad.summary}`);
    }
  }
  if (report.correlatedRisks.length > 0) {
    console.log(`
${ANSI.red}${ANSI.bold}\u{1F578}\uFE0F  CADEIAS DE ATAQUE CORRELACIONADAS (${report.correlatedRisks.length}):${ANSI.reset}`);
    for (const chain of report.correlatedRisks) {
      console.log(`  \u2022 ${ANSI.red}[${chain.severity}] ${chain.title}${ANSI.reset}`);
      console.log(`    Agentes: ${chain.involvedAgents.join(" + ")}`);
      console.log(`    Impacto: ${chain.explanation}`);
      console.log(`    A\xE7\xE3o:    ${chain.remediation}
`);
    }
  }
  const actionable = report.findings.filter((f) => f.severity !== "INFO");
  if (actionable.length > 0) {
    console.log(`
\u26A0\uFE0F  PRINCIPAIS ACHADOS (${actionable.length}):`);
    for (const f of actionable.slice(0, 25)) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      const loc = f.lineNumber ? `${f.fileOrTarget}:${f.lineNumber}` : f.fileOrTarget;
      console.log(`  \u2022 ${sevColor}[${f.severity}] [${f.agent.toUpperCase()}]${ANSI.reset} ${f.title}`);
      console.log(`    Local: ${ANSI.cyan}${loc}${ANSI.reset} | Corre\xE7\xE3o: ${f.remediation}`);
    }
    if (actionable.length > 25) {
      console.log(`
  ${ANSI.gray}... e mais ${actionable.length - 25} achado(s). Use --json ou --sarif para ver todos.${ANSI.reset}`);
    }
  } else {
    console.log(`
${ANSI.green}\u2705 Nenhum achado acion\xE1vel detectado em nenhuma camada!${ANSI.reset}`);
  }
  console.log("");
  if (gateFailed) {
    console.log(`${ANSI.red}\u274C [Squad Quality Gate BLOCKED]: Achados acima do limite (--fail-on=${failOn}).${ANSI.reset}
`);
    process.exit(1);
  } else {
    console.log(`${ANSI.green}\u2705 [Squad Quality Gate APPROVED]: Sistema aprovado dentro do limite (--fail-on=${failOn}).${ANSI.reset}
`);
    process.exit(0);
  }
}
async function runSbom() {
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "sbom" && a !== "cyclonedx"
  );
  const dirInput = positional || process.cwd();
  const includeDev = !args.includes("--no-dev");
  const withVulns = args.includes("--with-vulns");
  const offline = args.includes("--offline");
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  let auditReport;
  if (withVulns) {
    auditReport = await auditProjectDependencies(dirInput, { offline, includeDev });
  }
  const bom = generateCycloneDxSbom(dirInput, {
    includeDev,
    toolVersion: CLI_VERSION,
    auditReport
  });
  const serialized = JSON.stringify(bom, null, 2);
  if (outputPath) {
    fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
    printBanner();
    console.log(`${ANSI.green}\u2705 SBOM CycloneDX v1.5 gerado com sucesso!${ANSI.reset}`);
    console.log(`\u2022 Arquivo:     ${ANSI.cyan}${outputPath}${ANSI.reset}`);
    console.log(`\u2022 Componentes: ${bom.components.length}`);
    console.log(`\u2022 Vulnerabilidades VEX: ${bom.vulnerabilities?.length || 0}
`);
  } else {
    console.log(serialized);
  }
  process.exit(0);
}
async function runAdapters() {
  const listOnly = args.includes("--list");
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "adapters" && a !== "tools" && a !== "external" && a !== "hybrid"
  );
  const dirInput = positional || process.cwd();
  const toolsArg = args.find((a) => a.startsWith("--tools="));
  const selectedTools = toolsArg ? toolsArg.split("=")[1].split(",").map((s) => s.trim().toLowerCase()).filter(Boolean) : void 0;
  const urlArg = args.find((a) => a.startsWith("--url="));
  const targetUrl = urlArg ? urlArg.split("=").slice(1).join("=") : void 0;
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const failOn = parseFailOnThreshold();
  const config = loadObsidianConfig();
  if (listOnly) {
    const statuses = await detectInstalledExternalTools({ cwd: dirInput });
    if (isJson) {
      console.log(JSON.stringify(statuses, null, 2));
      process.exit(0);
    }
    printBanner();
    console.log(`\u{1F50C} ADAPTADORES EXTERNOS SUPORTADOS:
`);
    for (const s of statuses) {
      const badge = s.available ? `${ANSI.green}[INSTALADO v${s.version || "?"}]${ANSI.reset}` : `${ANSI.gray}[N\xC3O INSTALADO]${ANSI.reset}`;
      console.log(`  \u2022 ${ANSI.bold}${s.tool}${ANSI.reset} ${badge} \u2014 ${s.description}`);
      if (!s.available) console.log(`    Instalar: ${ANSI.cyan}${s.installHint}${ANSI.reset}`);
    }
    console.log("");
    process.exit(0);
  }
  if (targetUrl) {
    const scope = validateTargetScope(targetUrl, config);
    if (!scope.allowed) {
      if (isJson) {
        console.log(JSON.stringify({ error: scope.reason, errorCode: scope.errorCode }, null, 2));
      } else {
        printBanner();
        console.error(`${ANSI.red}\u{1F6AB} [SCOPE GUARD]: Auditoria bloqueada!${ANSI.reset}`);
        console.error(`${ANSI.yellow}Motivo: ${scope.reason}${ANSI.reset}
`);
      }
      process.exit(1);
    }
  }
  if (!isJson && !isSarif) {
    printBanner();
    console.log(`\u{1F50C} Executando adaptadores externos h\xEDbridos em ${ANSI.bold}${dirInput}${ANSI.reset}...
`);
  }
  const report = await runExternalAdapters({
    targetDir: dirInput,
    targetUrl,
    tools: selectedTools,
    config
  });
  const gateFailed = report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));
  if (isSarif) {
    const serialized = JSON.stringify(convertAdaptersReportToSarif(report, CLI_VERSION), null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio SARIF v2.1.0 salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  for (const s of report.summaries) {
    const badge = s.status === "PASSED" ? `${ANSI.green}[PASSED]${ANSI.reset}` : s.status === "NOT_INSTALLED" || s.status === "SKIPPED" ? `${ANSI.gray}[${s.status}]${ANSI.reset}` : s.status === "WARNING" ? `${ANSI.yellow}[WARN]${ANSI.reset}` : `${ANSI.red}[${s.status}]${ANSI.reset}`;
    console.log(`  ${badge} ${ANSI.bold}${s.tool}${ANSI.reset}${s.version ? ` v${s.version}` : ""} (${s.durationMs}ms) \u2014 ${s.summary}`);
  }
  if (report.findings.length > 0) {
    console.log(`
\u26A0\uFE0F  ACHADOS NORMALIZADOS (${report.findings.length}):`);
    for (const f of report.findings.slice(0, 25)) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      console.log(`  \u2022 ${sevColor}[${f.severity}] [${f.category}]${ANSI.reset} ${f.title} (${f.fileOrTarget})`);
    }
  } else {
    console.log(`
${ANSI.green}\u2705 Nenhum achado reportado pelos adaptadores dispon\xEDveis.${ANSI.reset}`);
  }
  console.log("");
  process.exit(gateFailed ? 1 : 0);
}
async function runTrust() {
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "trust" && a !== "quarantine" && a !== "inspect-repo" && a !== "trust-check"
  );
  const dirInput = positional || process.cwd();
  const includeTests = args.includes("--include-tests");
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const isSarif = args.includes("--sarif") || args.some((a) => a.startsWith("--format=sarif"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const failOn = parseFailOnThreshold();
  if (!isJson && !isSarif) {
    printBanner();
    console.log(
      `\u{1F512} Executando Auditoria de Quarentena (IDE, IA, MCP, Unicode & Scripts) em ${ANSI.bold}${dirInput}${ANSI.reset}...
`
    );
  }
  const report = auditRepoTrust(dirInput, { excludeTests: !includeTests });
  const gateFailed = report.verdict === "DO_NOT_TRUST" || report.findings.some((f) => meetsSeverityThreshold(f.severity, failOn));
  if (isSarif) {
    const serialized = JSON.stringify(convertRepoTrustReportToSarif(report, CLI_VERSION), null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio SARIF v2.1.0 gerado em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  if (isJson) {
    const serialized = JSON.stringify(report, null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Relat\xF3rio JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(gateFailed ? 1 : 0);
  }
  const verdictBadge = report.verdict === "SAFE_TO_OPEN" ? `${ANSI.green}${ANSI.bold}\u2705 SAFE_TO_OPEN${ANSI.reset}` : report.verdict === "REVIEW_REQUIRED" ? `${ANSI.yellow}${ANSI.bold}\u26A0\uFE0F  REVIEW_REQUIRED${ANSI.reset}` : `${ANSI.red}${ANSI.bold}\u{1F6AB} DO_NOT_TRUST${ANSI.reset}`;
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1F512} AUDITORIA DE QUARENTENA & CONFIAN\xC7A DO REPOSIT\xD3RIO${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Arquivos Inspecionados: ${report.filesInspected}`);
  console.log(`\u2022 Veredito:               ${verdictBadge}`);
  console.log(`\u2022 Nota de Confian\xE7a:      GRADE ${report.securityGrade} (Risco: ${report.riskScore}/100)`);
  console.log(`\u2022 Dura\xE7\xE3o:                ${report.durationMs}ms`);
  console.log(`======================================================================
`);
  if (report.findings.length > 0) {
    for (const f of report.findings) {
      const sevColor = f.severity === "CRITICAL" || f.severity === "HIGH" ? ANSI.red : ANSI.yellow;
      console.log(`  \u2022 ${sevColor}[${f.severity}] [${f.category}] ${f.id}${ANSI.reset} \u2014 ${f.title}`);
      console.log(`    Arquivo:    ${ANSI.cyan}${f.filePath}:${f.lineNumber}${ANSI.reset} (${f.cwe})`);
      console.log(`    Evid\xEAncia:  ${ANSI.gray}${f.evidence}${ANSI.reset}`);
      console.log(`    Remedia\xE7\xE3o: ${f.remediation}
`);
    }
  } else {
    console.log(`${ANSI.green}\u2705 Nenhuma armadilha de IDE, Prompt Injection, MCP suspeito, Unicode Trojan ou script malicioso detectado!${ANSI.reset}
`);
  }
  process.exit(gateFailed ? 1 : 0);
}
async function runFeed() {
  const forceSync = args.includes("--sync") || args.includes("--refresh");
  const offline = args.includes("--offline");
  const validatedOnly = args.includes("--validated");
  const exploitedOnly = args.includes("--exploited") || args.includes("--kev");
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const outputArg = args.find((a) => a.startsWith("--output=") || a.startsWith("-o="));
  const outputPath = outputArg ? outputArg.split("=").slice(1).join("=") : null;
  const daysArg = args.find((a) => a.startsWith("--days="));
  const sinceDays = daysArg ? parseInt(daysArg.split("=")[1], 10) || void 0 : void 0;
  const limitArg = args.find((a) => a.startsWith("--limit="));
  const limit = limitArg ? parseInt(limitArg.split("=")[1], 10) || 15 : 15;
  const minSevArg = args.find((a) => a.startsWith("--min-severity="));
  const rawMinSev = (minSevArg ? minSevArg.split("=")[1] : "").toUpperCase();
  const minSeverity = rawMinSev === "CRITICAL" || rawMinSev === "HIGH" || rawMinSev === "MEDIUM" || rawMinSev === "LOW" ? rawMinSev : void 0;
  const sourcesArg = args.find((a) => a.startsWith("--sources="));
  const sources = sourcesArg ? sourcesArg.split("=")[1].split(",").map((s) => s.trim().toLowerCase()).filter(Boolean) : void 0;
  const tierArg = args.find((a) => a.startsWith("--tier="));
  const rawTier = (tierArg ? tierArg.split("=")[1] : "").toUpperCase();
  const trustTier = rawTier === "TIER1_OFFICIAL" || rawTier === "TIER2_VENDOR" || rawTier === "TIER3_COMMUNITY" ? rawTier : void 0;
  const ecoArg = args.find((a) => a.startsWith("--ecosystem="));
  const ecosystem = ecoArg ? ecoArg.split("=").slice(1).join("=") : void 0;
  const queryArg = args.find((a) => a.startsWith("--query="));
  const query = queryArg ? queryArg.split("=").slice(1).join("=") : void 0;
  const sortArg = args.find((a) => a.startsWith("--sort="));
  const rawSort = (sortArg ? sortArg.split("=")[1] : "newest").toLowerCase();
  const sortBy = rawSort === "severity" || rawSort === "exploited" ? rawSort : "newest";
  if (!isJson) {
    printBanner();
    console.log(`\u{1F4F0} Consultando Feed de Vulnerabilidades & Advisories Recentes...
`);
  }
  let loaded = loadThreatFeed();
  let syncWarnings = [];
  if ((forceSync || loaded.isStale) && !offline) {
    const syncRes = await syncThreatFeed({ sources });
    syncWarnings = syncRes.warnings;
    if (syncRes.success) {
      loaded = loadThreatFeed();
    }
  }
  const items = filterThreatFeed(loaded.cache.items, {
    sinceDays,
    validatedOnly,
    exploitedOnly,
    minSeverity,
    sources,
    trustTier,
    ecosystem,
    query,
    sortBy,
    limit
  });
  const payload = {
    source: loaded.source,
    updatedAt: loaded.cache.updatedAt,
    feedPath: loaded.feedPath,
    sourcesHealth: loaded.cache.sourcesHealth,
    warnings: syncWarnings,
    totalInCache: loaded.cache.items.length,
    returnedCount: items.length,
    items
  };
  if (isJson) {
    const serialized = JSON.stringify(payload, null, 2);
    if (outputPath) {
      fs19.writeFileSync(path21.resolve(process.cwd(), outputPath), serialized, "utf-8");
      console.log(`${ANSI.green}\u2705 Feed JSON salvo em:${ANSI.reset} ${outputPath}`);
    } else {
      console.log(serialized);
    }
    process.exit(0);
  }
  const okSources = loaded.cache.sourcesHealth.filter((s) => s.ok).length;
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1F4F0} FEED DE VULNERABILIDADES RECENTES & STATUS DE VALIDA\xC7\xC3O${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Origem do Cache:     ${loaded.source} (atualizado em ${loaded.cache.updatedAt})`);
  console.log(`\u2022 Sa\xFAde das Fontes:    ${okSources}/${loaded.cache.sourcesHealth.length} fontes ativas`);
  console.log(`\u2022 Exibindo:            ${items.length} de ${loaded.cache.items.length} alertas`);
  console.log(`======================================================================
`);
  if (loaded.cache.sourcesHealth.length > 0) {
    console.log(`\u{1F4E1} FONTES MONITORADAS:`);
    for (const sh of loaded.cache.sourcesHealth) {
      const icon = sh.ok ? `${ANSI.green}[OK]${ANSI.reset}` : `${ANSI.yellow}[ERR]${ANSI.reset}`;
      console.log(`  ${icon} ${sh.name} (${sh.trustTier}) \u2014 ${sh.itemsFetched} itens (${sh.validatedCount} validados)`);
    }
    console.log("");
  }
  if (items.length === 0) {
    console.log(`${ANSI.yellow}Nenhum item corresponde aos filtros informados.${ANSI.reset}
`);
  } else {
    for (const item of items) {
      const sevColor = item.severity === "CRITICAL" ? ANSI.red : item.severity === "HIGH" ? ANSI.yellow : ANSI.cyan;
      const valBadge = item.validationStatus === "EXPLOITED_IN_WILD" ? `${ANSI.red}[\u{1F6A8} EXPLORADA / KEV]${ANSI.reset}` : item.validationStatus === "VALIDATED" ? `${ANSI.green}[\u2705 VALIDADA]${ANSI.reset}` : item.validationStatus === "REVIEWED" ? `${ANSI.green}[\u{1F50E} REVISADA]${ANSI.reset}` : `${ANSI.gray}[\u23F3 N\xC3O VALIDADA]${ANSI.reset}`;
      const dateShort = item.publishedAt.slice(0, 10);
      const ecoInfo = item.ecosystems.length > 0 ? ` | Eco: ${item.ecosystems.join(",")}` : "";
      console.log(`  \u2022 ${sevColor}[${item.severity}]${ANSI.reset} ${ANSI.bold}${item.id}${ANSI.reset} ${valBadge} (${dateShort})`);
      console.log(`    ${item.title}`);
      console.log(`    Fonte: ${item.sourceName}${ecoInfo}`);
      if (item.url) console.log(`    Link:  ${ANSI.cyan}${item.url}${ANSI.reset}`);
      console.log("");
    }
  }
  if (syncWarnings.length > 0) {
    console.log(`${ANSI.gray}\u2139\uFE0F  Avisos de sincroniza\xE7\xE3o: ${syncWarnings.join(" | ")}${ANSI.reset}
`);
  }
  process.exit(0);
}
function runMcpLock() {
  const positional = args.find(
    (a) => !a.startsWith("-") && a !== "mcp-lock" && a !== "lock-mcp"
  );
  const dirInput = positional || process.cwd();
  const isWrite = args.includes("--write") || args.includes("--generate");
  const isVerify = args.includes("--verify") || !isWrite;
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  if (isWrite) {
    const { lockfilePath, lockfile } = generateMcpLockfile(dirInput, { write: true });
    if (isJson) {
      console.log(JSON.stringify({ action: "write", lockfilePath, lockfile }, null, 2));
    } else {
      printBanner();
      console.log(`${ANSI.green}\u2705 Lockfile MCP gerado com sucesso!${ANSI.reset}`);
      console.log(`\u2022 Arquivo:            ${ANSI.cyan}${lockfilePath}${ANSI.reset}`);
      console.log(`\u2022 Servidores Fixados: ${lockfile.servers.length}
`);
    }
    process.exit(0);
  }
  if (isVerify) {
    const res = verifyMcpLockfile(dirInput);
    if (isJson) {
      console.log(JSON.stringify(res, null, 2));
      process.exit(res.exists && res.valid ? 0 : 1);
    }
    printBanner();
    console.log(`======================================================================`);
    console.log(`${ANSI.bold}\u{1F512} CHIMERAGUARD MCP LOCK // VERIFICA\xC7\xC3O ANTI-RUG-PULL${ANSI.reset}`);
    console.log(`======================================================================`);
    console.log(`\u2022 Lockfile:           ${ANSI.cyan}${res.lockfilePath}${ANSI.reset}`);
    console.log(`\u2022 Fixados:            ${res.pinnedCount} | Descobertos: ${res.discoveredCount}`);
    console.log(
      `\u2022 Integridade:        ${!res.exists ? `${ANSI.yellow}AUSENTE (execute --write)${ANSI.reset}` : res.valid ? `${ANSI.green}\xCDNTEGRO${ANSI.reset}` : `${ANSI.red}DRIFT DETECTADO (${res.drifts.length})${ANSI.reset}`}`
    );
    console.log(`======================================================================
`);
    for (const d of res.drifts) {
      console.log(`  \u2022 ${ANSI.red}[${d.status}] ${d.serverName}${ANSI.reset} (${d.sourceFile})`);
      console.log(`    ${d.details}
`);
    }
    process.exit(res.exists && res.valid ? 0 : 1);
  }
}
function runLogs() {
  const verifyOnly = args.includes("--verify");
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const limitArg = args.find((a) => a.startsWith("--limit="));
  const limit = limitArg ? Math.max(1, Number(limitArg.split("=")[1]) || 20) : 20;
  const verification = verifyAuditLogChain();
  const events = readOcsfAuditEvents({ limit });
  if (isJson) {
    console.log(JSON.stringify({ verification, events }, null, 2));
    process.exit(verification.valid ? 0 : 1);
  }
  printBanner();
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1F4DC} CHIMERAGUARD AUDIT LOGS // OCSF + HASH CHAINING SHA-256${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Arquivo:       ${ANSI.cyan}${verification.logPath}${ANSI.reset}`);
  console.log(`\u2022 Total Entradas:${verification.totalEntries}`);
  console.log(
    `\u2022 Cadeia SHA-256:${verification.valid ? `${ANSI.green} \xCDNTEGRA (${verification.lastHash.slice(0, 16)}...)${ANSI.reset}` : `${ANSI.red} QUEBRADA na linha ${verification.brokenAtLine}: ${verification.reason}${ANSI.reset}`}`
  );
  console.log(`======================================================================
`);
  if (!verifyOnly) {
    if (events.length === 0) {
      console.log(`${ANSI.gray}Nenhum evento OCSF registrado at\xE9 o momento.${ANSI.reset}
`);
    } else {
      for (const ev of events) {
        const sevColor = ev.severity_id >= 4 ? ANSI.red : ev.severity_id === 3 ? ANSI.yellow : ANSI.green;
        console.log(
          `  \u2022 ${sevColor}[${ev.severity || "Info"}]${ANSI.reset} ${ANSI.bold}${ev.class_name} (${ev.class_uid})${ANSI.reset} \u2014 ${ev.time_dt}`
        );
        console.log(`    ${ev.message}`);
        console.log(`    Hash: ${ANSI.gray}${ev.entry_hash.slice(0, 16)}... (prev: ${ev.prev_hash.slice(0, 12)}...)${ANSI.reset}
`);
      }
    }
  }
  process.exit(verification.valid ? 0 : 1);
}
async function runDoctor() {
  const isJson = args.includes("--json") || args.some((a) => a.startsWith("--format=json"));
  const platformInfo = detectPlatformInfo();
  const gitRes = resolveExecutable("git");
  const tools = await detectInstalledExternalTools({ cwd: process.cwd() });
  const mcpClients = getMcpClientConfigPaths();
  const payload = {
    cliVersion: CLI_VERSION,
    platform: platformInfo,
    git: gitRes,
    externalTools: tools,
    mcpClientConfigs: mcpClients
  };
  if (isJson) {
    console.log(JSON.stringify(payload, null, 2));
    process.exit(0);
  }
  printBanner();
  console.log(`======================================================================`);
  console.log(`${ANSI.bold}\u{1FA7A} CHIMERAGUARD DOCTOR // DIAGN\xD3STICO MULTI-PLATAFORMA${ANSI.reset}`);
  console.log(`======================================================================`);
  console.log(`\u2022 Sistema:        ${ANSI.bold}${platformInfo.os}${ANSI.reset} (${platformInfo.platform} / ${platformInfo.arch})`);
  console.log(`\u2022 Node.js:        ${platformInfo.nodeVersion} | Release OS: ${platformInfo.release}`);
  console.log(`\u2022 Ambiente:       WSL=${platformInfo.isWSL ? "Sim" : "N\xE3o"} | Container=${platformInfo.isContainer ? "Sim" : "N\xE3o"} | CI=${platformInfo.isCI ? "Sim" : "N\xE3o"}`);
  console.log(`\u2022 Cores ANSI:     ${platformInfo.supportsColor ? "Ativadas" : "Desativadas (NO_COLOR / non-TTY)"}`);
  console.log(`\u2022 Dados Locais:   ${ANSI.cyan}${platformInfo.globalDataDir}${ANSI.reset}`);
  console.log(`\u2022 Git Bin\xE1rio:    ${gitRes.found ? `${ANSI.green}${gitRes.resolvedPath}${ANSI.reset}` : `${ANSI.yellow}N\xE3o encontrado no PATH${ANSI.reset}`}`);
  console.log(`======================================================================
`);
  console.log(`\u{1F50C} FERRAMENTAS EXTERNAS OPCIONAIS:`);
  for (const t of tools) {
    const badge = t.available ? `${ANSI.green}[OK]${ANSI.reset}` : `${ANSI.gray}[OFF]${ANSI.reset}`;
    const detail = t.available ? `v${t.version || "?"}` : `Instalar (${platformInfo.os}): ${ANSI.cyan}${t.installHint}${ANSI.reset}`;
    console.log(`  ${badge} ${ANSI.bold}${t.tool}${ANSI.reset} \u2014 ${detail}`);
  }
  console.log(`
\u{1F916} CAMINHOS PADR\xC3O DE CONFIGURA\xC7\xC3O MCP (${platformInfo.os.toUpperCase()}):`);
  console.log(`  \u2022 Claude Desktop: ${ANSI.cyan}${mcpClients.claudeDesktop}${ANSI.reset}`);
  console.log(`  \u2022 Cursor:         ${ANSI.cyan}${mcpClients.cursor}${ANSI.reset}`);
  console.log(`  \u2022 VS Code:        ${ANSI.cyan}${mcpClients.vscode}${ANSI.reset}`);
  console.log(`  \u2022 Windsurf:       ${ANSI.cyan}${mcpClients.windsurf}${ANSI.reset}
`);
  process.exit(0);
}
function runInitConfig() {
  printBanner();
  try {
    const configPath = generateDefaultConfigFile();
    console.log(`${ANSI.green}\u2705 Arquivo de configura\xE7\xE3o gerado com sucesso!${ANSI.reset}`);
    console.log(`\u{1F4C1} Local: ${ANSI.bold}${configPath}${ANSI.reset}`);
    console.log(`
Voc\xEA pode configurar seu ${ANSI.cyan}scope.allowlist${ANSI.reset} e prefer\xEAncias de IA no arquivo.
`);
  } catch (err) {
    console.error(`${ANSI.red}\u274C Falha ao gerar arquivo de configura\xE7\xE3o:${ANSI.reset} ${err.message}`);
  }
}
function printHelp() {
  printBanner();
  console.log(`Arsenal de Comandos Dispon\xEDveis:

  ${ANSI.bold}chimeraguard audit <url>${ANSI.reset}           Audita cabe\xE7alhos de borda, cookies, CORS e MITRE attack chain
    Op\xE7\xF5es:
      --min-grade=<A|B|C>         Define a nota m\xEDnima para o Quality Gate de CI/CD (padr\xE3o: B)
      --json                      Retorna o relat\xF3rio completo em formato JSON

  ${ANSI.bold}chimeraguard origin <url>${ANSI.reset}          Ca\xE7a vazamentos de IP real e bypass de Cloudflare/WAF (SPF, MX, Subdom\xEDnios)

  ${ANSI.bold}chimeraguard php <url>${ANSI.reset}             Audita CVEs cr\xEDticas de PHP (CVE-2024-4577, 8926, EOL) e exposi\xE7\xF5es (phpinfo, .env, .git)

  ${ANSI.bold}chimeraguard vulns <url>${ANSI.reset}           Scanner de CVEs de Servidores (Apache, Nginx, OpenSSL, IIS) e Exposi\xE7\xF5es de Borda

  ${ANSI.bold}chimeraguard ssl <url>${ANSI.reset}             Auditoria de certificados SSL/TLS, validade, expira\xE7\xE3o e nota de seguran\xE7a
  
  ${ANSI.bold}chimeraguard tech <url>${ANSI.reset}            Identifica\xE7\xE3o de stack de tecnologias (Wappalyzer: React, Next, Nginx, CDNs)

  ${ANSI.bold}chimeraguard methods <url>${ANSI.reset}         Enumera m\xE9todos HTTP e ca\xE7a verbos perigosos (TRACE/XST, PUT, DELETE)

  ${ANSI.bold}chimeraguard redirects <url>${ANSI.reset}       Detecta falhas de Open Redirect nos par\xE2metros de URL (OWASP CWE-601)

  ${ANSI.bold}chimeraguard waf <url>${ANSI.reset}             Detector de WAF & Firewall de Borda (22+ assinaturas: Cloudflare, AWS, etc)

  ${ANSI.bold}chimeraguard ports <host>${ANSI.reset}          Auditoria de 37 portas TCP cr\xEDticas (Redis, Mongo, MySQL, Postgres, RDP, etc)

  ${ANSI.bold}chimeraguard scan-dir [pasta]${ANSI.reset}      Ca\xE7ador de segredos & SAST local (45+ patterns: AWS, Stripe, Slack, Discord)

  ${ANSI.bold}chimeraguard deps [pasta]${ANSI.reset}          Auditoria de depend\xEAncias (OSV.dev + CISA KEV) & Supply Chain npm
    Op\xE7\xF5es:
      --offline                   Usa apenas cache local sem consultar APIs externas
      --no-dev                    Ignora devDependencies
      --sbom[=arquivo]            Gera SBOM CycloneDX v1.5 (padr\xE3o: bom.cdx.json)
      --fail-on=<critical|high>   Define severidade m\xEDnima para bloquear o Quality Gate (padr\xE3o: high)
      --json / --sarif            Exporta relat\xF3rio em JSON ou OASIS SARIF v2.1.0

  ${ANSI.bold}chimeraguard update-db${ANSI.reset}             Sincroniza a base local de amea\xE7as (CISA KEV + endoflife.date)
    Op\xE7\xF5es:
      --feed-url=<https://...>    URL opcional de feed declarativo de advisories
      --json                      Retorna o resultado da sincroniza\xE7\xE3o em JSON

  ${ANSI.bold}chimeraguard squad [pasta]${ANSI.reset}         Orquestrador Multi-Agente (Secrets, Code, Deps, Infra, DB, DOM, AI, Edge)
    Op\xE7\xF5es:
      --url=<https://...>         Inclui auditoria de borda HTTP (protegida por Scope Guard)
      --agents=<lista>            Filtra agentes (ex: --agents=infra,db,deps)
      --offline / --no-dev        Passa op\xE7\xF5es para o scanner de depend\xEAncias
      --fail-on=<critical|high>   Define severidade m\xEDnima para bloquear o Quality Gate (padr\xE3o: high)
      --json / --sarif            Exporta relat\xF3rio unificado em JSON ou SARIF v2.1.0

  ${ANSI.bold}chimeraguard infra [pasta]${ANSI.reset}         Audita Dockerfile, docker-compose, GitHub Actions, Kubernetes e Terraform

  ${ANSI.bold}chimeraguard code [pasta]${ANSI.reset}          Motor SAST poliglota (Python, PHP, Java, C#, Go, JS/TS, SQL)

  ${ANSI.bold}chimeraguard db [pasta]${ANSI.reset}            Auditor de migra\xE7\xF5es SQL, RLS (Row Level Security) e Prisma unsafe queries

  ${ANSI.bold}chimeraguard sbom [pasta]${ANSI.reset}          Gera invent\xE1rio SBOM padr\xE3o CycloneDX v1.5 (PURL + SHA-512 + VEX)
    Op\xE7\xF5es:
      --no-dev / --with-vulns     Exclui devDependencies / embute vulnerabilidades OSV.dev
      --output=<arquivo>          Salva o CycloneDX JSON em arquivo

  ${ANSI.bold}chimeraguard adapters [pasta]${ANSI.reset}      Orquestra ferramentas externas (semgrep, trivy, gitleaks, nuclei)
    Op\xE7\xF5es:
      --list                      Lista ferramentas instaladas no ambiente
      --tools=<lista>             Filtra adaptadores (ex: --tools=trivy,semgrep)
      --url=<https://...>         Alvo para Nuclei (protegido por Scope Guard)

  ${ANSI.bold}chimeraguard trust [pasta]${ANSI.reset}         Auditoria de quarentena pr\xE9-execu\xE7\xE3o (IDE, IA, MCP, Unicode & scripts)
    Op\xE7\xF5es:
      --fail-on=<critical|high>   Define severidade m\xEDnima para bloquear (padr\xE3o: high)
      --json / --sarif            Exporta relat\xF3rio em JSON ou SARIF v2.1.0

  ${ANSI.bold}chimeraguard mcp${ANSI.reset}                   Inicia servidor MCP nativo (stdio JSON-RPC 2.0 para agentes de IA)

  ${ANSI.bold}chimeraguard mcp-lock [pasta]${ANSI.reset}      Anti-Rug-Pull: fixa ou verifica hashes SHA-256 dos servidores MCP
    Op\xE7\xF5es:
      --write                     Gera/atualiza .chimeraguard/mcp-lock.json
      --verify                    Verifica integridade (exit 1 se houver drift)

  ${ANSI.bold}chimeraguard logs${ANSI.reset}                  Exibe e verifica logs imut\xE1veis OCSF (.chimeraguard/audit-log.jsonl)
    Op\xE7\xF5es:
      --verify                    Valida a cadeia SHA-256 de ponta a ponta
      --limit=<N>                 Limita aos \xFAltimos N eventos (padr\xE3o: 20)

  ${ANSI.bold}chimeraguard feed${ANSI.reset}                  Feed de vulnerabilidades recentes com filtro de valida\xE7\xE3o e fontes
    Op\xE7\xF5es:
      --sync / --offline          Sincroniza fontes ao vivo ou usa apenas cache local
      --days=<N>                  Filtra vulnerabilidades dos \xFAltimos N dias
      --validated / --exploited   Filtra apenas falhas validadas ou exploradas na natureza (KEV)
      --min-severity=<nivel>      CRITICAL | HIGH | MEDIUM | LOW
      --ecosystem=<nome>          Filtra por ecossistema/produto (ex: npm, php, next)
      --query=<texto> --limit=<N> Busca por texto/CVE e limita resultados (padr\xE3o: 15)
  
  ${ANSI.bold}chimeraguard jwt <token>${ANSI.reset}           Auditor de tokens JWT (detecta alg: none, expira\xE7\xE3o e decodifica claims)

  ${ANSI.bold}chimeraguard subdomains <dominio>${ANSI.reset}  Descoberta passiva de subdom\xEDnios via Certificate Transparency

  ${ANSI.bold}chimeraguard dns <dominio>${ANSI.reset}         Inspeciona registros anti-phishing SPF, DMARC e DNSSEC

  ${ANSI.bold}chimeraguard entropy <senha>${ANSI.reset}       Calcula bits de Shannon e tempo de quebra em GPU cluster

  ${ANSI.bold}chimeraguard init-config${ANSI.reset}           Gera o template de configura\xE7\xE3o de escopo e IA

  ${ANSI.bold}chimeraguard doctor${ANSI.reset}                Diagn\xF3stico multi-plataforma (OS, Node, Git, ferramentas & caminhos MCP)

  ${ANSI.bold}chimeraguard help${ANSI.reset}                  Exibe este menu de ajuda
`);
}
switch (command) {
  case "audit":
    runAudit();
    break;
  case "origin":
  case "origin-leak":
  case "origin-bypass":
  case "bypass":
    runOrigin();
    break;
  case "php":
  case "vulns":
  case "cve":
  case "cves":
  case "exposure":
  case "misconfig":
    runPhpAndVulns();
    break;
  case "ssl":
  case "tls":
  case "cert":
    runSsl();
    break;
  case "tech":
  case "stack":
  case "wappalyzer":
    runTech();
    break;
  case "methods":
  case "http-methods":
  case "verbs":
    runMethods();
    break;
  case "redirects":
  case "open-redirect":
  case "redirect":
    runRedirects();
    break;
  case "waf":
  case "firewall":
    runWaf();
    break;
  case "ports":
  case "port-scan":
  case "nmap":
    runPorts();
    break;
  case "dns":
    runDns();
    break;
  case "scan-dir":
  case "scan":
  case "sast":
    runScanDir();
    break;
  case "deps":
  case "sca":
  case "supply-chain":
  case "npm-audit":
    runDeps();
    break;
  case "update-db":
  case "update-intel":
  case "sync-db":
  case "threat-db":
    runUpdateDb();
    break;
  case "squad":
  case "full":
  case "full-audit":
  case "all":
    runSquad();
    break;
  case "infra":
  case "iac":
  case "docker":
  case "ci":
    runInfra();
    break;
  case "code":
  case "polyglot":
    runCodePolyglot();
    break;
  case "db":
  case "sql":
  case "rls":
    runDbAudit();
    break;
  case "sbom":
  case "cyclonedx":
    runSbom();
    break;
  case "adapters":
  case "tools":
  case "external":
  case "hybrid":
    runAdapters();
    break;
  case "trust":
  case "quarantine":
  case "inspect-repo":
  case "trust-check":
    runTrust();
    break;
  case "mcp":
  case "mcp-server":
    startMcpStdioServer({ version: CLI_VERSION });
    break;
  case "mcp-lock":
  case "lock-mcp":
    runMcpLock();
    break;
  case "logs":
  case "audit-log":
  case "audit-logs":
    runLogs();
    break;
  case "feed":
  case "news":
  case "advisories":
  case "latest-cves":
    runFeed();
    break;
  case "jwt":
    runJwt();
    break;
  case "subdomains":
  case "subs":
    runSubdomains();
    break;
  case "entropy":
    runEntropy();
    break;
  case "init-config":
  case "init":
  case "config":
    runInitConfig();
    break;
  case "doctor":
  case "env":
  case "platform":
  case "check-env":
    runDoctor();
    break;
  case "version":
  case "-v":
  case "--version":
    console.log(`ChimeraGuard CLI v${CLI_VERSION} (formerly ObsidianSec)`);
    break;
  default:
    printHelp();
    break;
}
