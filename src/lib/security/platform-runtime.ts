import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type PlatformFamily = "windows" | "linux" | "macos" | "bsd" | "other";

export interface PlatformInfo {
  os: PlatformFamily;
  platform: NodeJS.Platform;
  arch: string;
  release: string;
  nodeVersion: string;
  isWSL: boolean;
  isContainer: boolean;
  isCI: boolean;
  supportsColor: boolean;
  homeDir: string;
  tempDir: string;
  globalDataDir: string;
}

export interface ExecutableResolution {
  found: boolean;
  resolvedPath: string | null;
  isWindowsBatchShim: boolean;
}

function mapPlatformFamily(platform: NodeJS.Platform): PlatformFamily {
  if (platform === "win32") return "windows";
  if (platform === "linux") return "linux";
  if (platform === "darwin") return "macos";
  if (platform === "freebsd" || platform === "openbsd" || platform === "netbsd") return "bsd";
  return "other";
}

function readRealProcVersion(): string {
  try {
    return fs.readFileSync("/proc/version", "utf8");
  } catch {
    return "";
  }
}

export function normalizePosixPath(inputPath: string): string {
  return inputPath.replace(/\\/g, "/").replace(/^\.\//, "");
}

export function detectPlatformInfo(options?: {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  isTTY?: boolean;
  arch?: string;
  release?: string;
  homeDir?: string;
  tempDir?: string;
}): PlatformInfo {
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const osFamily = mapPlatformFamily(platform);
  const usingRealEnv = options?.platform === undefined && options?.env === undefined;

  const isWSL =
    platform === "linux" &&
    (Boolean(env.WSL_DISTRO_NAME || env.WSL_INTEROP) ||
      (usingRealEnv && /microsoft/i.test(readRealProcVersion())));

  const isContainer =
    Boolean(env.KUBERNETES_SERVICE_HOST || env.container) ||
    (usingRealEnv && platform === "linux" && fs.existsSync("/.dockerenv"));

  const isCI = Boolean(
    env.CI ||
      env.GITHUB_ACTIONS ||
      env.GITLAB_CI ||
      env.CIRCLECI ||
      env.JENKINS_URL ||
      env.TF_BUILD
  );

  let supportsColor: boolean;
  if (env.NO_COLOR !== undefined && env.NO_COLOR !== "") {
    supportsColor = false;
  } else if (env.TERM === "dumb") {
    supportsColor = false;
  } else if (env.FORCE_COLOR !== undefined && env.FORCE_COLOR !== "0") {
    supportsColor = true;
  } else {
    supportsColor = Boolean(options?.isTTY ?? process.stdout.isTTY);
  }

  const homeDir =
    options?.homeDir ??
    (platform === "win32"
      ? env.USERPROFILE || env.HOME || os.homedir()
      : env.HOME || os.homedir());

  const tempDir = options?.tempDir ?? os.tmpdir();
  const pathLib = platform === "win32" ? path.win32 : path.posix;

  let globalDataDir: string;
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
    globalDataDir,
  };
}

export function resolveExecutable(
  binName: string,
  options?: {
    platform?: NodeJS.Platform;
    env?: NodeJS.ProcessEnv;
    homeDir?: string;
    extraDirs?: string[];
    existsSyncImpl?: (p: string) => boolean;
  }
): ExecutableResolution {
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const exists = options?.existsSyncImpl ?? fs.existsSync;
  const pathLib = platform === "win32" ? path.win32 : path.posix;
  const delimiter = platform === "win32" ? ";" : ":";

  const homeDir =
    options?.homeDir ??
    (platform === "win32"
      ? env.USERPROFILE || env.HOME || os.homedir()
      : env.HOME || os.homedir());

  // If caller passed a direct path, check it directly
  if (binName.includes("/") || binName.includes("\\")) {
    if (exists(binName)) {
      return {
        found: true,
        resolvedPath: binName,
        isWindowsBatchShim: platform === "win32" && /\.(?:cmd|bat)$/i.test(binName),
      };
    }
    return { found: false, resolvedPath: null, isWindowsBatchShim: false };
  }

  const rawPath = env.PATH || env.Path || "";
  const pathDirs = rawPath
    .split(delimiter)
    .map((d) => d.trim())
    .filter(Boolean);

  const defaultOsDirs: string[] =
    platform === "win32"
      ? [
          pathLib.join(env.LOCALAPPDATA || pathLib.join(homeDir, "AppData", "Local"), "Microsoft", "WinGet", "Links"),
          pathLib.join(homeDir, "scoop", "shims"),
          pathLib.join(homeDir, "go", "bin"),
        ]
      : platform === "darwin"
        ? ["/opt/homebrew/bin", "/usr/local/bin", pathLib.join(homeDir, "go", "bin")]
        : ["/usr/local/bin", pathLib.join(homeDir, ".local", "bin"), pathLib.join(homeDir, "go", "bin")];

  const searchDirs = Array.from(
    new Set([...pathDirs, ...(options?.extraDirs ?? []), ...defaultOsDirs])
  );

  if (platform === "win32") {
    const rawExts = (env.PATHEXT || ".EXE;.CMD;.BAT;.COM")
      .split(";")
      .map((e) => e.trim())
      .filter(Boolean);
    // Prioritize native executables (.exe/.com) before batch shims (.cmd/.bat)
    const prioritizedExts = [
      ...rawExts.filter((e) => /^\.(?:exe|com)$/i.test(e)),
      ...rawExts.filter((e) => !/^\.(?:exe|com)$/i.test(e)),
    ];
    const hasExt = /\.[a-z0-9]+$/i.test(binName);

    for (const dir of searchDirs) {
      if (hasExt) {
        const candidate = pathLib.join(dir, binName);
        if (exists(candidate)) {
          return {
            found: true,
            resolvedPath: candidate,
            isWindowsBatchShim: /\.(?:cmd|bat)$/i.test(candidate),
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
              isWindowsBatchShim: /\.(?:cmd|bat)$/i.test(hit),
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
        isWindowsBatchShim: false,
      };
    }
  }

  return { found: false, resolvedPath: null, isWindowsBatchShim: false };
}

export function getOsInstallHint(
  tool: "semgrep" | "trivy" | "gitleaks" | "nuclei",
  platform: NodeJS.Platform = process.platform
): string {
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

export function getMcpClientConfigPaths(options?: {
  platform?: NodeJS.Platform;
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
}): Record<"claudeDesktop" | "cursor" | "vscode" | "windsurf", string> {
  const platform = options?.platform ?? process.platform;
  const env = options?.env ?? process.env;
  const pathLib = platform === "win32" ? path.win32 : path.posix;
  const homeDir =
    options?.homeDir ??
    (platform === "win32"
      ? env.USERPROFILE || env.HOME || os.homedir()
      : env.HOME || os.homedir());

  if (platform === "win32") {
    const appData = env.APPDATA || pathLib.join(homeDir, "AppData", "Roaming");
    return {
      claudeDesktop: pathLib.join(appData, "Claude", "claude_desktop_config.json"),
      cursor: pathLib.join(homeDir, ".cursor", "mcp.json"),
      vscode: pathLib.join(appData, "Code", "User", "mcp.json"),
      windsurf: pathLib.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
    };
  }

  if (platform === "darwin") {
    const appSupport = pathLib.join(homeDir, "Library", "Application Support");
    return {
      claudeDesktop: pathLib.join(appSupport, "Claude", "claude_desktop_config.json"),
      cursor: pathLib.join(homeDir, ".cursor", "mcp.json"),
      vscode: pathLib.join(appSupport, "Code", "User", "mcp.json"),
      windsurf: pathLib.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
    };
  }

  const xdgConfig = env.XDG_CONFIG_HOME || pathLib.join(homeDir, ".config");
  return {
    claudeDesktop: pathLib.join(xdgConfig, "Claude", "claude_desktop_config.json"),
    cursor: pathLib.join(homeDir, ".cursor", "mcp.json"),
    vscode: pathLib.join(xdgConfig, "Code", "User", "mcp.json"),
    windsurf: pathLib.join(homeDir, ".codeium", "windsurf", "mcp_config.json"),
  };
}
