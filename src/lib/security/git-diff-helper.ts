import { execFileSync } from "node:child_process";
import path from "node:path";

export interface GitChangedFilesResult {
  isGitRepo: boolean;
  baseRef?: string;
  changedFiles: string[];
  error?: string;
}

export function normalizeRepoRelPath(filePath: string, repoRoot: string): string {
  const cleaned = filePath.trim().replace(/\\/g, "/");
  if (!cleaned) return "";
  if (path.isAbsolute(cleaned)) {
    return path.relative(repoRoot, cleaned).replace(/\\/g, "/");
  }
  return cleaned.replace(/^\.\//, "");
}

export function getChangedFiles(
  targetDir = process.cwd(),
  options?: { baseRef?: string; execFileSyncImpl?: typeof execFileSync }
): GitChangedFilesResult {
  const absDir = path.resolve(targetDir);
  const runGit = options?.execFileSyncImpl ?? execFileSync;

  const execGit = (args: string[]): string => {
    const out = runGit("git", args, {
      cwd: absDir,
      encoding: "utf8",
      shell: false,
      windowsHide: true,
      timeout: 5000,
    });
    return typeof out === "string" ? out : String(out ?? "");
  };

  try {
    execGit(["rev-parse", "--is-inside-work-tree"]);
  } catch (err) {
    return {
      isGitRepo: false,
      changedFiles: [],
      error: err instanceof Error ? err.message : "Not a git repository",
    };
  }

  const files = new Set<string>();
  const baseRef = options?.baseRef?.trim();

  if (baseRef) {
    // Reject flag injection in baseRef
    if (baseRef.startsWith("-")) {
      return {
        isGitRepo: true,
        baseRef,
        changedFiles: [],
        error: "Invalid baseRef starting with '-'",
      };
    }
    try {
      const diffOut = execGit(["diff", "--name-only", "--diff-filter=ACMRT", baseRef, "HEAD"]);
      for (const line of diffOut.split(/\r?\n/)) {
        const norm = normalizeRepoRelPath(line, absDir);
        if (norm) files.add(norm);
      }
    } catch {
      // Fallback to working tree diff if baseRef does not exist
    }
  }

  // Unstaged + staged changes vs HEAD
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
    // Ignore status failure
  }

  // If working tree is clean and no baseRef was given, compare HEAD~1..HEAD
  if (!baseRef && files.size === 0) {
    try {
      const lastCommitOut = execGit(["diff", "--name-only", "--diff-filter=ACMRT", "HEAD~1", "HEAD"]);
      for (const line of lastCommitOut.split(/\r?\n/)) {
        const norm = normalizeRepoRelPath(line, absDir);
        if (norm) files.add(norm);
      }
    } catch {
      // Single-commit repo without HEAD~1
    }
  }

  return {
    isGitRepo: true,
    ...(baseRef ? { baseRef } : {}),
    changedFiles: Array.from(files).sort(),
  };
}
