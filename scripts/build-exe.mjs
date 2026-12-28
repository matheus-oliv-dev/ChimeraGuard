#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const rootDir = process.cwd();
const releaseDir = path.resolve(rootDir, "release");
const publicIndexPath = path.resolve(rootDir, "public", "index.html");

if (!fs.existsSync(publicIndexPath)) {
  console.error(`[build-exe] Missing dashboard HTML at ${publicIndexPath}`);
  process.exit(1);
}

fs.mkdirSync(releaseDir, { recursive: true });

const cjsBundlePath = path.join(releaseDir, "chimeraguard.cjs");
const seaConfigPath = path.join(releaseDir, "sea-config.json");
const binaryName = process.platform === "win32" ? "chimeraguard.exe" : "chimeraguard";
const outputExePath = path.join(releaseDir, binaryName);
const sha256Path = path.join(releaseDir, `${binaryName}.sha256`);

console.log("[build-exe] 1/3 Bundling CLI + Red/Blue/Purple engines into CJS...");
const esbuild = await import("esbuild");
await esbuild.build({
  entryPoints: [path.resolve(rootDir, "src", "cli-source.ts")],
  bundle: true,
  platform: "node",
  target: "node22",
  format: "cjs",
  outfile: cjsBundlePath,
});

console.log("[build-exe] 2/3 Generating Node.js Single Executable Application (SEA)...");
const seaConfig = {
  main: cjsBundlePath,
  mainFormat: "commonjs",
  output: outputExePath,
  disableExperimentalSEAWarning: true,
  assets: {
    "index.html": publicIndexPath,
  },
};
fs.writeFileSync(seaConfigPath, JSON.stringify(seaConfig, null, 2), "utf8");

execFileSync(process.execPath, ["--build-sea", seaConfigPath], {
  stdio: "inherit",
});

console.log("[build-exe] 3/3 Computing SHA-256 checksum and cleaning intermediates...");
const exeBytes = fs.readFileSync(outputExePath);
const sha256 = createHash("sha256").update(exeBytes).digest("hex");
fs.writeFileSync(sha256Path, `${sha256}  ${binaryName}\n`, "utf8");

try {
  fs.unlinkSync(cjsBundlePath);
  fs.unlinkSync(seaConfigPath);
} catch {
  // Non-fatal cleanup
}

const sizeMb = (exeBytes.length / (1024 * 1024)).toFixed(2);
console.log(`\n✅ Standalone executable ready: ${outputExePath} (${sizeMb} MB)`);
console.log(`🔐 SHA-256: ${sha256}`);
console.log(`\nQuick usage (controlled environment):`);
console.log(`  • Double-click ${binaryName} (or run without args) -> opens Dashboard UI`);
console.log(`  • .\\release\\${binaryName} lab-init --domains=redubla.com.br`);
console.log(`  • .\\release\\${binaryName} lab-target --port=4040`);
console.log(`  • .\\release\\${binaryName} red-probe http://127.0.0.1:4040\n`);
