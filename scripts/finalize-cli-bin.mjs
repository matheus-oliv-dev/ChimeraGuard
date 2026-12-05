import fs from "node:fs";
import path from "node:path";

const binPath = path.resolve(process.cwd(), "bin", "cli.mjs");
if (!fs.existsSync(binPath)) {
  console.error(`[finalize-cli-bin] File not found: ${binPath}`);
  process.exit(1);
}

const raw = fs.readFileSync(binPath, "utf8");
const normalized = raw.replace(/\r\n/g, "\n");
fs.writeFileSync(binPath, normalized, "utf8");

if (process.platform !== "win32") {
  try {
    fs.chmodSync(binPath, 0o755);
  } catch {
    // Non-fatal if filesystem does not support POSIX chmod
  }
}

console.log("[finalize-cli-bin] bin/cli.mjs normalized to LF and permissions updated.");
