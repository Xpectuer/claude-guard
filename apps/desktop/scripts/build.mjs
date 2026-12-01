import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, "..");
const frontendDir = path.join(desktopDir, "frontend");
const distDir = path.join(desktopDir, "dist");

const REQUIRED_FILES = ["index.html", "styles.css", "main.js", "state.js"];
const FORBIDDEN_UI_TERMS = [
  "dmit",
  "clash",
  "mihomo",
  "sing-box",
  "vless",
  "reality",
  "team-claude-exit",
];

for (const name of REQUIRED_FILES) {
  const srcPath = path.join(frontendDir, name);
  if (!fs.existsSync(srcPath)) {
    throw new Error(`Missing required frontend asset: ${srcPath}`);
  }
  const content = fs.readFileSync(srcPath, "utf8");
  const lower = content.toLowerCase();
  for (const term of FORBIDDEN_UI_TERMS) {
    if (lower.includes(term)) {
      throw new Error(`Forbidden technical term "${term}" found in ${name}`);
    }
  }
  if (name.endsWith(".js")) {
    execFileSync(process.execPath, ["--check", srcPath], { stdio: "inherit" });
  }
}

const indexHtml = fs.readFileSync(path.join(frontendDir, "index.html"), "utf8");
if (!indexHtml.includes("新加坡固定出口")) {
  throw new Error("index.html must display 新加坡固定出口");
}

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });
for (const name of REQUIRED_FILES) {
  fs.copyFileSync(path.join(frontendDir, name), path.join(distDir, name));
}

console.log(`Built ${REQUIRED_FILES.length} frontend assets to ${distDir}`);
