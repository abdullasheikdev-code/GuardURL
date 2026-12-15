import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(root, "dist");

fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(dist, { recursive: true });

const tscBin = path.join(
  root,
  "node_modules",
  ".bin",
  process.platform === "win32" ? "tsc.cmd" : "tsc",
);
execFileSync(tscBin, ["-p", path.join(root, "tsconfig.json")], {
  stdio: "inherit",
  shell: process.platform === "win32",
});

fs.copyFileSync(path.join(root, "manifest.json"), path.join(dist, "manifest.json"));
fs.copyFileSync(path.join(root, "src", "popup.html"), path.join(dist, "popup.html"));
fs.copyFileSync(path.join(root, "src", "warning.html"), path.join(dist, "warning.html"));

console.log(`[browser-extension] Built unpacked MV3 bundle in ${dist}`);
