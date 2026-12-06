// Generate macOS application icons from the same branded SVG as Windows.
// Tauri creates both icon.icns for the app bundle and icon.png for its window.
import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

if (process.platform !== "darwin") {
  throw new Error("macOS packaging and icon generation must run on a Mac");
}

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const source = resolve(root, "../desktop/src-tauri/icons/eloneal-remote.svg");
const destination = resolve(root, "src-tauri/icons");
mkdirSync(destination, { recursive: true });

execFileSync(resolve(root, "node_modules/.bin/tauri"), [
  "icon", source, "-o", destination,
], { stdio: "inherit" });
