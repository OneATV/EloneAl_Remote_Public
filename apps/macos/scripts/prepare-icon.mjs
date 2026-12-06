// Create the macOS icon from the existing EloneAl Remote artwork.
// This runs only on the developer's Mac, immediately before dev/build.
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

if (process.platform !== "darwin") {
  throw new Error("macOS packaging and icon generation must run on a Mac");
}
const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const source = resolve(root, "../desktop/src-tauri/icons/icon.png");
const destination = resolve(root, "src-tauri/icons/icon.icns");
const temporary = mkdtempSync(join(tmpdir(), "eloneal-macos-icon-"));
const iconset = join(temporary, "EloneAl.iconset");
mkdirSync(iconset);
mkdirSync(dirname(destination), { recursive: true });

try {
  // Tauri generate_context! also requires a PNG window icon on macOS.
  copyFileSync(source, join(dirname(destination), "icon.png"));
  for (const size of [16, 32, 128, 256, 512]) {
    const normal = join(iconset, `icon_${size}x${size}.png`);
    execFileSync("sips", ["-z", String(size), String(size), source, "--out", normal],
      { stdio: "ignore" });
    const retina = join(iconset, `icon_${size}x${size}@2x.png`);
    execFileSync("sips", ["-z", String(size * 2), String(size * 2), source,
      "--out", retina], { stdio: "ignore" });
  }
  execFileSync("iconutil", ["-c", "icns", iconset, "-o", destination],
    { stdio: "inherit" });
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
