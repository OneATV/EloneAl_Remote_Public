import { defineConfig } from "vite";
import vue from "@vitejs/plugin-vue";

// High Sierra uses an older system WKWebView. The default Vite 5 "modules"
// target assumes Safari 14 and can ship unsupported JavaScript syntax.
// Keep the modern target for Apple Silicon; downlevel only Intel legacy builds.
const legacy = process.env.VITE_ELONEAL_LEGACY === "1";

export default defineConfig({
  plugins: [vue()],
  clearScreen: false,
  build: legacy ? {
    // Safari 11.1+ supports native ES modules and dynamic import.
    // Avoid modulepreload's runtime shim on the older WebKit.
    target: "safari11.1",
    modulePreload: false,
    cssTarget: "safari11.1"
  } : {},
  server: {
    host: "127.0.0.1",
    port: 1421,
    strictPort: true,
    watch: { ignored: ["**/src-tauri/**"] }
  }
});
