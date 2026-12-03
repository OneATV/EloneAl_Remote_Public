import { createApp } from "vue";
import App from "./App.vue";
import SessionWindow from "./SessionWindow.vue";
import FileManagerWindow from "./FileManagerWindow.vue";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import "./style.css";

// The main window alone owns the persistent server connection. The native
// session webview only renders the existing secure E2E viewer.
const label=getCurrentWebviewWindow().label;
createApp(label.startsWith("manager-") ? FileManagerWindow :
  label.startsWith("session-") ? SessionWindow : App).mount("#app");
