fn main() {
    // Host-only Relay is selected and saved in the application, not embedded.
    // Packaging requires no per-deployment environment variables.
    tauri_build::build()
}
