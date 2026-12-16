mod commands;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::cancel_active_command,
            commands::run_opreker,
            commands::inspect_image,
            commands::unpack_image,
            commands::repack_workspace,
            commands::workspace_status,
            commands::list_devices,
            commands::triage_logcat,
        ])
        .run(tauri::generate_context!())
        .expect("error while running opreker Tauri application");
}
