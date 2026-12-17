mod commands;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    use tauri::Manager;
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            commands::init_tracing(app.handle().clone());
            if let (Some(win), Some(icon)) = (
                app.get_webview_window("main"),
                app.default_window_icon().cloned(),
            ) {
                let _ = win.set_icon(icon);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::cancel_active_command,
            commands::run_opreker,
            commands::inspect_image,
            commands::unpack_image,
            commands::repack_workspace,
            commands::workspace_status,
            commands::workspace_status_json,
            commands::list_devices,
            commands::triage_logcat,
            commands::project_list,
            commands::project_init,
            commands::project_open,
            commands::project_scan,
            commands::project_delete,
            commands::project_rename,
            commands::delete_project_item,
            commands::open_in_file_manager,
            commands::get_workspace_stats,
            commands::import_to_origin,
        ])
        .run(tauri::generate_context!())
        .expect("error while running opreker Tauri application");
}
