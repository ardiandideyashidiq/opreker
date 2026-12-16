use serde::Serialize;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;
use tauri::{AppHandle, Emitter};

static ACTIVE_PID: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Serialize)]
pub struct CommandOutput {
    pub ok: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProgressEvent {
    pub line: String,
    pub elapsed_ms: u64,
}

fn find_opreker_bin() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("opreker");
            if sibling.exists() {
                return sibling;
            }
        }
    }
    let workspace_release = PathBuf::from("../../target/release/opreker");
    if workspace_release.exists() {
        return workspace_release;
    }
    let workspace_debug = PathBuf::from("../../target/debug/opreker");
    if workspace_debug.exists() {
        return workspace_debug;
    }
    PathBuf::from("opreker")
}

fn exec_opreker(app: &AppHandle, args: &[String]) -> Result<CommandOutput, String> {
    let bin = find_opreker_bin();
    let display = format!("opreker {}", args.join(" "));
    let started = Instant::now();

    let mut child = Command::new(&bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!(
                "Failed to launch `{}` ({}): build the CLI first with `cargo build --release`",
                bin.display(),
                e
            )
        })?;

    ACTIVE_PID.store(child.id(), Ordering::SeqCst);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let app_err = app.clone();
    let err_handle = std::thread::spawn(move || {
        let mut buf = String::new();
        if let Some(pipe) = stderr_pipe {
            let reader = BufReader::new(pipe);
            for line in reader.lines().map_while(Result::ok) {
                let _ = app_err.emit(
                    "opreker:progress",
                    ProgressEvent {
                        line: line.clone(),
                        elapsed_ms: started.elapsed().as_millis() as u64,
                    },
                );
                buf.push_str(&line);
                buf.push('\n');
            }
        }
        buf
    });

    let mut stdout_buf = String::new();
    if let Some(pipe) = stdout_pipe {
        let reader = BufReader::new(pipe);
        for line in reader.lines().map_while(Result::ok) {
            let _ = app.emit(
                "opreker:progress",
                ProgressEvent {
                    line: line.clone(),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                },
            );
            stdout_buf.push_str(&line);
            stdout_buf.push('\n');
        }
    }

    let stderr_buf = err_handle.join().unwrap_or_default();
    let status = child.wait().map_err(|e| e.to_string())?;
    ACTIVE_PID.store(0, Ordering::SeqCst);

    Ok(CommandOutput {
        ok: status.success(),
        exit_code: status.code().unwrap_or(-1),
        stdout: stdout_buf,
        stderr: stderr_buf,
        command: display,
    })
}

#[tauri::command]
pub fn cancel_active_command() -> bool {
    let pid = ACTIVE_PID.swap(0, Ordering::SeqCst);
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill").args(["-TERM", &pid.to_string()]).status();
    }
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .status();
    }
    true
}

#[tauri::command]
pub async fn run_opreker(app: AppHandle, args: Vec<String>) -> Result<CommandOutput, String> {
    tauri::async_runtime::spawn_blocking(move || exec_opreker(&app, &args))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn inspect_image(app: AppHandle, path: String) -> Result<CommandOutput, String> {
    let args = vec!["inspect".into(), path, "--json".into()];
    tauri::async_runtime::spawn_blocking(move || exec_opreker(&app, &args))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn unpack_image(
    app: AppHandle,
    path: String,
    out_dir: Option<String>,
    no_deep: bool,
) -> Result<CommandOutput, String> {
    let mut args = vec!["unpack".into(), path];
    if let Some(out) = out_dir.filter(|s| !s.trim().is_empty()) {
        args.push("--out".into());
        args.push(out);
    }
    if no_deep {
        args.push("--no-deep".into());
    }
    tauri::async_runtime::spawn_blocking(move || exec_opreker(&app, &args))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn repack_workspace(
    app: AppHandle,
    dir: String,
    out_path: Option<String>,
    compression: Option<String>,
) -> Result<CommandOutput, String> {
    let mut args = vec!["repack".into(), dir];
    if let Some(out) = out_path.filter(|s| !s.trim().is_empty()) {
        args.push("--out".into());
        args.push(out);
    }
    if let Some(comp) = compression.filter(|s| !s.trim().is_empty()) {
        args.push("-z".into());
        args.push(comp);
    }
    tauri::async_runtime::spawn_blocking(move || exec_opreker(&app, &args))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn workspace_status(app: AppHandle, dir: String) -> Result<CommandOutput, String> {
    let args = vec!["status".into(), dir];
    tauri::async_runtime::spawn_blocking(move || exec_opreker(&app, &args))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn list_devices(app: AppHandle, mode: String) -> Result<CommandOutput, String> {
    let args = match mode.as_str() {
        "fastboot" => vec!["fastboot".into(), "devices".into()],
        _ => vec!["adb".into(), "devices".into()],
    };
    tauri::async_runtime::spawn_blocking(move || exec_opreker(&app, &args))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn triage_logcat(app: AppHandle, path: String) -> Result<CommandOutput, String> {
    let args = vec!["triage-logcat".into(), path];
    tauri::async_runtime::spawn_blocking(move || exec_opreker(&app, &args))
        .await
        .map_err(|e| e.to_string())?
}
