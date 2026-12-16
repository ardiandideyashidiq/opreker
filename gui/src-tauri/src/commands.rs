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
    let bin_name = if cfg!(windows) { "opreker.exe" } else { "opreker" };

    if let Ok(explicit) = std::env::var("OPREKER_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return p;
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return sibling;
            }
        }
        for ancestor in exe.ancestors() {
            for profile in ["release", "debug"] {
                let candidate = ancestor.join("target").join(profile).join(bin_name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }

    let manifest_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for profile in ["release", "debug"] {
        let candidate = manifest_root.join("target").join(profile).join(bin_name);
        if candidate.is_file() {
            return candidate;
        }
    }

    PathBuf::from(bin_name)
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
    timestamp: Option<u64>,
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
    if let Some(ts) = timestamp {
        args.push("--timestamp".into());
        args.push(ts.to_string());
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
pub async fn workspace_status_json(app: AppHandle, dir: String) -> Result<CommandOutput, String> {
    let args = vec!["status".into(), dir, "--json".into()];
    tauri::async_runtime::spawn_blocking(move || exec_opreker(&app, &args))
        .await
        .map_err(|e| e.to_string())?
}

fn push_project_root(args: &mut Vec<String>, root: Option<String>) {
    if let Some(r) = root.filter(|s| !s.trim().is_empty()) {
        args.push("--root".into());
        args.push(r);
    }
}

async fn run_project_cmd(app: AppHandle, args: Vec<String>) -> Result<CommandOutput, String> {
    tauri::async_runtime::spawn_blocking(move || exec_opreker(&app, &args))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn project_list(app: AppHandle, root: Option<String>) -> Result<CommandOutput, String> {
    let mut args = vec!["project".into(), "list".into(), "--json".into()];
    push_project_root(&mut args, root);
    run_project_cmd(app, args).await
}

#[tauri::command]
pub async fn project_init(
    app: AppHandle,
    name: String,
    root: Option<String>,
) -> Result<CommandOutput, String> {
    let mut args = vec!["project".into(), "init".into(), name, "--json".into()];
    push_project_root(&mut args, root);
    run_project_cmd(app, args).await
}

#[tauri::command]
pub async fn project_open(
    app: AppHandle,
    name: String,
    root: Option<String>,
) -> Result<CommandOutput, String> {
    let mut args = vec!["project".into(), "open".into(), name, "--json".into()];
    push_project_root(&mut args, root);
    run_project_cmd(app, args).await
}

#[tauri::command]
pub async fn project_scan(
    app: AppHandle,
    name: Option<String>,
    root: Option<String>,
) -> Result<CommandOutput, String> {
    let mut args = vec!["project".into(), "scan".into()];
    if let Some(n) = name.filter(|s| !s.trim().is_empty()) {
        args.push(n);
    }
    args.push("--json".into());
    push_project_root(&mut args, root);
    run_project_cmd(app, args).await
}

#[tauri::command]
pub async fn project_delete(
    app: AppHandle,
    name: String,
    root: Option<String>,
) -> Result<CommandOutput, String> {
    let mut args = vec!["project".into(), "delete".into(), name, "--json".into()];
    push_project_root(&mut args, root);
    run_project_cmd(app, args).await
}

#[tauri::command]
pub async fn import_to_origin(origin_dir: String, source_path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let src = PathBuf::from(&source_path);
        let file_name = src
            .file_name()
            .ok_or_else(|| format!("Invalid source path: {}", source_path))?;
        if !src.is_file() {
            return Err(format!("Source file does not exist: {}", source_path));
        }

        let origin = PathBuf::from(&origin_dir);
        std::fs::create_dir_all(&origin)
            .map_err(|e| format!("Failed to create origin directory {}: {}", origin.display(), e))?;

        let dest = origin.join(file_name);
        if let (Ok(src_canon), Ok(dest_canon)) = (src.canonicalize(), dest.canonicalize()) {
            if src_canon == dest_canon {
                return Ok(dest.to_string_lossy().into_owned());
            }
        }

        std::fs::copy(&src, &dest).map_err(|e| {
            format!(
                "Failed to copy {} to {}: {}",
                src.display(),
                dest.display(),
                e
            )
        })?;

        Ok(dest.to_string_lossy().into_owned())
    })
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
