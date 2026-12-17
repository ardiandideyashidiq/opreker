use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use tauri::{AppHandle, Emitter};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::prelude::*;

static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);
static ACTIVE_LOGS: OnceLock<Mutex<JobLogState>> = OnceLock::new();
static APP_HANDLE: OnceLock<AppHandle> = OnceLock::new();

#[derive(Default)]
struct JobLogState {
    started: Option<Instant>,
    buf: String,
}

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

struct FieldVisitor {
    message: String,
    fields: Vec<String>,
}

impl FieldVisitor {
    fn new() -> Self {
        Self {
            message: String::new(),
            fields: Vec::new(),
        }
    }
}

impl Visit for FieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
            if self.message.starts_with('"') && self.message.ends_with('"') && self.message.len() >= 2 {
                self.message = self.message[1..self.message.len() - 1].to_string();
            }
        } else {
            self.fields.push(format!("{}={:?}", field.name(), value));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.fields.push(format!("{}=\"{}\"", field.name(), value));
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields.push(format!("{}={}", field.name(), value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields.push(format!("{}={}", field.name(), value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields.push(format!("{}={}", field.name(), value));
    }
}

struct TauriProgressLayer;

impl<S: Subscriber> Layer<S> for TauriProgressLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = FieldVisitor::new();
        event.record(&mut visitor);

        let level = event.metadata().level();
        let mut line = String::new();
        let _ = write!(line, "{level:>5} {}", visitor.message);
        if !visitor.fields.is_empty() {
            let _ = write!(line, " {}", visitor.fields.join(" "));
        }

        let elapsed_ms = {
            let state = ACTIVE_LOGS.get_or_init(|| Mutex::new(JobLogState::default()));
            if let Ok(mut guard) = state.lock() {
                guard.buf.push_str(&line);
                guard.buf.push('\n');
                guard
                    .started
                    .map(|s| s.elapsed().as_millis() as u64)
                    .unwrap_or(0)
            } else {
                0
            }
        };

        if let Some(app) = APP_HANDLE.get() {
            let _ = app.emit(
                "opreker:progress",
                ProgressEvent { line, elapsed_ms },
            );
        }
    }
}

pub fn init_tracing(app: AppHandle) {
    let _ = APP_HANDLE.set(app);
    let _ = ACTIVE_LOGS.set(Mutex::new(JobLogState::default()));
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(TauriProgressLayer)
        .try_init();
}

fn start_job_capture() {
    CANCEL_REQUESTED.store(false, Ordering::SeqCst);
    let state = ACTIVE_LOGS.get_or_init(|| Mutex::new(JobLogState::default()));
    if let Ok(mut guard) = state.lock() {
        guard.started = Some(Instant::now());
        guard.buf.clear();
    }
}

fn finish_job_capture() -> String {
    let state = ACTIVE_LOGS.get_or_init(|| Mutex::new(JobLogState::default()));
    if let Ok(mut guard) = state.lock() {
        guard.started = None;
        std::mem::take(&mut guard.buf)
    } else {
        String::new()
    }
}

fn run_in_process<F>(command: String, f: F) -> CommandOutput
where
    F: FnOnce() -> anyhow::Result<Option<String>>,
{
    start_job_capture();
    let res = f();
    let logs = finish_job_capture();

    match res {
        Ok(Some(json_or_text)) => {
            let stdout = if json_or_text.trim().is_empty() {
                logs
            } else {
                json_or_text
            };
            CommandOutput {
                ok: true,
                exit_code: 0,
                stdout,
                stderr: String::new(),
                command,
            }
        }
        Ok(None) => CommandOutput {
            ok: true,
            exit_code: 0,
            stdout: logs,
            stderr: String::new(),
            command,
        },
        Err(err) => CommandOutput {
            ok: false,
            exit_code: 1,
            stdout: logs,
            stderr: format!("{err:#}"),
            command,
        },
    }
}

#[tauri::command]
pub fn cancel_active_command() -> bool {
    CANCEL_REQUESTED.store(true, Ordering::SeqCst);
    true
}

#[tauri::command]
pub async fn run_opreker(args: Vec<String>) -> Result<CommandOutput, String> {
    let display = format!("opreker {}", args.join(" "));
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            opreker::run_with_args(&args)?;
            Ok(None)
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn inspect_image(path: String) -> Result<CommandOutput, String> {
    let display = format!("opreker inspect {path} --json");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let val = opreker::core::inspect::inspect_image_json(Path::new(&path))?;
            Ok(Some(serde_json::to_string_pretty(&val)?))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn unpack_image(
    path: String,
    out_dir: Option<String>,
    no_deep: bool,
) -> Result<CommandOutput, String> {
    let display = format!("opreker unpack {path}");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let out_path = out_dir
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from);
            opreker::cli::unpack::run_unpack(
                Path::new(&path),
                out_path.as_deref(),
                false,
                None,
                None,
                false,
                !no_deep,
            )?;
            Ok(None)
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn repack_workspace(
    dir: String,
    out_path: Option<String>,
    compression: Option<String>,
    sparse: Option<bool>,
    timestamp: Option<u64>,
) -> Result<CommandOutput, String> {
    let display = format!("opreker repack {dir}");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let out = out_path.filter(|s| !s.trim().is_empty()).map(PathBuf::from);
            let comp = compression.filter(|s| !s.trim().is_empty());
            opreker::core::repack::run_repack_with_options(
                Path::new(&dir),
                opreker::core::repack::RepackOptions {
                    out: out.as_deref(),
                    compress: comp.as_deref(),
                    sparse,
                    keep_partitions: false,
                    jobs: None,
                    timestamp,
                },
            )?;
            Ok(None)
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn workspace_status(dir: String) -> Result<CommandOutput, String> {
    let display = format!("opreker status {dir}");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let val = opreker::core::repack::status_json(Path::new(&dir))?;
            Ok(Some(serde_json::to_string_pretty(&val)?))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn workspace_status_json(dir: String) -> Result<CommandOutput, String> {
    let display = format!("opreker status {dir} --json");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let val = opreker::core::repack::status_json(Path::new(&dir))?;
            Ok(Some(serde_json::to_string_pretty(&val)?))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn list_devices(mode: String) -> Result<CommandOutput, String> {
    let display = format!("opreker {mode} devices");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            if mode == "fastboot" {
                let devs = opreker::device::fastboot::list_fastboot_devices()?;
                if devs.is_empty() {
                    Ok(Some(String::new()))
                } else {
                    let lines: Vec<String> = devs
                        .into_iter()
                        .map(|d| format!("{}\tfastboot", d.serial))
                        .collect();
                    Ok(Some(lines.join("\n")))
                }
            } else {
                opreker::run_with_args(&["adb".into(), "devices".into()])?;
                Ok(None)
            }
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn triage_logcat(path: String) -> Result<CommandOutput, String> {
    let display = format!("opreker triage-logcat {path}");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let report = opreker::debug::logcat::run_triage_logcat(Path::new(&path))?;
            Ok(Some(serde_json::to_string_pretty(&report)?))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn project_list(root: Option<String>) -> Result<CommandOutput, String> {
    let display = "opreker project list --json".to_string();
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let root_path = root.filter(|s| !s.trim().is_empty()).map(PathBuf::from);
            let list = opreker::core::workspace::list_projects(root_path.as_deref())?;
            Ok(Some(serde_json::to_string_pretty(&list)?))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn project_init(name: String, root: Option<String>) -> Result<CommandOutput, String> {
    let display = format!("opreker project init {name} --json");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let root_path = root.filter(|s| !s.trim().is_empty()).map(PathBuf::from);
            opreker::core::workspace::init_project(&name, root_path.as_deref(), None, None, None)?;
            let scan = opreker::core::workspace::scan_project(&name, root_path.as_deref())?;
            Ok(Some(serde_json::to_string_pretty(&scan)?))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn project_open(name: String, root: Option<String>) -> Result<CommandOutput, String> {
    let display = format!("opreker project open {name} --json");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let root_path = root.filter(|s| !s.trim().is_empty()).map(PathBuf::from);
            opreker::core::workspace::open_project(&name, root_path.as_deref())?;
            let scan = opreker::core::workspace::scan_project(&name, root_path.as_deref())?;
            Ok(Some(serde_json::to_string_pretty(&scan)?))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn project_scan(
    name: Option<String>,
    root: Option<String>,
) -> Result<CommandOutput, String> {
    let display = "opreker project scan --json".to_string();
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let root_path = root.filter(|s| !s.trim().is_empty()).map(PathBuf::from);
            let target_name = match name.filter(|s| !s.trim().is_empty()) {
                Some(n) => n,
                None => opreker::core::workspace::list_projects(root_path.as_deref())?
                    .last_project
                    .ok_or_else(|| anyhow::anyhow!("No active project selected"))?,
            };
            let scan = opreker::core::workspace::scan_project(&target_name, root_path.as_deref())?;
            Ok(Some(serde_json::to_string_pretty(&scan)?))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn project_delete(name: String, root: Option<String>) -> Result<CommandOutput, String> {
    let display = format!("opreker project delete {name} --json");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let root_path = root.filter(|s| !s.trim().is_empty()).map(PathBuf::from);
            opreker::core::workspace::delete_project(&name, root_path.as_deref())?;
            Ok(Some(
                serde_json::json!({ "deleted": name }).to_string(),
            ))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn import_to_origin(
    origin_dir: String,
    source_path: String,
) -> Result<CommandOutput, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use std::io::{Read, Write};

        CANCEL_REQUESTED.store(false, Ordering::SeqCst);
        let src = PathBuf::from(&source_path);
        if !src.is_file() {
            return Err(format!("Source file does not exist: {}", src.display()));
        }
        let file_name = src
            .file_name()
            .ok_or_else(|| "Source path has no file name".to_string())?;
        let file_label = file_name.to_string_lossy().to_string();
        let origin = PathBuf::from(&origin_dir);
        fs::create_dir_all(&origin).map_err(|e| e.to_string())?;
        let dest = origin.join(file_name);

        let total_bytes = fs::metadata(&src).map(|m| m.len()).unwrap_or(0);
        let started = Instant::now();

        if src != dest {
            let mut reader = fs::File::open(&src)
                .map_err(|e| format!("Failed to open source file: {e}"))?;
            let mut writer = fs::File::create(&dest)
                .map_err(|e| format!("Failed to create destination file: {e}"))?;

            let mut buf = vec![0u8; 8 * 1024 * 1024];
            let mut copied: u64 = 0;
            let mut last_emit = Instant::now();

            loop {
                if CANCEL_REQUESTED.load(Ordering::Relaxed) {
                    drop(writer);
                    let _ = fs::remove_file(&dest);
                    return Err("Import cancelled by user".to_string());
                }
                let n = reader
                    .read(&mut buf)
                    .map_err(|e| format!("Failed to read source file: {e}"))?;
                if n == 0 {
                    break;
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| format!("Failed to write destination file: {e}"))?;
                copied += n as u64;

                if last_emit.elapsed().as_millis() >= 100 || copied == total_bytes {
                    last_emit = Instant::now();
                    let elapsed = started.elapsed().as_secs_f64().max(0.001);
                    let mbps = (copied as f64) / (1024.0 * 1024.0) / elapsed;
                    let pct = if total_bytes > 0 {
                        ((copied * 100) / total_bytes).min(100)
                    } else {
                        100
                    };
                    if let Some(app) = APP_HANDLE.get() {
                        let _ = app.emit(
                            "opreker:progress",
                            ProgressEvent {
                                line: format!(
                                    "import.progress {pct}% {mbps:.1} MB/s {file_label}"
                                ),
                                elapsed_ms: started.elapsed().as_millis() as u64,
                            },
                        );
                    }
                }
            }
            writer
                .flush()
                .map_err(|e| format!("Failed to flush destination file: {e}"))?;
        }

        let payload = serde_json::json!({
            "source": src.display().to_string(),
            "destination": dest.display().to_string(),
        });
        Ok(CommandOutput {
            ok: true,
            exit_code: 0,
            stdout: payload.to_string(),
            stderr: String::new(),
            command: format!("import {} -> {}", src.display(), dest.display()),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn open_in_file_manager(path: String) -> Result<CommandOutput, String> {
    let display = format!("open {path}");
    tauri::async_runtime::spawn_blocking(move || {
        let target = PathBuf::from(&path);
        if !target.exists() {
            return Ok(CommandOutput {
                ok: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("Path does not exist: {}", target.display()),
                command: display,
            });
        }
        #[cfg(target_os = "linux")]
        let res = std::process::Command::new("xdg-open").arg(&target).spawn();
        #[cfg(target_os = "macos")]
        let res = std::process::Command::new("open").arg(&target).spawn();
        #[cfg(target_os = "windows")]
        let res = std::process::Command::new("explorer").arg(&target).spawn();

        match res {
            Ok(_) => Ok(CommandOutput {
                ok: true,
                exit_code: 0,
                stdout: format!("Opened {}", target.display()),
                stderr: String::new(),
                command: display,
            }),
            Err(e) => Ok(CommandOutput {
                ok: false,
                exit_code: 1,
                stdout: String::new(),
                stderr: format!("Failed to open file manager: {e}"),
                command: display,
            }),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn project_rename(
    old_name: String,
    new_name: String,
    root: Option<String>,
) -> Result<CommandOutput, String> {
    let display = format!("opreker project rename {old_name} {new_name}");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let trimmed = new_name.trim();
            if trimmed.is_empty()
                || trimmed == "."
                || trimmed == ".."
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
            {
                anyhow::bail!(
                    "Invalid project name '{trimmed}'. Use letters, numbers, dots, underscores, or hyphens."
                );
            }
            let root_path = root
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(opreker::core::workspace::default_projects_root);

            let old_dir = root_path.join(&old_name);
            let new_dir = root_path.join(trimmed);
            if !old_dir.is_dir() {
                anyhow::bail!("Project '{old_name}' does not exist at {}", old_dir.display());
            }
            if new_dir.exists() {
                anyhow::bail!("Project '{trimmed}' already exists");
            }
            fs::rename(&old_dir, &new_dir)?;

            // Update project.json name field if present
            let meta_path = new_dir.join("project.json");
            if meta_path.is_file()
                && let Ok(raw) = fs::read_to_string(&meta_path)
                && let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(obj) = val.as_object_mut()
            {
                obj.insert("name".to_string(), serde_json::Value::String(trimmed.to_string()));
                let _ = fs::write(&meta_path, serde_json::to_string_pretty(&val)?);
            }

            // Update workspace.json recent_projects & last_project if present
            let index_path = root_path.join("workspace.json");
            if index_path.is_file()
                && let Ok(raw) = fs::read_to_string(&index_path)
                && let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(obj) = val.as_object_mut()
            {
                if obj.get("last_project").and_then(|v| v.as_str()) == Some(old_name.as_str()) {
                    obj.insert(
                        "last_project".to_string(),
                        serde_json::Value::String(trimmed.to_string()),
                    );
                }
                if let Some(arr) = obj.get_mut("recent_projects").and_then(|v| v.as_array_mut()) {
                    for item in arr.iter_mut() {
                        if item.as_str() == Some(old_name.as_str()) {
                            *item = serde_json::Value::String(trimmed.to_string());
                        }
                    }
                }
                let _ = fs::write(&index_path, serde_json::to_string_pretty(&val)?);
            }

            let scan = opreker::core::workspace::scan_project(trimmed, Some(&root_path))?;
            Ok(Some(serde_json::to_string_pretty(&scan)?))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn delete_project_item(
    path: String,
    project_dir: String,
) -> Result<CommandOutput, String> {
    let display = format!("rm {path}");
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let target = PathBuf::from(&path);
            let proj = PathBuf::from(&project_dir);
            let canon_target = fs::canonicalize(&target)?;
            let canon_proj = fs::canonicalize(&proj)?;
            if canon_target == canon_proj || !canon_target.starts_with(&canon_proj) {
                anyhow::bail!("Refusing to delete path outside project directory");
            }
            if canon_target.is_dir() {
                fs::remove_dir_all(&canon_target)?;
            } else {
                fs::remove_file(&canon_target)?;
            }
            Ok(Some(
                serde_json::json!({ "deleted": canon_target.display().to_string() }).to_string(),
            ))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![path.to_path_buf()];
    while let Some(cur) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&cur) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_dir() {
                        stack.push(p);
                    } else if meta.is_file() {
                        total = total.saturating_add(meta.len());
                    }
                }
            }
        }
    }
    total
}

fn disk_free_total(path: &Path) -> (Option<u64>, Option<u64>) {
    #[cfg(unix)]
    {
        let probe = if path.exists() {
            path
        } else {
            path.parent().unwrap_or(Path::new("/"))
        };
        if let Ok(out) = std::process::Command::new("df")
            .args(["-B1", "-P"])
            .arg(probe)
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = text.lines().nth(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 {
                    let total = cols[1].parse::<u64>().ok();
                    let free = cols[3].parse::<u64>().ok();
                    return (free, total);
                }
            }
        }
    }
    (None, None)
}

#[tauri::command]
pub async fn get_workspace_stats(
    root: Option<String>,
    project_dir: Option<String>,
) -> Result<CommandOutput, String> {
    let display = "opreker workspace stats".to_string();
    tauri::async_runtime::spawn_blocking(move || {
        Ok(run_in_process(display, || {
            let root_path = root
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(opreker::core::workspace::default_projects_root);
            let proj_path = project_dir
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from);
            let project_size_bytes = proj_path
                .as_deref()
                .filter(|p| p.is_dir())
                .map(dir_size_bytes);
            let probe = proj_path
                .as_deref()
                .filter(|p| p.exists())
                .unwrap_or(root_path.as_path());
            let (free_bytes, total_bytes) = disk_free_total(probe);
            let payload = serde_json::json!({
                "free_bytes": free_bytes,
                "total_bytes": total_bytes,
                "project_size_bytes": project_size_bytes,
            });
            Ok(Some(payload.to_string()))
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}
