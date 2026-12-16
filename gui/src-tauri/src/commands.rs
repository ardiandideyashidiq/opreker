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
                    sparse: None,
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
