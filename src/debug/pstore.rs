use anyhow::{Context, Result};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct PstoreTriageReport {
    pub path: PathBuf,
    pub total_lines: usize,
    pub kernel_panics: Vec<String>,
    pub oops_or_bugs: Vec<String>,
    pub watchdog_events: Vec<String>,
    pub call_trace_lines: Vec<String>,
    pub tail_lines: Vec<String>,
}

/// Analyzes a Linux `pstore` / `console-ramoops` log for kernel panics, oopses, watchdogs, and call traces.
pub fn run_triage_pstore(path: &Path) -> Result<PstoreTriageReport> {
    let raw = fs::read(path).with_context(|| format!("failed to read {}", path.display()))?;
    let text = String::from_utf8_lossy(&raw);
    let lines: Vec<&str> = text.lines().collect();

    let mut kernel_panics = Vec::new();
    let mut oops_or_bugs = Vec::new();
    let mut watchdog_events = Vec::new();
    let mut call_trace_lines = Vec::new();
    let mut in_trace = false;

    for &line in &lines {
        let t = line.trim();
        if t.contains("Kernel panic") || t.contains("Rebooting in ") {
            kernel_panics.push(t.to_string());
        }
        if t.contains("Internal error:")
            || t.contains("Unable to handle kernel")
            || t.contains("BUG:")
            || t.contains("kernel BUG at")
        {
            oops_or_bugs.push(t.to_string());
        }
        if watchdog_events.len() < 30
            && (t.contains("watchdog")
                || t.contains("Watchdog")
                || t.contains("soft lockup")
                || t.contains("hard LOCKUP"))
        {
            watchdog_events.push(t.to_string());
        }
        if t.contains("Call trace:") || t.contains("Call Trace:") {
            in_trace = true;
            call_trace_lines.push(t.to_string());
            continue;
        }
        if in_trace {
            if t.is_empty() || call_trace_lines.len() >= 40 {
                in_trace = false;
            } else {
                call_trace_lines.push(t.to_string());
            }
        }
    }

    let tail_start = lines.len().saturating_sub(25);
    let tail_lines = lines[tail_start..]
        .iter()
        .map(|s| s.trim().to_string())
        .collect();

    Ok(PstoreTriageReport {
        path: path.to_path_buf(),
        total_lines: lines.len(),
        kernel_panics,
        oops_or_bugs,
        watchdog_events,
        call_trace_lines,
        tail_lines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::temp::TempDir;

    #[test]
    fn triage_pstore_extracts_panic_and_trace() {
        let td = TempDir::new("pstore").unwrap();
        let p = td.path().join("console-ramoops");
        fs::write(
            &p,
            "[ 12.345] Unable to handle kernel NULL pointer dereference at virtual address 0x0\n\
             [ 12.346] Call trace:\n\
             [ 12.347]  foo_driver_probe+0x10/0x40\n\
             [ 12.348] \n\
             [ 12.349] Kernel panic - not syncing: Attempted to kill init!\n",
        )
        .unwrap();
        let r = run_triage_pstore(&p).unwrap();
        assert_eq!(r.kernel_panics.len(), 1);
        assert_eq!(r.oops_or_bugs.len(), 1);
        assert!(r.call_trace_lines.len() >= 2);
    }
}
