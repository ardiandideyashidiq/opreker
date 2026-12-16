use anyhow::{Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct LogcatTriageReport {
    pub path: PathBuf,
    pub total_lines: usize,
    pub fatal_exceptions: Vec<String>,
    pub native_crashes: Vec<String>,
    pub linker_errors: Vec<String>,
    pub avc_denials: usize,
    pub top_error_tags: Vec<(String, usize)>,
}

/// Analyzes an Android `logcat` dump for FATAL exceptions, native crashes, linker errors, and AVC denials.
pub fn run_triage_logcat(path: &Path) -> Result<LogcatTriageReport> {
    let text =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    let mut total_lines = 0usize;
    let mut fatal_exceptions = Vec::new();
    let mut native_crashes = Vec::new();
    let mut linker_errors = Vec::new();
    let mut avc_denials = 0usize;
    let mut error_tags: BTreeMap<String, usize> = BTreeMap::new();

    for line in text.lines() {
        total_lines += 1;
        if fatal_exceptions.len() < 50
            && (line.contains("FATAL EXCEPTION")
                || (line.contains("AndroidRuntime: ") && line.contains("Exception")))
        {
            fatal_exceptions.push(line.trim().to_string());
        }
        if native_crashes.len() < 50
            && (line.contains("Fatal signal ")
                || line.contains("DEBUG   : *** *** ***")
                || line.contains("backtrace:"))
        {
            native_crashes.push(line.trim().to_string());
        }
        if linker_errors.len() < 50
            && (line.contains("dlopen failed")
                || line.contains("CANNOT LINK EXECUTABLE")
                || (line.contains("library \"") && line.contains("not found")))
        {
            linker_errors.push(line.trim().to_string());
        }
        if line.contains("avc: denied") || line.contains("avc:  denied") {
            avc_denials += 1;
        }
        // Extract error/fatal tag from standard threadtime format: "MM-DD HH:MM:SS.mmm PID TID E Tag: msg"
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 6 && (parts[4] == "E" || parts[4] == "F") {
            let tag = parts[5].trim_end_matches(':').to_string();
            *error_tags.entry(tag).or_insert(0) += 1;
        }
    }

    let mut top_error_tags: Vec<(String, usize)> = error_tags.into_iter().collect();
    top_error_tags.sort_by_key(|a| std::cmp::Reverse(a.1));
    top_error_tags.truncate(15);

    Ok(LogcatTriageReport {
        path: path.to_path_buf(),
        total_lines,
        fatal_exceptions,
        native_crashes,
        linker_errors,
        avc_denials,
        top_error_tags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::temp::TempDir;

    #[test]
    fn triage_logcat_detects_fatal_linker_and_avc() {
        let td = TempDir::new("logcat").unwrap();
        let p = td.path().join("logcat.txt");
        fs::write(
            &p,
            "12-16 09:00:00.000  100  100 E AndroidRuntime: FATAL EXCEPTION: main\n\
             12-16 09:00:01.000  101  101 F DEBUG   : Fatal signal 11 (SIGSEGV)\n\
             12-16 09:00:02.000  102  102 E linker  : CANNOT LINK EXECUTABLE: library \"libfoo.so\" not found\n\
             12-16 09:00:03.000  103  103 W auditd  : avc: denied { read } for scontext=u:r:init:s0\n",
        )
        .unwrap();
        let r = run_triage_logcat(&p).unwrap();
        assert_eq!(r.fatal_exceptions.len(), 1);
        assert_eq!(r.native_crashes.len(), 1);
        assert_eq!(r.linker_errors.len(), 1);
        assert_eq!(r.avc_denials, 1);
    }
}
