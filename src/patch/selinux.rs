use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use tracing::info;

pub type RuleMap = BTreeMap<(String, String, String), BTreeSet<String>>;

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct SelinuxAuditReport {
    pub avc_lines_matched: usize,
    pub unique_rules: usize,
    pub cil_lines_appended: usize,
}

fn normalize_context(raw: &str) -> String {
    let without_role = raw
        .strip_prefix("u:r:")
        .or_else(|| raw.strip_prefix("u:object_r:"))
        .unwrap_or(raw);
    without_role
        .split(':')
        .next()
        .unwrap_or(without_role)
        .to_string()
}

fn extract_kv(line: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for token in line.split_whitespace() {
        if let Some(val) = token.strip_prefix(&prefix) {
            return Some(val.trim_matches('"').to_string());
        }
    }
    None
}

fn extract_braced_perms(line: &str) -> Option<Vec<String>> {
    let open = line.find('{')?;
    let rest = &line[open + 1..];
    let close = rest.find('}')?;
    let perms: Vec<String> = rest[..close]
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if perms.is_empty() { None } else { Some(perms) }
}

fn is_avc_denied(line: &str) -> bool {
    let Some(idx) = line.find("avc:") else {
        return false;
    };
    line[idx + 4..].trim_start().starts_with("denied")
}

/// Parses `avc: denied` lines into `rules` and returns the count of matched lines.
pub fn parse_avc_log_into(log_text: &str, include_untrusted: bool, rules: &mut RuleMap) -> usize {
    let mut matched = 0usize;
    for line in log_text.lines() {
        if !is_avc_denied(line) {
            continue;
        }
        if !include_untrusted && line.contains("untrusted_app") {
            continue;
        }
        let Some(scontext_raw) = extract_kv(line, "scontext") else {
            continue;
        };
        let Some(tcontext_raw) = extract_kv(line, "tcontext") else {
            continue;
        };
        let Some(tclass) = extract_kv(line, "tclass") else {
            continue;
        };
        let Some(perms) = extract_braced_perms(line) else {
            continue;
        };

        let scontext = normalize_context(&scontext_raw);
        let tcontext = normalize_context(&tcontext_raw);
        if scontext.is_empty() || tcontext.is_empty() || tclass.is_empty() {
            continue;
        }

        matched += 1;
        let entry = rules.entry((scontext, tcontext, tclass)).or_default();
        entry.extend(perms);
    }
    matched
}

fn load_existing_rules(path: &Path, rules: &mut RuleMap) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let text = fs::read_to_string(path)
        .with_context(|| format!("failed to read existing {}", path.display()))?;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Format: allow <scontext> <tcontext> <tclass> { <perms> }
        if let Some(rest) = trimmed.strip_prefix("allow ")
            && let Some(perms) = extract_braced_perms(rest)
        {
            let head: Vec<&str> = rest
                .split('{')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            if head.len() == 3 {
                let entry = rules
                    .entry((
                        head[0].to_string(),
                        head[1].to_string(),
                        head[2].to_string(),
                    ))
                    .or_default();
                entry.extend(perms);
            }
            continue;
        }
        // Format: (allow <scontext> <tcontext> (<tclass> (<perms>)))
        if let Some(inner) = trimmed
            .strip_prefix("(allow ")
            .and_then(|s| s.strip_suffix(")))"))
        {
            let parts: Vec<&str> = inner.splitn(3, ' ').collect();
            if parts.len() == 3
                && let Some(class_rest) = parts[2].trim().strip_prefix('(')
                && let Some((tclass, perms_raw)) = class_rest.split_once('(')
            {
                let tclass = tclass.trim();
                let perms: Vec<String> = perms_raw
                    .split_whitespace()
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                if !tclass.is_empty() && !perms.is_empty() {
                    let entry = rules
                        .entry((
                            parts[0].to_string(),
                            parts[1].to_string(),
                            tclass.to_string(),
                        ))
                        .or_default();
                    entry.extend(perms);
                }
            }
        }
    }
    Ok(())
}

pub fn format_rules(rules: &RuleMap) -> (String, String) {
    let mut rule_out = String::new();
    let mut cil_out = String::new();
    for ((scontext, tcontext, tclass), perms) in rules {
        let perm_list: Vec<&str> = perms.iter().map(String::as_str).collect();
        let perm_str = perm_list.join(" ");
        rule_out.push_str(&format!(
            "allow {scontext} {tcontext} {tclass} {{ {perm_str} }}\n"
        ));
        cil_out.push_str(&format!(
            "(allow {scontext} {tcontext} ({tclass} ({perm_str})))\n"
        ));
    }
    (rule_out, cil_out)
}

pub fn run_selinux_audit(
    log_path: &Path,
    out_dir: &Path,
    apply_cil: Option<&Path>,
    include_untrusted: bool,
) -> Result<SelinuxAuditReport> {
    let raw = fs::read(log_path)
        .with_context(|| format!("failed to read log file {}", log_path.display()))?;
    let log_text = String::from_utf8_lossy(&raw);

    fs::create_dir_all(out_dir)
        .with_context(|| format!("failed to create output dir {}", out_dir.display()))?;
    let rule_path = out_dir.join("sepolicy.rule");
    let cil_path = out_dir.join("sepolicy.cil");

    let mut rules = RuleMap::new();
    load_existing_rules(&rule_path, &mut rules)?;
    load_existing_rules(&cil_path, &mut rules)?;

    let avc_lines_matched = parse_avc_log_into(&log_text, include_untrusted, &mut rules);
    let (rule_text, cil_text) = format_rules(&rules);

    fs::write(&rule_path, &rule_text)
        .with_context(|| format!("failed to write {}", rule_path.display()))?;
    fs::write(&cil_path, &cil_text)
        .with_context(|| format!("failed to write {}", cil_path.display()))?;

    let mut cil_lines_appended = 0usize;
    if let Some(target_cil) = apply_cil {
        let existing = fs::read_to_string(target_cil)
            .with_context(|| format!("failed to read target CIL {}", target_cil.display()))?;
        let existing_set: BTreeSet<&str> = existing.lines().map(str::trim).collect();
        let mut to_append = String::new();
        for line in cil_text.lines() {
            if !existing_set.contains(line.trim()) {
                to_append.push_str(line);
                to_append.push('\n');
                cil_lines_appended += 1;
            }
        }
        if cil_lines_appended > 0 {
            let mut updated = existing;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(&to_append);
            fs::write(target_cil, updated)
                .with_context(|| format!("failed to write target CIL {}", target_cil.display()))?;
        }
    }

    let report = SelinuxAuditReport {
        avc_lines_matched,
        unique_rules: rules.len(),
        cil_lines_appended,
    };
    info!(
        avc_lines = report.avc_lines_matched,
        unique_rules = report.unique_rules,
        cil_appended = report.cil_lines_appended,
        out = %out_dir.display(),
        "selinux.audit.complete"
    );
    Ok(report)
}

/// Converts SELinux `.te` `allow` rules into Android `.cil` S-expressions.
pub fn te_to_cil(te_rules: &str) -> (String, usize) {
    let mut cil_rules = Vec::new();
    let mut skipped = 0usize;

    for raw_line in te_rules.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 || tokens[0] != "allow" {
            skipped += 1;
            continue;
        }
        let source = tokens[1];
        let Some((target, clazz)) = tokens[2].split_once(':') else {
            skipped += 1;
            continue;
        };
        if target.is_empty() || clazz.is_empty() {
            skipped += 1;
            continue;
        }

        let perms: Vec<String> = if tokens[3].starts_with('{') {
            let body = tokens[3..].join(" ");
            let Some(inner) = body.split('{').nth(1).and_then(|s| s.split('}').next()) else {
                skipped += 1;
                continue;
            };
            inner
                .split_whitespace()
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect()
        } else {
            vec![tokens[3].trim_end_matches(';').to_string()]
        };

        if perms.is_empty() || perms.iter().any(String::is_empty) {
            skipped += 1;
            continue;
        }
        cil_rules.push(format!(
            "(allow {source} {target} ({clazz} ({})))",
            perms.join(" ")
        ));
    }

    let mut out = cil_rules.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, skipped)
}

pub fn run_te2cil(input: &Path, output: Option<&Path>) -> Result<()> {
    let te =
        fs::read_to_string(input).with_context(|| format!("failed to read {}", input.display()))?;
    let (cil, skipped) = te_to_cil(&te);
    let out_path = match output {
        Some(p) => p.to_path_buf(),
        None => input.with_extension("cil"),
    };
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(&out_path, &cil)
        .with_context(|| format!("failed to write {}", out_path.display()))?;
    info!(
        out = %out_path.display(),
        rules = cil.lines().count(),
        skipped,
        "selinux.te2cil.complete"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_merges_and_filters_avc_logs() {
        let log = "\
[   12.345] audit: type=1400 avc:  denied  { read } for pid=100 comm=\"init\" scontext=u:r:init:s0 tcontext=u:object_r:vendor_file:s0 tclass=file permissive=0
[   12.346] audit: type=1400 avc:  denied  { open getattr } for pid=100 comm=\"init\" scontext=u:r:init:s0 tcontext=u:object_r:vendor_file:s0 tclass=file permissive=0
[   12.347] audit: type=1400 avc:  denied  { write } for pid=200 comm=\"app\" scontext=u:r:untrusted_app:s0:c100,c256 tcontext=u:object_r:system_file:s0 tclass=file permissive=0
";
        let mut rules = RuleMap::new();
        let matched = parse_avc_log_into(log, false, &mut rules);
        assert_eq!(matched, 2);
        assert_eq!(rules.len(), 1);
        let (rule_txt, cil_txt) = format_rules(&rules);
        assert_eq!(
            rule_txt,
            "allow init vendor_file file { getattr open read }\n"
        );
        assert_eq!(
            cil_txt,
            "(allow init vendor_file (file (getattr open read)))\n"
        );
    }

    #[test]
    fn deduplicates_across_repeated_runs() {
        let work = std::env::temp_dir().join(format!("opreker_selinux_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work);
        fs::create_dir_all(&work).unwrap();
        let log_path = work.join("audit.log");
        let cil_target = work.join("plat.cil");
        fs::write(
            &log_path,
            "avc:  denied  { read write } for scontext=u:r:hal_audio:s0 tcontext=u:object_r:sysfs:s0 tclass=file\n",
        )
        .unwrap();
        fs::write(&cil_target, "(allow init rootfs (dir (read)))\n").unwrap();

        let r1 = run_selinux_audit(&log_path, &work, Some(&cil_target), false).unwrap();
        assert_eq!(r1.unique_rules, 1);
        assert_eq!(r1.cil_lines_appended, 1);

        let r2 = run_selinux_audit(&log_path, &work, Some(&cil_target), false).unwrap();
        assert_eq!(r2.unique_rules, 1);
        assert_eq!(r2.cil_lines_appended, 0);

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    fn converts_te_rules_to_cil() {
        let te = "\
# comment
allow init vendor_file:file { read open };
allow hal_audio sysfs:file getattr;
";
        let (cil, skipped) = te_to_cil(te);
        assert_eq!(skipped, 0);
        assert_eq!(
            cil,
            "(allow init vendor_file (file (read open)))\n(allow hal_audio sysfs (file (getattr)))\n"
        );
    }
}
