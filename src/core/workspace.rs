use crate::repack::status_json;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const WORKSPACE_INDEX_FILE: &str = "workspace.json";
const PROJECT_META_FILE: &str = "project.json";
const PROJECT_SUBDIRS: &[&str] = &["origin", "work", "out", "logs"];
const MAX_RECENT_PROJECTS: usize = 20;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkspaceIndex {
    pub last_project: Option<String>,
    #[serde(default)]
    pub recent_projects: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectMetadata {
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default)]
    pub rom_info: Option<Value>,
    #[serde(default)]
    pub super_size: Option<u64>,
    #[serde(default)]
    pub active_slot: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectFileEntry {
    pub name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkDirEntry {
    pub name: String,
    pub path: PathBuf,
    pub detected_format: Option<String>,
    pub has_baseline: bool,
    pub status: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectScan {
    pub project: ProjectMetadata,
    pub root: PathBuf,
    pub project_dir: PathBuf,
    pub origin: Vec<ProjectFileEntry>,
    pub work: Vec<WorkDirEntry>,
    pub out: Vec<ProjectFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectList {
    pub root: PathBuf,
    pub last_project: Option<String>,
    pub recent_projects: Vec<String>,
    pub projects: Vec<ProjectMetadata>,
}

/// Returns the default projects root directory:
/// `$OPREKER_PROJECTS_DIR`, else `$XDG_DATA_HOME/opreker/projects`,
/// else `$HOME/.local/share/opreker/projects` (or `%LOCALAPPDATA%\opreker\projects` /
/// `%USERPROFILE%\.local\share\opreker\projects` on Windows), else `<temp_dir>/opreker_projects`.
pub fn default_projects_root() -> PathBuf {
    if let Some(dir) = std::env::var_os("OPREKER_PROJECTS_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("opreker").join("projects");
    }
    #[cfg(windows)]
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA")
        && !local_app_data.is_empty()
    {
        return PathBuf::from(local_app_data)
            .join("opreker")
            .join("projects");
    }
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("opreker")
            .join("projects");
    }
    #[cfg(windows)]
    if let Some(profile) = std::env::var_os("USERPROFILE")
        && !profile.is_empty()
    {
        return PathBuf::from(profile)
            .join(".local")
            .join("share")
            .join("opreker")
            .join("projects");
    }
    std::env::temp_dir().join("opreker_projects")
}

fn resolve_root(root: Option<&Path>) -> PathBuf {
    root.map(Path::to_path_buf)
        .unwrap_or_else(default_projects_root)
}

fn validate_project_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        bail!("invalid project name: {name:?}");
    }
    Ok(())
}

fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn load_workspace_index(root: &Path) -> Result<WorkspaceIndex> {
    let path = root.join(WORKSPACE_INDEX_FILE);
    if !path.is_file() {
        return Ok(WorkspaceIndex::default());
    }
    let bytes = fs::read(&path).with_context(|| format!("failed to read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("failed to parse {}", path.display()))
}

fn save_workspace_index(root: &Path, index: &WorkspaceIndex) -> Result<()> {
    fs::create_dir_all(root)
        .with_context(|| format!("failed to create projects root {}", root.display()))?;
    let path = root.join(WORKSPACE_INDEX_FILE);
    let json = serde_json::to_vec_pretty(index)?;
    fs::write(&path, json).with_context(|| format!("failed to write {}", path.display()))
}

fn record_recent_project(index: &mut WorkspaceIndex, name: &str) {
    index.last_project = Some(name.to_string());
    index.recent_projects.retain(|n| n != name);
    index.recent_projects.insert(0, name.to_string());
    index.recent_projects.truncate(MAX_RECENT_PROJECTS);
}

fn load_project_meta(project_dir: &Path) -> Result<ProjectMetadata> {
    let meta_path = project_dir.join(PROJECT_META_FILE);
    if !meta_path.is_file() {
        bail!("project metadata not found at {}", meta_path.display());
    }
    let bytes =
        fs::read(&meta_path).with_context(|| format!("failed to read {}", meta_path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse {}", meta_path.display()))
}

fn save_project_meta(project_dir: &Path, meta: &ProjectMetadata) -> Result<()> {
    let meta_path = project_dir.join(PROJECT_META_FILE);
    let json = serde_json::to_vec_pretty(meta)?;
    fs::write(&meta_path, json).with_context(|| format!("failed to write {}", meta_path.display()))
}

/// Initialize a new project directory under `root` (or the default projects root).
pub fn init_project(
    name: &str,
    root: Option<&Path>,
    rom_info: Option<Value>,
    super_size: Option<u64>,
    active_slot: Option<String>,
) -> Result<ProjectMetadata> {
    validate_project_name(name)?;
    let root_dir = resolve_root(root);
    let project_dir = root_dir.join(name);
    if project_dir.join(PROJECT_META_FILE).is_file() {
        bail!(
            "project '{name}' already exists at {}",
            project_dir.display()
        );
    }

    fs::create_dir_all(&project_dir)
        .with_context(|| format!("failed to create {}", project_dir.display()))?;
    for sub in PROJECT_SUBDIRS {
        fs::create_dir_all(project_dir.join(sub))?;
    }

    let now = now_utc_iso8601();
    let meta = ProjectMetadata {
        name: name.to_string(),
        created_at: now.clone(),
        updated_at: now,
        rom_info,
        super_size,
        active_slot,
    };
    save_project_meta(&project_dir, &meta)?;

    let mut index = load_workspace_index(&root_dir)?;
    record_recent_project(&mut index, name);
    save_workspace_index(&root_dir, &index)?;

    Ok(meta)
}

/// List all projects in `root` (or the default projects root) along with workspace history.
pub fn list_projects(root: Option<&Path>) -> Result<ProjectList> {
    let root_dir = resolve_root(root);
    let index = load_workspace_index(&root_dir)?;
    let mut projects = Vec::new();

    if root_dir.is_dir() {
        for entry in fs::read_dir(&root_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir()
                && path.join(PROJECT_META_FILE).is_file()
                && let Ok(meta) = load_project_meta(&path)
            {
                projects.push(meta);
            }
        }
    }

    projects.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(ProjectList {
        root: root_dir,
        last_project: index.last_project,
        recent_projects: index.recent_projects,
        projects,
    })
}

/// Open an existing project, updating `updated_at` and `workspace.json` recents.
pub fn open_project(name: &str, root: Option<&Path>) -> Result<ProjectMetadata> {
    validate_project_name(name)?;
    let root_dir = resolve_root(root);
    let project_dir = root_dir.join(name);
    let mut meta = load_project_meta(&project_dir)?;

    for sub in PROJECT_SUBDIRS {
        let sub_path = project_dir.join(sub);
        if !sub_path.exists() {
            fs::create_dir_all(&sub_path)?;
        }
    }

    meta.updated_at = now_utc_iso8601();
    save_project_meta(&project_dir, &meta)?;

    let mut index = load_workspace_index(&root_dir)?;
    record_recent_project(&mut index, name);
    save_workspace_index(&root_dir, &index)?;

    Ok(meta)
}

fn collect_files(dir: &Path) -> Result<Vec<ProjectFileEntry>> {
    let mut files = Vec::new();
    if !dir.is_dir() {
        return Ok(files);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() {
            let size_bytes = entry.metadata()?.len();
            let name = entry.file_name().to_string_lossy().into_owned();
            files.push(ProjectFileEntry {
                name,
                path,
                size_bytes,
            });
        }
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(files)
}

fn detect_work_format(subdir: &Path, status: Option<&Value>) -> Option<String> {
    if let Some(mode) = status.and_then(|v| v.get("mode")).and_then(|v| v.as_str()) {
        return Some(mode.to_string());
    }
    let config_dir = subdir.join("config");
    if config_dir.join("super_layout.json").is_file() {
        return Some("super_unpacked".to_string());
    }
    const MARKERS: &[(&str, &str)] = &[
        ("boot.json", "boot_unpacked"),
        ("dtbo.json", "dtbo_unpacked"),
        ("logo.json", "logo_unpacked"),
        ("kdz.json", "kdz_unpacked"),
        ("dz.json", "dz_unpacked"),
        ("amlogic.json", "amlogic_unpacked"),
        ("rockchip.json", "rockchip_unpacked"),
        ("romfs.json", "romfs_unpacked"),
    ];
    for &(file, label) in MARKERS {
        if config_dir.join(file).is_file() {
            return Some(label.to_string());
        }
    }
    None
}

/// Scan a project's `origin/`, `work/`, and `out/` directories.
pub fn scan_project(name: &str, root: Option<&Path>) -> Result<ProjectScan> {
    validate_project_name(name)?;
    let root_dir = resolve_root(root);
    let project_dir = root_dir.join(name);
    let project = load_project_meta(&project_dir)?;

    let origin = collect_files(&project_dir.join("origin"))?;
    let out = collect_files(&project_dir.join("out"))?;

    let mut work = Vec::new();
    let work_root = project_dir.join("work");
    if work_root.is_dir() {
        for entry in fs::read_dir(&work_root)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                let dir_name = entry.file_name().to_string_lossy().into_owned();
                let has_baseline = path.join("config").join("baseline.json").is_file();
                let status = status_json(&path).ok();
                let detected_format = detect_work_format(&path, status.as_ref());
                work.push(WorkDirEntry {
                    name: dir_name,
                    path,
                    detected_format,
                    has_baseline,
                    status,
                });
            }
        }
    }
    work.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(ProjectScan {
        project,
        root: root_dir,
        project_dir,
        origin,
        work,
        out,
    })
}

/// Delete a project directory and remove it from `workspace.json` recents.
pub fn delete_project(name: &str, root: Option<&Path>) -> Result<()> {
    validate_project_name(name)?;
    let root_dir = resolve_root(root);
    let project_dir = root_dir.join(name);
    if !project_dir.exists() {
        bail!(
            "project '{name}' does not exist at {}",
            project_dir.display()
        );
    }

    fs::remove_dir_all(&project_dir)
        .with_context(|| format!("failed to remove {}", project_dir.display()))?;

    let mut index = load_workspace_index(&root_dir)?;
    index.recent_projects.retain(|n| n != name);
    if index.last_project.as_deref() == Some(name) {
        index.last_project = index.recent_projects.first().cloned();
    }
    save_workspace_index(&root_dir, &index)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::temp::TempDir;

    #[test]
    fn project_lifecycle_and_scan() {
        let tmp = TempDir::new("workspace_test").unwrap();
        let root = tmp.path();

        let meta = init_project(
            "test_rom",
            Some(root),
            None,
            Some(8_589_934_592),
            Some("a".into()),
        )
        .unwrap();
        assert_eq!(meta.name, "test_rom");
        assert_eq!(meta.super_size, Some(8_589_934_592));
        assert_eq!(meta.active_slot.as_deref(), Some("a"));

        let proj_dir = root.join("test_rom");
        assert!(proj_dir.join("origin").is_dir());
        assert!(proj_dir.join("work").is_dir());
        assert!(proj_dir.join("out").is_dir());
        assert!(proj_dir.join("logs").is_dir());
        assert!(proj_dir.join("project.json").is_file());

        // Duplicate init should fail.
        assert!(init_project("test_rom", Some(root), None, None, None).is_err());

        // Add files to origin/ and out/, and a work/ subdir.
        fs::write(proj_dir.join("origin/super.img"), b"12345").unwrap();
        fs::write(proj_dir.join("out/super-repacked.img"), b"123").unwrap();
        let work_boot = proj_dir.join("work/boot");
        fs::create_dir_all(work_boot.join("config")).unwrap();
        fs::write(work_boot.join("config/boot.json"), b"{}").unwrap();

        let scan = scan_project("test_rom", Some(root)).unwrap();
        assert_eq!(scan.origin.len(), 1);
        assert_eq!(scan.origin[0].name, "super.img");
        assert_eq!(scan.origin[0].size_bytes, 5);
        assert_eq!(scan.out.len(), 1);
        assert_eq!(scan.out[0].size_bytes, 3);
        assert_eq!(scan.work.len(), 1);
        assert_eq!(
            scan.work[0].detected_format.as_deref(),
            Some("boot_unpacked")
        );
        assert!(!scan.work[0].has_baseline);
        assert!(scan.work[0].status.is_some());

        let _opened = open_project("test_rom", Some(root)).unwrap();
        let list = list_projects(Some(root)).unwrap();
        assert_eq!(list.last_project.as_deref(), Some("test_rom"));
        assert_eq!(list.projects.len(), 1);

        delete_project("test_rom", Some(root)).unwrap();
        let list_after = list_projects(Some(root)).unwrap();
        assert!(list_after.projects.is_empty());
        assert!(list_after.last_project.is_none());
    }

    #[test]
    fn rejects_invalid_project_names() {
        let tmp = TempDir::new("workspace_invalid").unwrap();
        for bad in ["", ".", "..", "a/b", "a\\b"] {
            assert!(init_project(bad, Some(tmp.path()), None, None, None).is_err());
        }
    }
}
