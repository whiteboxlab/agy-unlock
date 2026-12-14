use crate::error::{Result, UnlockError};
use crate::journal;
use serde::Serialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Ide,
    Cli,
    Custom,
}

impl TargetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Ide => "ide",
            TargetKind::Cli => "cli",
            TargetKind::Custom => "custom",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredTarget {
    pub label: String,
    pub kind: TargetKind,
    pub path: PathBuf,
    pub version_hint: Option<String>,
}

/// Resolve final target list from explicit `--target` paths or OS auto-discovery filtered by `only`.
pub fn resolve_targets(
    explicit: &[PathBuf],
    only: Option<TargetKind>,
) -> Result<Vec<DiscoveredTarget>> {
    if !explicit.is_empty() {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for p in explicit {
            if !p.exists() {
                return Err(UnlockError::Config(format!(
                    "target path does not exist: `{}`",
                    p.display()
                )));
            }
            if !p.is_file() {
                return Err(UnlockError::Config(format!(
                    "target path is not a file: `{}`",
                    p.display()
                )));
            }
            let key = journal::normalize_key_path(p);
            if !seen.insert(key) {
                continue;
            }
            let (label, kind) = classify_path(p);
            let version_hint = read_version_hint(p, kind);
            out.push(DiscoveredTarget {
                label,
                kind,
                path: p.clone(),
                version_hint,
            });
        }
        return Ok(out);
    }

    let mut found = discover_all();
    if let Some(filter) = only {
        found.retain(|t| t.kind == filter);
    }
    if found.is_empty() {
        return Err(UnlockError::NoTargets);
    }
    Ok(found)
}

/// Discover installed Antigravity Desktop (`language_server*`) and `agy` CLI executables across
/// Windows, macOS, and Linux without any machine-specific hardcoded paths.
pub fn discover_all() -> Vec<DiscoveredTarget> {
    if std::env::var_os("AGY_UNLOCK_NO_DISCOVER")
        .map(|v| !v.is_empty())
        .unwrap_or(false)
    {
        return Vec::new();
    }
    let mut candidates: Vec<(String, TargetKind, PathBuf)> = Vec::new();

    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            for base in ["antigravity", "Antigravity"] {
                let root = local.join("Programs").join(base);
                candidates.push((
                    "Antigravity Desktop".into(),
                    TargetKind::Ide,
                    root.join("resources").join("bin").join("language_server.exe"),
                ));
                candidates.push((
                    "Antigravity IDE (ext)".into(),
                    TargetKind::Ide,
                    root.join("resources")
                        .join("app")
                        .join("extensions")
                        .join("antigravity")
                        .join("bin")
                        .join("language_server_windows_x64.exe"),
                ));
                candidates.push((
                    "Antigravity CLI (agy)".into(),
                    TargetKind::Cli,
                    local.join(base).join("agy.exe"),
                ));
                candidates.push((
                    "Antigravity CLI (agy)".into(),
                    TargetKind::Cli,
                    root.join("agy.exe"),
                ));
            }
            candidates.push((
                "Antigravity CLI (agy)".into(),
                TargetKind::Cli,
                local.join("Programs").join("agy").join("agy.exe"),
            ));
        }
        if let Some(home) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            candidates.push((
                "Antigravity CLI (agy)".into(),
                TargetKind::Cli,
                home.join(".local").join("bin").join("agy.exe"),
            ));
            candidates.push((
                "Antigravity CLI (agy)".into(),
                TargetKind::Cli,
                home.join(".antigravity").join("bin").join("agy.exe"),
            ));
        }
        if let Some(pf) = std::env::var_os("ProgramFiles").map(PathBuf::from) {
            candidates.push((
                "Antigravity Desktop".into(),
                TargetKind::Ide,
                pf.join("Antigravity")
                    .join("resources")
                    .join("bin")
                    .join("language_server.exe"),
            ));
        }
        for hit in find_all_in_path("agy.exe") {
            candidates.push(("Antigravity CLI (agy)".into(), TargetKind::Cli, hit));
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut app_roots = vec![PathBuf::from("/Applications")];
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            app_roots.push(home.join("Applications"));
            candidates.push((
                "Antigravity CLI (agy)".into(),
                TargetKind::Cli,
                home.join(".local").join("bin").join("agy"),
            ));
            candidates.push((
                "Antigravity CLI (agy)".into(),
                TargetKind::Cli,
                home.join(".antigravity").join("bin").join("agy"),
            ));
        }
        for root in app_roots {
            let app = root.join("Antigravity.app").join("Contents").join("Resources");
            candidates.push((
                "Antigravity Desktop".into(),
                TargetKind::Ide,
                app.join("bin").join("language_server"),
            ));
            for name in ["language_server_macos_arm", "language_server_macos_x64"] {
                candidates.push((
                    "Antigravity IDE (ext)".into(),
                    TargetKind::Ide,
                    app.join("app")
                        .join("extensions")
                        .join("antigravity")
                        .join("bin")
                        .join(name),
                ));
            }
        }
        for p in ["/opt/homebrew/bin/agy", "/usr/local/bin/agy"] {
            candidates.push(("Antigravity CLI (agy)".into(), TargetKind::Cli, PathBuf::from(p)));
        }
        for hit in find_all_in_path("agy") {
            candidates.push(("Antigravity CLI (agy)".into(), TargetKind::Cli, hit));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for root in [
            "/usr/share/antigravity",
            "/opt/antigravity",
            "/opt/Antigravity",
            "/usr/lib/antigravity",
        ] {
            let r = PathBuf::from(root);
            candidates.push((
                "Antigravity Desktop".into(),
                TargetKind::Ide,
                r.join("resources").join("bin").join("language_server"),
            ));
            for name in ["language_server_linux_x64", "language_server_linux_arm"] {
                candidates.push((
                    "Antigravity IDE (ext)".into(),
                    TargetKind::Ide,
                    r.join("resources")
                        .join("app")
                        .join("extensions")
                        .join("antigravity")
                        .join("bin")
                        .join(name),
                ));
            }
        }
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push((
                "Antigravity Desktop".into(),
                TargetKind::Ide,
                home.join(".local")
                    .join("share")
                    .join("antigravity")
                    .join("resources")
                    .join("bin")
                    .join("language_server"),
            ));
            candidates.push((
                "Antigravity CLI (agy)".into(),
                TargetKind::Cli,
                home.join(".local").join("bin").join("agy"),
            ));
        }
        for hit in find_all_in_path("agy") {
            candidates.push(("Antigravity CLI (agy)".into(), TargetKind::Cli, hit));
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (label, kind, raw_path) in candidates {
        if !raw_path.is_file() {
            continue;
        }
        let resolved = fs::canonicalize(&raw_path).unwrap_or(raw_path);
        let key = journal::normalize_key_path(&resolved);
        if !seen.insert(key) {
            continue;
        }
        #[cfg(windows)]
        let display_path = strip_win_verbatim(&resolved);
        #[cfg(not(windows))]
        let display_path = resolved;

        // Sanity filter: skip tiny shell shims (< 1 MiB) when looking for Go binaries on PATH.
        if let Ok(meta) = fs::metadata(&display_path) {
            if meta.len() < 1024 * 1024 {
                continue;
            }
        }
        let version_hint = read_version_hint(&display_path, kind);
        out.push(DiscoveredTarget {
            label,
            kind,
            path: display_path,
            version_hint,
        });
    }
    out
}

fn find_all_in_path(exe_name: &str) -> Vec<PathBuf> {
    let Some(path_env) = std::env::var_os("PATH") else {
        return vec![];
    };
    let mut hits = Vec::new();
    for dir in std::env::split_paths(&path_env) {
        let p = dir.join(exe_name);
        if p.is_file() {
            hits.push(p);
        }
    }
    hits
}

fn classify_path(p: &Path) -> (String, TargetKind) {
    let name = p
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name.starts_with("language_server") {
        ("Antigravity Desktop".into(), TargetKind::Ide)
    } else if name == "agy" || name == "agy.exe" {
        ("Antigravity CLI (agy)".into(), TargetKind::Cli)
    } else {
        (
            format!(
                "Custom ({})",
                p.file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "binary".into())
            ),
            TargetKind::Custom,
        )
    }
}

fn read_version_hint(path: &Path, kind: TargetKind) -> Option<String> {
    if kind == TargetKind::Ide {
        // `<root>/resources/bin/language_server.exe` -> `<root>/version`
        if let Some(root) = path.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
            let ver_file = root.join("version");
            if let Ok(text) = fs::read_to_string(ver_file) {
                let t = text.trim();
                if !t.is_empty() && t.len() <= 64 {
                    return Some(t.to_string());
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn strip_win_verbatim(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}
