use crate::discovery::{self, TargetKind};
use crate::engine::{self, ApplyOptions};
use crate::error::{Result, UnlockError};
use crate::journal;
use crate::process;
use crate::rules::{self, PatchProfile};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct RelaunchOptions {
    pub profile: Option<PatchProfile>,
    pub rules_override: Option<PathBuf>,
    pub allow_partial: bool,
    pub full_backup: bool,
    pub wait_ms: u64,
    pub enable_cdp: bool,
    pub extra_args: Vec<String>,
    pub worker: bool,
    pub no_start: bool,
    pub quiet: bool,
    pub force: bool,
    /// When true, restore original vendor-signed binaries instead of applying patches.
    pub restore: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RelaunchOutcome {
    pub mode: String,
    pub patched_count: usize,
    pub skipped_count: usize,
    pub relaunched_app: Option<String>,
    pub cdp_enabled: bool,
    pub restored: bool,
    pub detail: String,
}

/// Spawn a completely detached background worker running `agy-unlock relaunch --worker ...`
/// so it survives shutting down Antigravity / the parent IDE terminal or sidecar host.
pub fn spawn_detached_relaunch(
    wait_ms: u64,
    enable_cdp: bool,
    allow_partial: bool,
    force: bool,
    restore: bool,
    extra_args: &[String],
) -> Result<()> {
    let exe = std::env::current_exe()
        .map_err(|e| UnlockError::Config(format!("cannot locate agy-unlock binary: {e}")))?;

    let mut cmd = Command::new(&exe);
    cmd.args(["relaunch", "--worker", "--quiet", "--wait-ms", &wait_ms.to_string()]);
    if enable_cdp {
        cmd.arg("--cdp");
    }
    if allow_partial {
        cmd.arg("--allow-partial");
    }
    if force {
        cmd.arg("--force");
    }
    if restore {
        cmd.arg("--restore");
    }
    for a in extra_args {
        cmd.arg("--app-arg").arg(a);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }

    cmd.spawn()
        .map_err(|e| UnlockError::Config(format!("failed spawning detached relaunch worker: {e}")))?;
    Ok(())
}

/// Close Antigravity Desktop + lingering `language_server` processes (with multi-process retry and
/// exact error preservation), apply or restore patches, and reopen Antigravity cleanly.
pub fn run_relaunch(opts: &RelaunchOptions) -> Result<RelaunchOutcome> {
    let mut state = journal::load_state()?;
    let profile = opts
        .profile
        .clone()
        .or_else(|| state.saved_profile.clone())
        .unwrap_or_default();
    if !opts.restore {
        profile.validate()?;
        if opts.profile.is_some() {
            state.saved_profile = Some(profile.clone());
            journal::save_state(&state)?;
        }
    }

    let cdp = opts.enable_cdp || state.preserve_cdp || detect_cdp_active();
    let mut launch_args = opts.extra_args.clone();
    if launch_args.is_empty() {
        launch_args = state.extra_launch_args.clone();
    }

    // If invoked directly from inside an Antigravity-hosted terminal or sidecar, self-detach so
    // stopping Antigravity does not terminate us mid-patch.
    let targets = discovery::discover_all();
    let inside_ide = targets.iter().any(|t| {
        t.kind == TargetKind::Ide
            && process::find_locking_processes(&t.path)
                .iter()
                .any(|p| p.is_ancestor_or_self)
    });

    if !opts.worker && inside_ide {
        spawn_detached_relaunch(
            opts.wait_ms.max(600),
            cdp,
            opts.allow_partial || state.allow_partial,
            opts.force,
            opts.restore,
            &launch_args,
        )?;
        return Ok(RelaunchOutcome {
            mode: "detached".into(),
            patched_count: 0,
            skipped_count: 0,
            relaunched_app: discover_desktop_app().map(|p| p.to_string_lossy().into_owned()),
            cdp_enabled: cdp,
            restored: opts.restore,
            detail: "spawned detached worker; Antigravity will restart in a moment".into(),
        });
    }

    if opts.wait_ms > 0 {
        std::thread::sleep(Duration::from_millis(opts.wait_ms));
    }

    let app_exe = discover_desktop_app();
    stop_desktop_app();

    // Wait for all `language_server` instances (including background `multicall schedule` children)
    // to exit and release their Windows image mapping before copying/replacing.
    for t in &targets {
        if t.kind == TargetKind::Ide {
            wait_or_stop_lockers(&t.path, 10_000);
        }
    }

    let rules_path = opts
        .rules_override
        .clone()
        .or_else(|| state.rules_override_path.clone().map(PathBuf::from));
    let specs = rules::load_rules(rules_path.as_deref())?;
    let allow_partial = opts.allow_partial || state.allow_partial;

    let mut patched_count = 0usize;
    let mut skipped_count = 0usize;
    let mut last_err: Option<UnlockError> = None;

    for t in &targets {
        if opts.restore {
            match retry_on_lock(&t.path, t.kind == TargetKind::Ide, || {
                engine::restore_binary(&t.path, false, false, t.kind == TargetKind::Ide)
            }) {
                Ok(out) => {
                    if out.status == "restored" {
                        patched_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                }
                Err(UnlockError::Journal(_)) => {
                    skipped_count += 1;
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
            continue;
        }

        let aopts = ApplyOptions {
            dry_run: false,
            allow_partial,
            full_backup: opts.full_backup,
            defer_if_locked: false,
            kill_blockers: t.kind == TargetKind::Ide,
            force_kill_self: false,
            force: opts.force,
        };
        match retry_on_lock(&t.path, t.kind == TargetKind::Ide, || {
            engine::apply_patch(&t.path, &profile, &specs, &aopts)
        }) {
            Ok(out) => {
                if matches!(out.status.as_str(), "patched" | "repatched" | "restored-to-stock") {
                    patched_count += 1;
                } else {
                    skipped_count += 1;
                }
            }
            Err(err) => {
                if t.kind == TargetKind::Cli && matches!(err, UnlockError::FileLocked(_)) {
                    // Do not fail Desktop relaunch if a separate `agy` terminal session is running.
                    if let Ok(sha) = journal::sha256_file(&t.path) {
                        let _ = journal::set_pending(&t.path, &sha, "agy CLI running during relaunch");
                    }
                    skipped_count += 1;
                } else {
                    last_err = Some(err);
                }
            }
        }
    }

    // Clear auto-relaunch loop token once we succeeded on restore or update so fresh upgrades work.
    if last_err.is_none() && patched_count > 0 {
        if let Ok(mut st) = journal::load_state() {
            if opts.restore {
                st.last_notified_patched_sha256 = None;
            }
            st.last_auto_relaunch_sha256 = None;
            let _ = journal::save_state(&st);
        }
    }

    // Always bring Antigravity back up even if patching returned an error so user isn't left stranded.
    let relaunched_app = if !opts.no_start {
        if let Some(ref app) = app_exe {
            let _ = launch_desktop_app(app, cdp, &launch_args);
            Some(app.to_string_lossy().into_owned())
        } else {
            None
        }
    } else {
        None
    };

    // Preserve the exact `UnlockError` variant (never mislabel `FileLocked` as `Validation`!).
    if let Some(err) = last_err {
        return Err(err);
    }

    Ok(RelaunchOutcome {
        mode: "completed".into(),
        patched_count,
        skipped_count,
        relaunched_app,
        cdp_enabled: cdp,
        restored: opts.restore,
        detail: if opts.restore {
            format!("restored {patched_count} target(s), {skipped_count} unchanged")
        } else {
            format!("patched {patched_count} target(s), {skipped_count} unchanged")
        },
    })
}

/// Retry transient `FileLocked` (`ERROR_ACCESS_DENIED` / `ERROR_SHARING_VIOLATION`) while Windows
/// releases `SEC_IMAGE` mappings or a lingering child `language_server` finishes exiting.
fn retry_on_lock<T, F>(path: &Path, kill_lingering: bool, mut op: F) -> Result<T>
where
    F: FnMut() -> Result<T>,
{
    let max_attempts = if kill_lingering { 6 } else { 2 };
    for attempt in 0..max_attempts {
        match op() {
            Ok(val) => return Ok(val),
            Err(UnlockError::FileLocked(msg)) if attempt + 1 < max_attempts => {
                let _ = msg;
                if kill_lingering {
                    let blockers = process::find_locking_processes(path);
                    let _ = process::terminate_blockers(&blockers, false);
                }
                std::thread::sleep(Duration::from_millis(450));
            }
            Err(other) => return Err(other),
        }
    }
    op()
}

/// Discover the main Antigravity Desktop GUI executable (not `language_server`).
pub fn discover_desktop_app() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            for base in ["antigravity", "Antigravity"] {
                let p = local.join("Programs").join(base).join("Antigravity.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        if let Some(pf) = std::env::var_os("ProgramFiles").map(PathBuf::from) {
            let p = pf.join("Antigravity").join("Antigravity.exe");
            if p.is_file() {
                return Some(p);
            }
        }
        for t in discovery::discover_all() {
            if t.kind == TargetKind::Ide {
                if let Some(root) = t.path.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
                    let p = root.join("Antigravity.exe");
                    if p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        for p in [
            PathBuf::from("/Applications/Antigravity.app"),
            std::env::var_os("HOME")
                .map(|h| PathBuf::from(h).join("Applications/Antigravity.app"))
                .unwrap_or_default(),
        ] {
            if p.exists() {
                return Some(p);
            }
        }
        None
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for p in [
            "/usr/bin/antigravity",
            "/usr/share/antigravity/antigravity",
            "/opt/antigravity/antigravity",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Some(pb);
            }
        }
        None
    }
}

/// Return path to Antigravity's Electron `DevToolsActivePort` file.
pub fn devtools_active_port_path() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .map(|a| PathBuf::from(a).join("Antigravity").join("DevToolsActivePort"))
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME").map(|h| {
            PathBuf::from(h)
                .join("Library/Application Support/Antigravity/DevToolsActivePort")
        })
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(|x| PathBuf::from(x).join("Antigravity/DevToolsActivePort"))
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(|h| PathBuf::from(h).join(".config/Antigravity/DevToolsActivePort"))
            })
    }
}

/// Detect whether the user runs Antigravity with a local loopback CDP port.
pub fn detect_cdp_active() -> bool {
    if devtools_active_port_path().map_or(false, |p| p.is_file()) {
        return true;
    }
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE").map(PathBuf::from);
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME").map(PathBuf::from);
    home.map_or(false, |h| {
        h.join(".gemini/config/plugins/agy-capsule").is_dir()
    })
}

fn stop_desktop_app() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = Command::new("taskkill")
            .args(["/IM", "Antigravity.exe"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        std::thread::sleep(Duration::from_millis(1200));
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/IM", "Antigravity.exe"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("osascript")
            .args(["-e", "tell application \"Antigravity\" to quit"])
            .status();
        std::thread::sleep(Duration::from_millis(1200));
        let _ = Command::new("pkill")
            .args(["-f", "Antigravity.app/Contents/MacOS"])
            .status();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("pkill")
            .args(["-TERM", "-x", "antigravity"])
            .status();
        std::thread::sleep(Duration::from_millis(1000));
    }
}

fn wait_or_stop_lockers(path: &Path, timeout_ms: u64) {
    let steps = (timeout_ms / 250).max(1);
    for i in 0..steps {
        let blockers = process::find_locking_processes(path);
        if blockers.is_empty() && process::probe_writable(path) {
            return;
        }
        // Repeatedly sweep lingering non-ancestor `language_server` children (e.g. `multicall schedule`).
        if !blockers.is_empty() && (i == 2 || i % 6 == 0) {
            let _ = process::terminate_blockers(&blockers, false);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn launch_desktop_app(app: &Path, cdp: bool, extra_args: &[String]) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        // Launching via the user's pinned/StartMenu `.lnk` preserves the Windows Shell
        // `AppUserModelID` (AUMID) so Windows 11 merges the reopened window cleanly onto
        // the existing pinned taskbar icon instead of spawning a duplicate icon.
        if extra_args.is_empty() {
            if let Some(lnk) = find_preferred_shortcut(cdp) {
                if Command::new("explorer.exe")
                    .arg(&lnk)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
                    .is_ok()
                {
                    return Ok(());
                }
            }
        }

        // Canonicalize path casing so direct spawn matches Windows taskbar association better.
        let launch_exe = std::fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
        let launch_str = launch_exe.to_string_lossy();
        let clean_exe = PathBuf::from(launch_str.strip_prefix(r"\\?\").unwrap_or(&launch_str));
        let mut cmd = Command::new(&clean_exe);
        if cdp {
            cmd.args([
                "--remote-debugging-port=0",
                "--remote-debugging-address=127.0.0.1",
            ]);
        }
        cmd.args(extra_args);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
        cmd.spawn()?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("open");
        cmd.arg("-a").arg(app);
        if cdp || !extra_args.is_empty() {
            cmd.arg("--args");
            if cdp {
                cmd.args([
                    "--remote-debugging-port=0",
                    "--remote-debugging-address=127.0.0.1",
                ]);
            }
            cmd.args(extra_args);
        }
        cmd.spawn()?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut cmd = Command::new(app);
        if cdp {
            cmd.args([
                "--remote-debugging-port=0",
                "--remote-debugging-address=127.0.0.1",
            ]);
        }
        cmd.args(extra_args);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn()?;
        Ok(())
    }
}

/// Locate the user's pinned taskbar / Start Menu / Desktop `.lnk` for Antigravity.
/// When `require_cdp` is true, only returns a shortcut whose binary `.lnk` payload already
/// contains `--remote-debugging-port` so we never lose CDP (e.g. `agy-capsule` compatibility).
#[cfg(windows)]
fn find_preferred_shortcut(require_cdp: bool) -> Option<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
        dirs.push(
            appdata
                .join("Microsoft")
                .join("Internet Explorer")
                .join("Quick Launch")
                .join("User Pinned")
                .join("TaskBar"),
        );
        dirs.push(
            appdata
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs"),
        );
        dirs.push(
            appdata
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Antigravity"),
        );
    }
    if let Some(home) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        dirs.push(home.join("Desktop"));
    }

    let utf16_needle: Vec<u8> = "--remote-debugging-port"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let ascii_needle = b"--remote-debugging-port";

    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().map(|s| s.to_string_lossy().to_ascii_lowercase()) else {
                continue;
            };
            if !name.ends_with(".lnk") || !name.contains("antigravity") {
                continue;
            }
            if !require_cdp {
                return Some(p);
            }
            if let Ok(raw) = std::fs::read(&p) {
                if raw.windows(utf16_needle.len()).any(|w| w == utf16_needle.as_slice())
                    || raw.windows(ascii_needle.len()).any(|w| w == ascii_needle)
                {
                    return Some(p);
                }
            }
        }
    }
    None
}
