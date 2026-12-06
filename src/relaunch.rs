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
}

#[derive(Debug, Clone, Serialize)]
pub struct RelaunchOutcome {
    pub mode: String,
    pub patched_count: usize,
    pub skipped_count: usize,
    pub relaunched_app: Option<String>,
    pub cdp_enabled: bool,
    pub detail: String,
}

/// Spawn a completely detached background worker running `agy-unlock relaunch --worker ...`
/// so it survives shutting down Antigravity / the parent IDE terminal or sidecar host.
pub fn spawn_detached_relaunch(
    wait_ms: u64,
    enable_cdp: bool,
    allow_partial: bool,
    force: bool,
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

/// Close Antigravity Desktop + lingering `language_server` processes, apply the saved (or specified)
/// patch profile, and relaunch Antigravity Desktop cleanly.
pub fn run_relaunch(opts: &RelaunchOptions) -> Result<RelaunchOutcome> {
    let mut state = journal::load_state()?;
    let profile = opts
        .profile
        .clone()
        .or_else(|| state.saved_profile.clone())
        .unwrap_or_default();
    profile.validate()?;

    // Persist profile before detaching so the background worker uses the exact requested settings.
    if opts.profile.is_some() {
        state.saved_profile = Some(profile.clone());
        journal::save_state(&state)?;
    }

    let cdp = opts.enable_cdp || state.preserve_cdp || detect_cdp_active();
    let mut launch_args = opts.extra_args.clone();
    if launch_args.is_empty() {
        launch_args = state.extra_launch_args.clone();
    }

    // If invoked directly from inside an Antigravity-hosted terminal/sidecar, self-detach so
    // stopping Antigravity does not kill us mid-patch!
    let targets = discovery::discover_all();
    let inside_ide = targets.iter().any(|t| {
        t.kind == TargetKind::Ide
            && process::find_locking_processes(&t.path)
                .iter()
                .any(|p| p.is_ancestor_or_self)
    });

    if !opts.worker && inside_ide {
        spawn_detached_relaunch(
            opts.wait_ms.max(800),
            cdp,
            opts.allow_partial || state.allow_partial,
            opts.force,
            &launch_args,
        )?;
        return Ok(RelaunchOutcome {
            mode: "detached".into(),
            patched_count: 0,
            skipped_count: 0,
            relaunched_app: discover_desktop_app().map(|p| p.to_string_lossy().into_owned()),
            cdp_enabled: cdp,
            detail: "spawned detached worker; Antigravity will restart in a moment".into(),
        });
    }

    if opts.wait_ms > 0 {
        std::thread::sleep(Duration::from_millis(opts.wait_ms));
    }

    let app_exe = discover_desktop_app();
    stop_desktop_app();

    // Wait briefly for `language_server` handles to release; stop lingering background children.
    for t in &targets {
        if t.kind == TargetKind::Ide {
            wait_or_stop_lockers(&t.path, 6000);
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
    let mut last_err: Option<String> = None;

    for t in &targets {
        let aopts = ApplyOptions {
            dry_run: false,
            allow_partial,
            full_backup: opts.full_backup,
            defer_if_locked: true,
            kill_blockers: t.kind == TargetKind::Ide,
            force_kill_self: false,
            force: opts.force,
        };
        match engine::apply_patch(&t.path, &profile, &specs, &aopts) {
            Ok(out) => {
                if matches!(out.status.as_str(), "patched" | "repatched") {
                    patched_count += 1;
                } else {
                    skipped_count += 1;
                }
            }
            Err(e) => {
                last_err = Some(format!("{}: {e}", t.label));
            }
        }
    }

    // Always try to bring Antigravity back up even if a rule drifted so user isn't left stranded.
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

    if let Some(err_msg) = last_err {
        return Err(UnlockError::Validation(err_msg));
    }

    Ok(RelaunchOutcome {
        mode: "completed".into(),
        patched_count,
        skipped_count,
        relaunched_app,
        cdp_enabled: cdp,
        detail: format!("patched {patched_count} target(s), {skipped_count} unchanged"),
    })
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
        // Fallback relative to discovered language_server.exe: <root>/resources/bin/language_server.exe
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

/// Detect whether the user runs Antigravity with a local CDP port (e.g. for `agy-capsule`).
pub fn detect_cdp_active() -> bool {
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            if appdata.join("Antigravity").join("DevToolsActivePort").is_file() {
                return true;
            }
        }
        if let Some(home) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
            if home
                .join(".gemini")
                .join("config")
                .join("plugins")
                .join("agy-capsule")
                .is_dir()
            {
                return true;
            }
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .map(|h| {
                let b = PathBuf::from(h);
                b.join("Library/Application Support/Antigravity/DevToolsActivePort")
                    .is_file()
                    || b.join(".gemini/config/plugins/agy-capsule").is_dir()
            })
            .unwrap_or(false)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::env::var_os("HOME")
            .map(|h| {
                let b = PathBuf::from(h);
                b.join(".config/Antigravity/DevToolsActivePort").is_file()
                    || b.join(".gemini/config/plugins/agy-capsule").is_dir()
            })
            .unwrap_or(false)
    }
}

fn stop_desktop_app() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // Try graceful close first, then force remaining UI processes after brief pause.
        let _ = Command::new("taskkill")
            .args(["/IM", "Antigravity.exe"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        std::thread::sleep(Duration::from_millis(1200));
        let _ = Command::new("taskkill")
            .args(["/F", "/IM", "Antigravity.exe"])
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
        let _ = Command::new("pkill").args(["-f", "Antigravity.app/Contents/MacOS"]).status();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("pkill").args(["-TERM", "-x", "antigravity"]).status();
        std::thread::sleep(Duration::from_millis(1000));
    }
}

fn wait_or_stop_lockers(path: &Path, timeout_ms: u64) {
    let steps = (timeout_ms / 200).max(1);
    for i in 0..steps {
        if process::probe_writable(path) {
            return;
        }
        if i == 5 {
            // Stop lingering background language_server child helpers (e.g. `multicall schedule`).
            let blockers = process::find_locking_processes(path);
            let _ = process::terminate_blockers(&blockers, false);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn launch_desktop_app(app: &Path, cdp: bool, extra_args: &[String]) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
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
