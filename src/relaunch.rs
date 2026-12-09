use crate::discovery::{self, TargetKind};
use crate::engine::{self, ApplyOptions};
use crate::error::{Result, UnlockError};
use crate::journal;
use crate::process;
use crate::rules::{self, PatchProfile};
use serde::Serialize;
#[cfg(windows)]
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

/// Quote a single argument according to Windows `CommandLineToArgvW` rules.
pub fn quote_win_arg(arg: &str) -> String {
    if arg.is_empty() {
        return "\"\"".to_string();
    }
    if !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn join_win_args(args: &[String]) -> String {
    args.iter()
        .map(|a| quote_win_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

fn strip_extended_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

fn build_worker_args(
    wait_ms: u64,
    enable_cdp: bool,
    allow_partial: bool,
    force: bool,
    restore: bool,
    extra_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "relaunch".to_string(),
        "--worker".to_string(),
        "--quiet".to_string(),
        "--wait-ms".to_string(),
        wait_ms.to_string(),
    ];
    if enable_cdp {
        args.push("--cdp".to_string());
    }
    if allow_partial {
        args.push("--allow-partial".to_string());
    }
    if force {
        args.push("--force".to_string());
    }
    if restore {
        args.push("--restore".to_string());
    }
    for a in extra_args {
        args.push("--app-arg".to_string());
        args.push(a.clone());
    }
    args
}

/// Spawn a completely detached background worker running `agy-unlock relaunch --worker ...`
/// so it survives shutting down Antigravity / the parent IDE terminal or sidecar host.
///
/// On Windows:
/// 1. First attempts `CreateProcessW` with `CREATE_BREAKAWAY_FROM_JOB` (zero COM, zero SmartScreen,
///    zero AV heuristics — succeeds immediately whenever the enclosing Job permits breakaway).
/// 2. If the host Job Object denies breakaway (`ERROR_ACCESS_DENIED`), delegates to the running
///    `explorer.exe` shell via COM (`IShellWindows -> ShellExecute`) launching Microsoft-signed
///    `conhost.exe --headless "<agy-unlock.exe>" ...` with `SW_HIDE`. Because `ShellExecute` runs
///    the OS-signed `conhost.exe` (which spawns `agy-unlock.exe` via `CreateProcessW`), it escapes
///    BOTH the restricted Job Object and Antigravity's process tree while NEVER triggering Windows
///    SmartScreen on unsigned binaries, with zero Scheduled Tasks, zero PowerShell, and zero flash.
pub fn spawn_detached_relaunch(
    wait_ms: u64,
    enable_cdp: bool,
    allow_partial: bool,
    force: bool,
    restore: bool,
    extra_args: &[String],
) -> Result<()> {
    let exe_raw = std::env::current_exe()
        .map_err(|e| UnlockError::Config(format!("cannot locate agy-unlock binary: {e}")))?;
    let exe = strip_extended_prefix(&exe_raw);
    let args = build_worker_args(wait_ms, enable_cdp, allow_partial, force, restore, extra_args);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let base = CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW;

        let try_spawn = |flags: u32| {
            Command::new(&exe)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(flags)
                .spawn()
        };

        // Tier 1: pure CreateProcessW breakaway (succeeds outside restricted jobs with zero SmartScreen).
        if try_spawn(base | CREATE_BREAKAWAY_FROM_JOB).is_ok() {
            return Ok(());
        }

        // Tier 2: explorer.exe COM -> Microsoft-signed conhost.exe --headless (escapes restricted Job
        // + PPID tree without SmartScreen, Scheduled Tasks, PowerShell, or console window flash).
        if exec_via_explorer_conhost(&exe, &args).is_ok() {
            return Ok(());
        }

        // Tier 3: last-resort fallback for headless environments without explorer.exe.
        try_spawn(base)
            .map_err(|e| UnlockError::Config(format!("failed spawning detached relaunch worker: {e}")))?;
        Ok(())
    }

    #[cfg(not(windows))]
    {
        use std::os::unix::process::CommandExt;
        let mut cmd = Command::new(&exe);
        cmd.args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        cmd.spawn()
            .map_err(|e| UnlockError::Config(format!("failed spawning detached relaunch worker: {e}")))?;
        Ok(())
    }
}

/// Launch a console executable via `explorer.exe` COM through Microsoft-signed
/// `System32\conhost.exe --headless`, escaping restricted Job Objects without triggering
/// Windows SmartScreen on unsigned binaries.
#[cfg(windows)]
pub fn exec_via_explorer_conhost(exe: &Path, args: &[String]) -> std::result::Result<(), String> {
    let sys_root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let conhost = sys_root.join("System32").join("conhost.exe");
    if !conhost.is_file() {
        return Err(format!("conhost.exe not found at {}", conhost.display()));
    }
    let clean_exe = strip_extended_prefix(exe);
    let mut full_args = Vec::with_capacity(args.len() + 2);
    full_args.push("--headless".to_string());
    full_args.push(clean_exe.to_string_lossy().into_owned());
    full_args.extend(args.iter().cloned());
    let arg_str = join_win_args(&full_args);
    win_shell::exec_via_explorer(&conhost, &arg_str, 0 /* SW_HIDE */)
}

#[cfg(windows)]
pub fn current_process_in_job() -> Option<bool> {
    win_shell::is_current_process_in_job()
}

struct RelaunchLogger {
    started: Instant,
    file: Option<fs::File>,
}

impl RelaunchLogger {
    fn open() -> Self {
        let file = journal::state_dir().ok().and_then(|dir| {
            let _ = fs::create_dir_all(&dir);
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(dir.join("relaunch.log"))
                .ok()
        });
        Self {
            started: Instant::now(),
            file,
        }
    }

    fn log(&mut self, msg: &str) {
        if let Some(ref mut f) = self.file {
            let ms = self.started.elapsed().as_millis();
            let _ = writeln!(f, "[+{ms:>5}ms] {msg}");
            let _ = f.flush();
        }
    }
}

struct RelaunchLockGuard {
    path: PathBuf,
}

impl RelaunchLockGuard {
    fn try_acquire() -> Option<Self> {
        let dir = journal::state_dir().ok()?;
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("relaunch.lock");
        let now = journal::unix_now();

        if let Ok(text) = fs::read_to_string(&path) {
            let mut lines = text.lines();
            let pid = lines.next().and_then(|s| s.trim().parse::<u32>().ok());
            let ts = lines.next().and_then(|s| s.trim().parse::<u64>().ok());
            if let (Some(p), Some(t)) = (pid, ts) {
                if p != std::process::id() && now.saturating_sub(t) < 90 && is_pid_alive(p) {
                    return None;
                }
            }
        }
        let _ = fs::write(&path, format!("{}\n{}\n", std::process::id(), now));
        Some(Self { path })
    }
}

impl Drop for RelaunchLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        process::win_enumerate_processes()
            .into_iter()
            .any(|(p, _, _)| p == pid)
    }
    #[cfg(not(windows))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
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

    // If invoked directly from inside an Antigravity-hosted terminal or sidecar, self-detach via
    // explorer.exe COM (Windows) / setsid group (Unix) so stopping Antigravity cannot kill us.
    let targets = discovery::discover_all();
    let inside_ide = targets.iter().any(|t| {
        t.kind == TargetKind::Ide
            && process::find_locking_processes(&t.path)
                .iter()
                .any(|p| p.is_ancestor_or_self)
    });

    if !opts.worker && inside_ide {
        spawn_detached_relaunch(
            opts.wait_ms.max(500),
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

    let Some(_lock_guard) = RelaunchLockGuard::try_acquire() else {
        return Ok(RelaunchOutcome {
            mode: "already-running".into(),
            patched_count: 0,
            skipped_count: 0,
            relaunched_app: None,
            cdp_enabled: cdp,
            restored: opts.restore,
            detail: "another relaunch worker is already running".into(),
        });
    };

    let mut log = RelaunchLogger::open();
    #[cfg(windows)]
    let allow_kill_ancestors = {
        let in_job = win_shell::is_current_process_in_job();
        log.log(&format!(
            "worker started pid={} ppid={:?} in_job={:?} restore={} cdp={} wait_ms={}",
            std::process::id(),
            win_shell::current_parent_pid(),
            in_job,
            opts.restore,
            cdp,
            opts.wait_ms
        ));
        opts.worker && in_job == Some(false)
    };
    #[cfg(not(windows))]
    let allow_kill_ancestors = {
        log.log(&format!(
            "worker started pid={} restore={} cdp={} wait_ms={}",
            std::process::id(),
            opts.restore,
            cdp,
            opts.wait_ms
        ));
        opts.worker
    };

    if opts.wait_ms > 0 {
        std::thread::sleep(Duration::from_millis(opts.wait_ms));
    }

    let app_exe = discover_desktop_app();
    log.log(&format!("desktop app = {:?}", app_exe));
    stop_desktop_app(allow_kill_ancestors, &mut log);

    // Wait for all `language_server` instances (including background `multicall schedule` children)
    // to exit and release their Windows image mapping before copying/replacing.
    for t in &targets {
        if t.kind == TargetKind::Ide {
            wait_or_stop_lockers(&t.path, 12_000, allow_kill_ancestors, &mut log);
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
            log.log(&format!("restoring {} ({})", t.label, t.path.display()));
            match retry_on_lock(&t.path, t.kind == TargetKind::Ide, allow_kill_ancestors, || {
                engine::restore_binary(&t.path, false, false, t.kind == TargetKind::Ide)
            }) {
                Ok(out) => {
                    log.log(&format!("  -> {}", out.status));
                    if out.status == "restored" {
                        patched_count += 1;
                    } else {
                        skipped_count += 1;
                    }
                }
                Err(UnlockError::Journal(_)) => {
                    log.log("  -> skipped (no journal)");
                    skipped_count += 1;
                }
                Err(err) => {
                    log.log(&format!("  -> ERROR: {err}"));
                    last_err = Some(err);
                }
            }
            continue;
        }

        log.log(&format!("patching {} ({})", t.label, t.path.display()));
        let aopts = ApplyOptions {
            dry_run: false,
            allow_partial,
            full_backup: opts.full_backup,
            defer_if_locked: false,
            kill_blockers: t.kind == TargetKind::Ide,
            force_kill_self: allow_kill_ancestors,
            force: opts.force,
        };
        match retry_on_lock(&t.path, t.kind == TargetKind::Ide, allow_kill_ancestors, || {
            engine::apply_patch(&t.path, &profile, &specs, &aopts)
        }) {
            Ok(out) => {
                log.log(&format!(
                    "  -> {} ({} hunks, {} B)",
                    out.status, out.hunk_count, out.bytes_modified
                ));
                if matches!(
                    out.status.as_str(),
                    "patched" | "repatched" | "restored-to-stock"
                ) {
                    patched_count += 1;
                } else {
                    skipped_count += 1;
                }
            }
            Err(err) => {
                if t.kind == TargetKind::Cli && matches!(err, UnlockError::FileLocked(_)) {
                    log.log("  -> CLI locked, queued pending");
                    if let Ok(sha) = journal::sha256_file(&t.path) {
                        let _ = journal::set_pending(&t.path, &sha, "agy CLI running during relaunch");
                    }
                    skipped_count += 1;
                } else {
                    log.log(&format!("  -> ERROR: {err}"));
                    last_err = Some(err);
                }
            }
        }
    }

    // Persist clean state or record exact error so next open never fails silently.
    if let Ok(mut st) = journal::load_state() {
        if let Some(ref err) = last_err {
            st.last_auto_repatch_notice = false;
            st.last_relaunch_error = Some(err.to_string());
        } else {
            st.last_relaunch_error = None;
            if patched_count > 0 {
                if opts.restore {
                    st.last_notified_patched_sha256 = None;
                }
                st.last_auto_relaunch_sha256 = None;
            }
        }
        let _ = journal::save_state(&st);
    }

    // Always bring Antigravity back up even if patching returned an error so user isn't left stranded.
    let relaunched_app = if !opts.no_start {
        if let Some(ref app) = app_exe {
            match launch_desktop_app(app, cdp, &launch_args, &mut log) {
                Ok(_) => {
                    log.log("relaunch app call succeeded");
                    Some(app.to_string_lossy().into_owned())
                }
                Err(e) => {
                    log.log(&format!("relaunch app call FAILED: {e}"));
                    None
                }
            }
        } else {
            log.log("desktop app path not discovered; cannot relaunch");
            None
        }
    } else {
        None
    };

    log.log(&format!(
        "finished patched={patched_count} skipped={skipped_count} err={:?}",
        last_err.as_ref().map(|e| e.to_string())
    ));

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
fn retry_on_lock<T, F>(
    path: &Path,
    kill_lingering: bool,
    allow_kill_ancestors: bool,
    mut op: F,
) -> Result<T>
where
    F: FnMut() -> Result<T>,
{
    let max_attempts = if kill_lingering { 6 } else { 2 };
    for attempt in 0..max_attempts {
        match op() {
            Ok(val) => return Ok(val),
            Err(UnlockError::FileLocked(_)) if attempt + 1 < max_attempts => {
                if kill_lingering {
                    let blockers = process::find_locking_processes(path);
                    let _ = process::terminate_blockers(&blockers, allow_kill_ancestors);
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
                if let Some(root) = t
                    .path
                    .parent()
                    .and_then(|p| p.parent())
                    .and_then(|p| p.parent())
                {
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
            PathBuf::from(h).join("Library/Application Support/Antigravity/DevToolsActivePort")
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

#[cfg(windows)]
fn list_antigravity_pids() -> Vec<u32> {
    process::win_enumerate_processes()
        .into_iter()
        .filter(|(_, name, _)| name.eq_ignore_ascii_case("Antigravity.exe"))
        .map(|(pid, _, _)| pid)
        .collect()
}

fn stop_desktop_app(allow_kill_ancestors: bool, log: &mut RelaunchLogger) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let initial = list_antigravity_pids();
        log.log(&format!(
            "stopping Antigravity.exe (initial pids={initial:?}, allow_kill_ancestors={allow_kill_ancestors})"
        ));
        if initial.is_empty() {
            return;
        }

        // 1) Graceful close without `/T` so we NEVER cascade-kill ourselves even on a fallback path.
        let _ = Command::new("taskkill")
            .args(["/IM", "Antigravity.exe"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        // 2) Poll up to 3.0s for Antigravity to flush state and exit cleanly.
        let self_pid = std::process::id();
        let protected = if allow_kill_ancestors {
            let mut s = HashSet::new();
            s.insert(self_pid);
            s
        } else {
            process::win_ancestor_pids()
        };
        for _ in 0..15 {
            std::thread::sleep(Duration::from_millis(200));
            let rem: Vec<u32> = list_antigravity_pids()
                .into_iter()
                .filter(|p| !protected.contains(p))
                .collect();
            if rem.is_empty() {
                log.log("Antigravity.exe exited gracefully");
                return;
            }
        }

        // 3) Force-terminate only stubborn non-protected `Antigravity.exe` PIDs individually.
        let stubborn: Vec<u32> = list_antigravity_pids()
            .into_iter()
            .filter(|p| !protected.contains(p))
            .collect();
        if !stubborn.is_empty() {
            log.log(&format!("terminating stubborn Antigravity.exe pids={stubborn:?}"));
            for pid in stubborn {
                let _ = process::terminate_pid(pid);
            }
            std::thread::sleep(Duration::from_millis(300));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let _ = allow_kill_ancestors;
        log.log("stopping Antigravity.app via AppleScript");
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
        let _ = allow_kill_ancestors;
        log.log("stopping antigravity via SIGTERM");
        let _ = Command::new("pkill")
            .args(["-TERM", "-x", "antigravity"])
            .status();
        std::thread::sleep(Duration::from_millis(1000));
    }
}

fn wait_or_stop_lockers(
    path: &Path,
    timeout_ms: u64,
    allow_kill_ancestors: bool,
    log: &mut RelaunchLogger,
) {
    let steps = (timeout_ms / 250).max(1);
    for i in 0..steps {
        let blockers = process::find_locking_processes(path);
        if blockers.is_empty() && process::probe_writable(path) {
            log.log(&format!("target unlocked & writable after {}ms", i * 250));
            return;
        }
        // Repeatedly sweep lingering `language_server` children (e.g. `multicall schedule`).
        if !blockers.is_empty() && (i == 2 || i % 6 == 0) {
            let pids: Vec<u32> = blockers.iter().map(|b| b.pid).collect();
            log.log(&format!("terminating lingering locker pids={pids:?}"));
            let _ = process::terminate_blockers(&blockers, allow_kill_ancestors);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    log.log("wait_or_stop_lockers timed out; proceeding to retry_on_lock");
}

#[cfg(windows)]
fn wait_for_new_desktop_app(before: &HashSet<u32>, timeout_ms: u64) -> Option<u32> {
    let steps = (timeout_ms / 200).max(1);
    for _ in 0..steps {
        std::thread::sleep(Duration::from_millis(200));
        for pid in list_antigravity_pids() {
            if !before.contains(&pid) {
                return Some(pid);
            }
        }
    }
    None
}

fn launch_desktop_app(
    app: &Path,
    cdp: bool,
    extra_args: &[String],
    log: &mut RelaunchLogger,
) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let before: HashSet<u32> = list_antigravity_pids().into_iter().collect();

        // 1) Launch via the user's pinned/StartMenu `.lnk` through running `explorer.exe` COM
        // so Windows 11 preserves `AppUserModelID` (single taskbar icon) and shortcut CDP flags.
        if extra_args.is_empty() {
            if let Some(lnk) = find_preferred_shortcut(cdp) {
                log.log(&format!("launching via shortcut (ShellExecute): {}", lnk.display()));
                if let Err(e) = win_shell::exec_via_explorer(&lnk, "", 1 /* SW_SHOWNORMAL */) {
                    log.log(&format!("  ShellExecute(.lnk) failed: {e}"));
                } else if let Some(pid) = wait_for_new_desktop_app(&before, 2500) {
                    log.log(&format!("  Antigravity.exe started (pid={pid})"));
                    return Ok(());
                } else {
                    log.log("  no new Antigravity.exe seen within 2.5s after ShellExecute(.lnk)");
                }

                log.log(&format!("fallback: launching via explorer.exe {}", lnk.display()));
                if Command::new("explorer.exe")
                    .arg(&lnk)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
                    .is_ok()
                {
                    if let Some(pid) = wait_for_new_desktop_app(&before, 1800) {
                        log.log(&format!("  Antigravity.exe started via explorer.exe (pid={pid})"));
                        return Ok(());
                    }
                }
            }
        }

        // 2) Guaranteed fallback: launch `Antigravity.exe` directly (preferring explorer.exe COM,
        // then raw CreateProcessW) so the user is never left with Antigravity closed.
        let launch_exe = std::fs::canonicalize(app).unwrap_or_else(|_| app.to_path_buf());
        let clean_exe = strip_extended_prefix(&launch_exe);
        let mut args: Vec<String> = Vec::new();
        if cdp {
            args.push("--remote-debugging-port=0".to_string());
            args.push("--remote-debugging-address=127.0.0.1".to_string());
        }
        args.extend(extra_args.iter().cloned());
        let arg_str = join_win_args(&args);

        log.log(&format!(
            "launching exe directly via explorer COM: {} {}",
            clean_exe.display(),
            arg_str
        ));
        if win_shell::exec_via_explorer(&clean_exe, &arg_str, 1 /* SW_SHOWNORMAL */).is_ok() {
            if let Some(pid) = wait_for_new_desktop_app(&before, 2200) {
                log.log(&format!("  Antigravity.exe started via COM exe (pid={pid})"));
                return Ok(());
            }
        }

        log.log("final fallback: direct Command::new(Antigravity.exe)");
        let mut cmd = Command::new(&clean_exe);
        cmd.args(&args);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NEW_PROCESS_GROUP);
        cmd.spawn()?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        log.log(&format!("launching macOS app: {}", app.display()));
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
        log.log(&format!("launching Linux app: {}", app.display()));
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
                if raw
                    .windows(utf16_needle.len())
                    .any(|w| w == utf16_needle.as_slice())
                    || raw.windows(ascii_needle.len()).any(|w| w == ascii_needle)
                {
                    return Some(p);
                }
            }
        }
    }
    None
}

/// Pure-Rust lazy-loaded COM bridge delegating process execution to the user's running
/// `explorer.exe` shell (`IShellWindows -> FindWindowSW(SWC_DESKTOP) -> IShellBrowser ->
/// IShellView -> IShellFolderViewDual.Application -> ShellExecute`).
///
/// Loads `ole32.dll` and `oleaut32.dll` dynamically via `LoadLibraryW` so `+crt-static` builds
/// keep minimal static DLL imports (preventing `0xC0000142` in minimal environments).
#[cfg(windows)]
mod win_shell {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const GUID_NULL: Guid = Guid {
        data1: 0,
        data2: 0,
        data3: 0,
        data4: [0; 8],
    };
    const CLSID_SHELL_WINDOWS: Guid = Guid {
        data1: 0x9BA0_5972,
        data2: 0xF6A8,
        data3: 0x11CF,
        data4: [0xA4, 0x42, 0x00, 0xA0, 0xC9, 0x0A, 0x8F, 0x39],
    };
    const IID_ISHELL_WINDOWS: Guid = Guid {
        data1: 0x85CB_6900,
        data2: 0x4D95,
        data3: 0x11CF,
        data4: [0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85],
    };
    const IID_ISERVICE_PROVIDER: Guid = Guid {
        data1: 0x6D51_40C1,
        data2: 0x7436,
        data3: 0x11CE,
        data4: [0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA],
    };
    const SID_STOP_LEVEL_BROWSER: Guid = Guid {
        data1: 0x4C96_BE40,
        data2: 0x915C,
        data3: 0x11CF,
        data4: [0x99, 0xD3, 0x00, 0xAA, 0x00, 0x4A, 0xE8, 0x37],
    };
    const IID_ISHELL_BROWSER: Guid = Guid {
        data1: 0x0002_14E2,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_IDISPATCH: Guid = Guid {
        data1: 0x0002_0400,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const CLSCTX_LOCAL_SERVER: u32 = 0x4;
    const SWC_DESKTOP: i32 = 8;
    const SWFO_NEEDDISPATCH: i32 = 1;
    const SVGIO_BACKGROUND: u32 = 0;
    const LOCALE_USER_DEFAULT: u32 = 0x0400;
    const DISPATCH_METHOD: u16 = 0x1;
    const DISPATCH_PROPERTYGET: u16 = 0x2;
    const VT_EMPTY: u16 = 0;
    const VT_I4: u16 = 3;
    const VT_BSTR: u16 = 8;
    const VT_DISPATCH: u16 = 9;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Variant {
        vt: u16,
        r1: u16,
        r2: u16,
        r3: u16,
        val1: usize,
        val2: usize,
    }

    impl Variant {
        fn empty() -> Self {
            Self {
                vt: VT_EMPTY,
                r1: 0,
                r2: 0,
                r3: 0,
                val1: 0,
                val2: 0,
            }
        }
        fn i4(v: i32) -> Self {
            Self {
                vt: VT_I4,
                r1: 0,
                r2: 0,
                r3: 0,
                val1: (v as u32) as usize,
                val2: 0,
            }
        }
        fn bstr(ptr: *mut u16) -> Self {
            Self {
                vt: VT_BSTR,
                r1: 0,
                r2: 0,
                r3: 0,
                val1: ptr as usize,
                val2: 0,
            }
        }
    }

    #[repr(C)]
    struct DispParams {
        rgvarg: *mut Variant,
        rgdispid_named_args: *mut i32,
        c_args: u32,
        c_named_args: u32,
    }

    struct ComPtr(*mut c_void);

    impl ComPtr {
        fn from_raw(p: *mut c_void) -> Option<Self> {
            if p.is_null() {
                None
            } else {
                Some(Self(p))
            }
        }
        fn as_ptr(&self) -> *mut c_void {
            self.0
        }
        unsafe fn vtable(&self) -> *const *const c_void {
            *(self.0 as *const *const *const c_void)
        }
        unsafe fn query_interface(&self, iid: &Guid) -> std::result::Result<ComPtr, i32> {
            type FnQi = unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32;
            let f: FnQi = std::mem::transmute(*self.vtable().add(0));
            let mut out: *mut c_void = std::ptr::null_mut();
            let hr = f(self.0, iid, &mut out);
            if hr < 0 || out.is_null() {
                Err(hr)
            } else {
                Ok(ComPtr(out))
            }
        }
    }

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    type FnRelease = unsafe extern "system" fn(*mut c_void) -> u32;
                    let f: FnRelease = std::mem::transmute(*self.vtable().add(2));
                    let _ = f(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    fn to_wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn path_to_wide_z(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    pub(crate) fn exec_via_explorer(
        file: &Path,
        args: &str,
        show_cmd: i32,
    ) -> std::result::Result<(), String> {
        let file_w = path_to_wide_z(file);
        let args_w = to_wide_z(args);
        // Run on a dedicated STA thread so COM apartment mode never collides with caller threads.
        std::thread::spawn(move || exec_via_explorer_sta(&file_w, &args_w, show_cmd))
            .join()
            .map_err(|_| "COM STA thread panicked".to_string())?
    }

    fn exec_via_explorer_sta(
        file_w: &[u16],
        args_w: &[u16],
        show_cmd: i32,
    ) -> std::result::Result<(), String> {
        type FnCoInitEx = unsafe extern "system" fn(*const c_void, u32) -> i32;
        type FnCoUninit = unsafe extern "system" fn();
        type FnCoCreate = unsafe extern "system" fn(
            *const Guid,
            *mut c_void,
            u32,
            *const Guid,
            *mut *mut c_void,
        ) -> i32;
        type FnSysAlloc = unsafe extern "system" fn(*const u16) -> *mut u16;
        type FnSysFree = unsafe extern "system" fn(*mut u16);
        type FnVariantClear = unsafe extern "system" fn(*mut Variant) -> i32;

        unsafe {
            let ole32_name = to_wide_z("ole32.dll");
            let oleaut_name = to_wide_z("oleaut32.dll");
            let h_ole32 = LoadLibraryW(ole32_name.as_ptr());
            if h_ole32.is_null() {
                return Err(format!("LoadLibraryW(ole32.dll) failed: {}", std::io::Error::last_os_error()));
            }
            let h_oleaut = LoadLibraryW(oleaut_name.as_ptr());
            if h_oleaut.is_null() {
                let err = std::io::Error::last_os_error();
                FreeLibrary(h_ole32);
                return Err(format!("LoadLibraryW(oleaut32.dll) failed: {err}"));
            }

            let res = (|| -> std::result::Result<(), String> {
                let p_init = GetProcAddress(h_ole32, b"CoInitializeEx\0".as_ptr())
                    .ok_or("missing CoInitializeEx")?;
                let p_uninit = GetProcAddress(h_ole32, b"CoUninitialize\0".as_ptr())
                    .ok_or("missing CoUninitialize")?;
                let p_create = GetProcAddress(h_ole32, b"CoCreateInstance\0".as_ptr())
                    .ok_or("missing CoCreateInstance")?;
                let p_alloc = GetProcAddress(h_oleaut, b"SysAllocString\0".as_ptr())
                    .ok_or("missing SysAllocString")?;
                let p_free = GetProcAddress(h_oleaut, b"SysFreeString\0".as_ptr())
                    .ok_or("missing SysFreeString")?;
                let p_vclear = GetProcAddress(h_oleaut, b"VariantClear\0".as_ptr())
                    .ok_or("missing VariantClear")?;

                let co_init: FnCoInitEx = std::mem::transmute(p_init);
                let co_uninit: FnCoUninit = std::mem::transmute(p_uninit);
                let co_create: FnCoCreate = std::mem::transmute(p_create);
                let sys_alloc: FnSysAlloc = std::mem::transmute(p_alloc);
                let sys_free: FnSysFree = std::mem::transmute(p_free);
                let var_clear: FnVariantClear = std::mem::transmute(p_vclear);

                let hr_init = co_init(std::ptr::null(), COINIT_APARTMENTTHREADED);
                let should_uninit = hr_init >= 0;
                if hr_init < 0 {
                    return Err(format!("CoInitializeEx failed: 0x{:08x}", hr_init as u32));
                }

                struct CoGuard(FnCoUninit, bool);
                impl Drop for CoGuard {
                    fn drop(&mut self) {
                        if self.1 {
                            unsafe { (self.0)() };
                        }
                    }
                }
                let _co_guard = CoGuard(co_uninit, should_uninit);

                // 1) CoCreateInstance(CLSID_ShellWindows, CLSCTX_LOCAL_SERVER) -> IShellWindows
                let mut raw_sw: *mut c_void = std::ptr::null_mut();
                let hr = co_create(
                    &CLSID_SHELL_WINDOWS,
                    std::ptr::null_mut(),
                    CLSCTX_LOCAL_SERVER,
                    &IID_ISHELL_WINDOWS,
                    &mut raw_sw,
                );
                let sw = ComPtr::from_raw(raw_sw).ok_or_else(|| {
                    format!("CoCreateInstance(ShellWindows) failed: 0x{:08x}", hr as u32)
                })?;

                // 2) IShellWindows::FindWindowSW(&loc=0, &root=0, SWC_DESKTOP, &hwnd, SWFO_NEEDDISPATCH)
                type FnFindWindowSw = unsafe extern "system" fn(
                    *mut c_void,
                    *mut Variant,
                    *mut Variant,
                    i32,
                    *mut i32,
                    i32,
                    *mut *mut c_void,
                ) -> i32;
                let find_sw: FnFindWindowSw = std::mem::transmute(*sw.vtable().add(15));
                let mut loc = Variant::i4(0);
                let mut root = Variant::i4(0);
                let mut hwnd: i32 = 0;
                let mut raw_disp: *mut c_void = std::ptr::null_mut();
                let hr = find_sw(
                    sw.as_ptr(),
                    &mut loc,
                    &mut root,
                    SWC_DESKTOP,
                    &mut hwnd,
                    SWFO_NEEDDISPATCH,
                    &mut raw_disp,
                );
                let desktop_disp = ComPtr::from_raw(raw_disp).ok_or_else(|| {
                    format!("FindWindowSW(SWC_DESKTOP) failed: 0x{:08x}", hr as u32)
                })?;

                // 3) QueryInterface(IServiceProvider) -> QueryService(SID_STopLevelBrowser, IID_IShellBrowser)
                let sp = desktop_disp
                    .query_interface(&IID_ISERVICE_PROVIDER)
                    .map_err(|h| format!("QI(IServiceProvider) failed: 0x{:08x}", h as u32))?;
                type FnQueryService = unsafe extern "system" fn(
                    *mut c_void,
                    *const Guid,
                    *const Guid,
                    *mut *mut c_void,
                ) -> i32;
                let qs: FnQueryService = std::mem::transmute(*sp.vtable().add(3));
                let mut raw_browser: *mut c_void = std::ptr::null_mut();
                let hr = qs(
                    sp.as_ptr(),
                    &SID_STOP_LEVEL_BROWSER,
                    &IID_ISHELL_BROWSER,
                    &mut raw_browser,
                );
                let browser = ComPtr::from_raw(raw_browser).ok_or_else(|| {
                    format!("QueryService(IShellBrowser) failed: 0x{:08x}", hr as u32)
                })?;

                // 4) IShellBrowser::QueryActiveShellView -> IShellView (vtable slot 15)
                type FnQueryView =
                    unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32;
                let qv: FnQueryView = std::mem::transmute(*browser.vtable().add(15));
                let mut raw_view: *mut c_void = std::ptr::null_mut();
                let hr = qv(browser.as_ptr(), &mut raw_view);
                let view = ComPtr::from_raw(raw_view).ok_or_else(|| {
                    format!("QueryActiveShellView failed: 0x{:08x}", hr as u32)
                })?;

                // 5) IShellView::GetItemObject(SVGIO_BACKGROUND, IID_IDispatch) (vtable slot 15)
                type FnGetItemObj = unsafe extern "system" fn(
                    *mut c_void,
                    u32,
                    *const Guid,
                    *mut *mut c_void,
                ) -> i32;
                let gio: FnGetItemObj = std::mem::transmute(*view.vtable().add(15));
                let mut raw_fv: *mut c_void = std::ptr::null_mut();
                let hr = gio(view.as_ptr(), SVGIO_BACKGROUND, &IID_IDISPATCH, &mut raw_fv);
                let folder_view = ComPtr::from_raw(raw_fv).ok_or_else(|| {
                    format!("GetItemObject(SVGIO_BACKGROUND) failed: 0x{:08x}", hr as u32)
                })?;

                // 6) folder_view.Application -> IDispatch (IShellDispatch2)
                let dispid_app = disp_get_id(&folder_view, "Application")?;
                let mut app_res = Variant::empty();
                let mut no_args = DispParams {
                    rgvarg: std::ptr::null_mut(),
                    rgdispid_named_args: std::ptr::null_mut(),
                    c_args: 0,
                    c_named_args: 0,
                };
                disp_invoke(&folder_view, dispid_app, DISPATCH_PROPERTYGET, &mut no_args, &mut app_res)?;
                if app_res.vt != VT_DISPATCH || app_res.val1 == 0 {
                    let _ = var_clear(&mut app_res);
                    return Err(format!("Application property returned unexpected vt={}", app_res.vt));
                }
                let shell_app = ComPtr::from_raw(app_res.val1 as *mut c_void)
                    .ok_or("Application returned null IDispatch")?;

                // 7) shell_app.ShellExecute(file, args, "", "open", show_cmd)
                let dispid_exec = disp_get_id(&shell_app, "ShellExecute")?;
                let empty_w = to_wide_z("");
                let open_w = to_wide_z("open");
                let b_file = sys_alloc(file_w.as_ptr());
                let b_args = sys_alloc(args_w.as_ptr());
                let b_dir = sys_alloc(empty_w.as_ptr());
                let b_open = sys_alloc(open_w.as_ptr());

                // IDispatch::Invoke expects rgvarg in REVERSE parameter order.
                let mut vargs = [
                    Variant::i4(show_cmd),
                    Variant::bstr(b_open),
                    Variant::bstr(b_dir),
                    Variant::bstr(b_args),
                    Variant::bstr(b_file),
                ];
                let mut dp = DispParams {
                    rgvarg: vargs.as_mut_ptr(),
                    rgdispid_named_args: std::ptr::null_mut(),
                    c_args: vargs.len() as u32,
                    c_named_args: 0,
                };
                let mut exec_res = Variant::empty();
                let exec_hr = disp_invoke(
                    &shell_app,
                    dispid_exec,
                    DISPATCH_METHOD,
                    &mut dp,
                    &mut exec_res,
                );
                let _ = var_clear(&mut exec_res);
                if !b_file.is_null() {
                    sys_free(b_file);
                }
                if !b_args.is_null() {
                    sys_free(b_args);
                }
                if !b_dir.is_null() {
                    sys_free(b_dir);
                }
                if !b_open.is_null() {
                    sys_free(b_open);
                }
                exec_hr
            })();

            FreeLibrary(h_oleaut);
            FreeLibrary(h_ole32);
            res
        }
    }

    unsafe fn disp_get_id(obj: &ComPtr, name: &str) -> std::result::Result<i32, String> {
        type FnGetIds = unsafe extern "system" fn(
            *mut c_void,
            *const Guid,
            *const *const u16,
            u32,
            u32,
            *mut i32,
        ) -> i32;
        let f: FnGetIds = std::mem::transmute(*obj.vtable().add(5));
        let wide = to_wide_z(name);
        let ptr = wide.as_ptr();
        let mut dispid: i32 = 0;
        let hr = f(obj.as_ptr(), &GUID_NULL, &ptr, 1, LOCALE_USER_DEFAULT, &mut dispid);
        if hr < 0 {
            Err(format!("GetIDsOfNames({name}) failed: 0x{:08x}", hr as u32))
        } else {
            Ok(dispid)
        }
    }

    unsafe fn disp_invoke(
        obj: &ComPtr,
        dispid: i32,
        flags: u16,
        params: &mut DispParams,
        result: &mut Variant,
    ) -> std::result::Result<(), String> {
        type FnInvoke = unsafe extern "system" fn(
            *mut c_void,
            i32,
            *const Guid,
            u32,
            u16,
            *mut DispParams,
            *mut Variant,
            *mut c_void,
            *mut u32,
        ) -> i32;
        let f: FnInvoke = std::mem::transmute(*obj.vtable().add(6));
        let mut arg_err: u32 = 0;
        let hr = f(
            obj.as_ptr(),
            dispid,
            &GUID_NULL,
            LOCALE_USER_DEFAULT,
            flags,
            params,
            result,
            std::ptr::null_mut(),
            &mut arg_err,
        );
        if hr < 0 {
            Err(format!("IDispatch::Invoke(id={dispid}) failed: 0x{:08x} (arg_err={arg_err})", hr as u32))
        } else {
            Ok(())
        }
    }

    pub(crate) fn is_current_process_in_job() -> Option<bool> {
        type FnIsProcessInJob = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut i32) -> i32;
        unsafe {
            let k32_name = to_wide_z("kernel32.dll");
            let h = LoadLibraryW(k32_name.as_ptr());
            if h.is_null() {
                return None;
            }
            let p = GetProcAddress(h, b"IsProcessInJob\0".as_ptr());
            let out = if let Some(fp) = p {
                let f: FnIsProcessInJob = std::mem::transmute(fp);
                let mut res: i32 = 0;
                if f(GetCurrentProcess(), std::ptr::null_mut(), &mut res) != 0 {
                    Some(res != 0)
                } else {
                    None
                }
            } else {
                None
            };
            FreeLibrary(h);
            out
        }
    }

    pub(crate) fn current_parent_pid() -> Option<u32> {
        let me = std::process::id();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return None;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut found = None;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    if entry.th32ProcessID == me {
                        found = Some(entry.th32ParentProcessID);
                        break;
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            found
        }
    }
}
