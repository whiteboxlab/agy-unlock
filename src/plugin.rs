use crate::discovery::{self, TargetKind};
use crate::engine::{self, ApplyOptions, PatchState};
use crate::error::{Result, UnlockError};
use crate::i18n;
use crate::journal;
use crate::notify::{self, NotifyPolicy};
use crate::relaunch;
use crate::rules;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const PLUGIN_NAME: &str = "agy-unlock";
const SIDECAR_DIR: &str = "agy_unlock";
const SIDECAR_KEY: &str = "agy-unlock/agy_unlock";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardMode {
    /// Show a clean native Yes/No prompt after Antigravity restarts on a new build.
    Prompt,
    /// Automatically relaunch and re-apply once per newly detected binary SHA-256.
    Auto,
}

impl Default for GuardMode {
    fn default() -> Self {
        GuardMode::Prompt
    }
}

impl GuardMode {
    pub fn as_str(self) -> &'static str {
        match self {
            GuardMode::Prompt => "prompt",
            GuardMode::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginStatus {
    pub installed: bool,
    pub enabled_in_config: bool,
    pub mode: GuardMode,
    pub notify_policy: NotifyPolicy,
    pub preserve_cdp: bool,
    pub plugin_dir: String,
    pub executable: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StartupResult {
    pub action: String,
    pub cli_action: Option<String>,
    pub toast_sent: bool,
    pub detail: String,
}

/// Resolve `~/.gemini/config` (override with `AGY_UNLOCK_GEMINI_CONFIG` for isolated testing).
pub fn gemini_config_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("AGY_UNLOCK_GEMINI_CONFIG") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or_else(|| UnlockError::Config("cannot determine user home directory".into()))?;
    Ok(home.join(".gemini").join("config"))
}

pub fn plugin_dir() -> Result<PathBuf> {
    Ok(gemini_config_dir()?.join("plugins").join(PLUGIN_NAME))
}

pub fn install(
    mode: GuardMode,
    notify_policy: NotifyPolicy,
    preserve_cdp: Option<bool>,
    include_stock: bool,
) -> Result<PluginStatus> {
    let exe = std::env::current_exe()
        .map_err(|e| UnlockError::Service(format!("cannot locate current executable: {e}")))?;
    let cfg_dir = gemini_config_dir()?;
    let pdir = cfg_dir.join("plugins").join(PLUGIN_NAME);
    let sdir = pdir.join("sidecars").join(SIDECAR_DIR);
    fs::create_dir_all(&sdir)?;

    let plugin_json = serde_json::json!({
        "name": PLUGIN_NAME,
        "displayName": "agy-unlock",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Detects Antigravity Desktop & CLI updates right after restart and guides one-click threshold re-patching."
    });
    fs::write(
        pdir.join("plugin.json"),
        serde_json::to_string_pretty(&plugin_json).unwrap(),
    )?;

    let mut args = vec!["on-startup".to_string()];
    if include_stock {
        args.push("--include-stock".to_string());
    }
    let sidecar_json = serde_json::json!({
        "command": exe.to_string_lossy(),
        "args": args,
        "display_name": "agy-unlock Guard",
        "description": "Runs once when Antigravity starts or restarts after an update (exits immediately; zero idle RAM).",
        "has_web_ui": false,
        "restart_policy": "never"
    });
    fs::write(
        sdir.join("sidecar.json"),
        serde_json::to_string_pretty(&sidecar_json).unwrap(),
    )?;

    // Non-destructively merge `plugins["agy-unlock"] = { "enabled": true }` into ~/.gemini/config/config.json.
    set_config_plugin_enabled(&cfg_dir, true)?;

    let cdp = preserve_cdp.unwrap_or_else(relaunch::detect_cdp_active);
    let mut st = journal::load_state()?;
    st.guard_mode = mode;
    st.notify_policy = notify_policy;
    st.preserve_cdp = cdp;
    journal::save_state(&st)?;

    Ok(PluginStatus {
        installed: true,
        enabled_in_config: true,
        mode,
        notify_policy,
        preserve_cdp: cdp,
        plugin_dir: pdir.to_string_lossy().into_owned(),
        executable: Some(exe.to_string_lossy().into_owned()),
    })
}

pub fn uninstall() -> Result<PluginStatus> {
    let cfg_dir = gemini_config_dir()?;
    let pdir = cfg_dir.join("plugins").join(PLUGIN_NAME);
    if pdir.exists() {
        fs::remove_dir_all(&pdir)?;
    }
    set_config_plugin_enabled(&cfg_dir, false)?;
    let st = journal::load_state().unwrap_or_default();
    Ok(PluginStatus {
        installed: false,
        enabled_in_config: false,
        mode: st.guard_mode,
        notify_policy: st.notify_policy,
        preserve_cdp: st.preserve_cdp,
        plugin_dir: pdir.to_string_lossy().into_owned(),
        executable: None,
    })
}

pub fn status() -> Result<PluginStatus> {
    let cfg_dir = gemini_config_dir()?;
    let pdir = cfg_dir.join("plugins").join(PLUGIN_NAME);
    let sidecar_file = pdir.join("sidecars").join(SIDECAR_DIR).join("sidecar.json");
    let installed = pdir.join("plugin.json").is_file() && sidecar_file.is_file();
    let executable = if sidecar_file.is_file() {
        fs::read_to_string(&sidecar_file)
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| v.get("command")?.as_str().map(str::to_string))
    } else {
        None
    };
    let enabled_in_config = read_config_plugin_enabled(&cfg_dir);
    let st = journal::load_state().unwrap_or_default();
    Ok(PluginStatus {
        installed,
        enabled_in_config,
        mode: st.guard_mode,
        notify_policy: st.notify_policy,
        preserve_cdp: st.preserve_cdp,
        plugin_dir: pdir.to_string_lossy().into_owned(),
        executable,
    })
}

/// Emit a sample silent toast showing the user's current active/saved limits.
pub fn send_test_toast() -> bool {
    let st = journal::load_state().unwrap_or_default();
    let prof = st.saved_profile.unwrap_or_default();
    let brief = i18n::fmt_profile_brief(&prof);
    let title = i18n::t("agy-unlock 已生效", "agy-unlock active");
    let body = if i18n::is_zh() {
        format!("{brief}（测试提示，几秒后自动消失）")
    } else {
        format!("{brief} (test notification)")
    };
    notify::show_toast(title, &body)
}

/// Decide whether `on-startup` should display the active-patch toast for `cur_sha`.
pub fn should_notify_active(policy: NotifyPolicy, last_notified: Option<&str>, cur_sha: &str) -> bool {
    match policy {
        NotifyPolicy::Off => false,
        NotifyPolicy::Always => true,
        NotifyPolicy::OnChange => last_notified != Some(cur_sha),
    }
}

/// Entrypoint run once by Antigravity's native sidecar host right after every launch / Update & Restart.
/// Exits immediately with code 0 when up-to-date (zero idle RAM).
pub fn run_on_startup(include_stock: bool, no_ui: bool) -> Result<StartupResult> {
    let mut state = journal::load_state()?;
    let profile = state.saved_profile.clone().unwrap_or_default();
    let rules_path = state.rules_override_path.clone().map(PathBuf::from);
    let specs = rules::load_rules(rules_path.as_deref())?;
    let targets = discovery::discover_all();

    // 1. Opportunistically heal `agy` CLI first (usually idle when IDE restarts).
    let mut cli_action = None;
    for t in targets.iter().filter(|t| t.kind == TargetKind::Cli) {
        let cur_sha = match journal::sha256_file(&t.path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let jr = journal::load_journal(&t.path).ok().flatten();
        let needs = match jr {
            None => include_stock,
            Some(ref j) => {
                j.patched_sha256 != cur_sha
                    || j.tool_version.as_deref() != Some(env!("CARGO_PKG_VERSION"))
            }
        };
        if needs {
            let res = engine::apply_patch(
                &t.path,
                &profile,
                &specs,
                &ApplyOptions {
                    allow_partial: state.allow_partial,
                    defer_if_locked: true,
                    ..ApplyOptions::default()
                },
            );
            cli_action = Some(match res {
                Ok(o) => o.status,
                Err(e) => format!("error: {e}"),
            });
        }
    }

    // 2. Check Antigravity Desktop binary.
    let Some(ide) = targets.into_iter().find(|t| t.kind == TargetKind::Ide) else {
        return Ok(StartupResult {
            action: "no-ide".into(),
            cli_action,
            toast_sent: false,
            detail: "Antigravity Desktop binary not found".into(),
        });
    };

    let cur_sha = journal::sha256_file(&ide.path)?;
    let jr = journal::load_journal(&ide.path)?;
    let needs_patch = match jr.as_ref() {
        None => include_stock,
        Some(j) => {
            j.patched_sha256 != cur_sha
                || j.tool_version.as_deref() != Some(env!("CARGO_PKG_VERSION"))
        }
    };

    if !needs_patch {
        let _ = journal::clear_pending(&ide.path);
        let mut toast_sent = false;
        if let Some(ref active_jr) = jr {
            if active_jr.patched_sha256 == cur_sha
                && should_notify_active(
                    state.notify_policy,
                    state.last_notified_patched_sha256.as_deref(),
                    &cur_sha,
                )
            {
                let brief = i18n::fmt_profile_brief(&active_jr.profile);
                let ver_tag = ide
                    .version_hint
                    .as_deref()
                    .map(|v| format!(" (v{v})"))
                    .unwrap_or_default();
                let title = i18n::t("agy-unlock 已生效", "agy-unlock active");
                let body = if cli_action.as_deref().map_or(false, |s| s == "patched" || s == "repatched") {
                    if i18n::is_zh() {
                        format!("{brief}{ver_tag} · agy CLI 也已同步更新")
                    } else {
                        format!("{brief}{ver_tag} · agy CLI updated too")
                    }
                } else {
                    format!("{brief}{ver_tag}")
                };
                if !no_ui {
                    toast_sent = notify::show_toast(title, &body);
                }
                if toast_sent || no_ui {
                    state.last_notified_patched_sha256 = Some(cur_sha.clone());
                    let _ = journal::save_state(&state);
                }
            }
        }
        return Ok(StartupResult {
            action: "up-to-date".into(),
            cli_action,
            toast_sent,
            detail: "Antigravity Desktop patch is active".into(),
        });
    }

    // 3. Verify rules cleanly BEFORE ever offering or triggering a restart!
    let dry = engine::apply_patch(
        &ide.path,
        &profile,
        &specs,
        &ApplyOptions {
            dry_run: true,
            allow_partial: state.allow_partial,
            ..ApplyOptions::default()
        },
    );
    if let Err(err) = dry {
        let _ = journal::set_pending(&ide.path, &cur_sha, &err.to_string());
        if !no_ui {
            let title = i18n::t("agy-unlock 需要更新规则", "agy-unlock rule update needed");
            let body = if i18n::is_zh() {
                format!("检测到 Antigravity 已更新，但旧规则未全部匹配，已安全跳过（未改动文件）。\n\n请在终端运行：agy-unlock inspect\n\n详情：{err}")
            } else {
                format!("Antigravity updated, but one or more rules drifted. No files were touched.\n\nRun in terminal: agy-unlock inspect\n\nDetail: {err}")
            };
            show_info_dialog(title, &body);
        }
        return Ok(StartupResult {
            action: "drift-skipped".into(),
            cli_action,
            toast_sent: false,
            detail: err.to_string(),
        });
    }

    // 4. Hard loop-guard: never trigger automatic relaunch twice for the exact same binary hash.
    if state.last_auto_relaunch_sha256.as_deref() == Some(cur_sha.as_str()) {
        let _ = journal::set_pending(&ide.path, &cur_sha, "relaunch already attempted for this build");
        return Ok(StartupResult {
            action: "cooldown-skip".into(),
            cli_action,
            toast_sent: false,
            detail: "already attempted relaunch for this binary SHA-256; run `agy-unlock relaunch` manually".into(),
        });
    }

    let cdp = state.preserve_cdp || relaunch::detect_cdp_active();
    let extra = state.extra_launch_args.clone();
    let mode = state.guard_mode;

    // 5. Also double-check status label for friendly dialog copy.
    let st_label = engine::inspect_status(&ide.path, &ide.label, ide.kind.as_str(), ide.version_hint)
        .map(|s| s.state)
        .unwrap_or(PatchState::UpdatedNeedsRepatch);
    let _ = st_label;

    match mode {
        GuardMode::Auto => {
            state.last_auto_relaunch_sha256 = Some(cur_sha.clone());
            journal::save_state(&state)?;
            if !no_ui {
                // Brief pause so the app completes initial startup writes before graceful stop.
                relaunch::spawn_detached_relaunch(1800, cdp, state.allow_partial, false, &extra)?;
            }
            Ok(StartupResult {
                action: "auto-relaunch-spawned".into(),
                cli_action,
                toast_sent: false,
                detail: "new build detected; detached relaunch worker started".into(),
            })
        }
        GuardMode::Prompt => {
            let _ = journal::set_pending(&ide.path, &cur_sha, "waiting for user confirmation");
            if no_ui {
                return Ok(StartupResult {
                    action: "needs-repatch".into(),
                    cli_action,
                    toast_sent: false,
                    detail: "new build detected (no-ui mode)".into(),
                });
            }
            let brief = i18n::fmt_profile_brief(&profile);
            let title = i18n::t(
                "agy-unlock — 检测到 Antigravity 已更新",
                "agy-unlock — Antigravity Updated",
            );
            let body = if i18n::is_zh() {
                format!(
                    "新版已覆盖之前的解锁补丁（{brief}）。\n\n\
                     点击「是」：自动关闭 Antigravity、重打补丁并重新打开（约 3 秒）。\n\
                     点击「否」：先继续用，稍后可手动运行 agy-unlock relaunch。"
                )
            } else {
                format!(
                    "The update replaced your active patch ({brief}).\n\n\
                     Click Yes to restart, re-apply the patch, and reopen Antigravity (~3s).\n\
                     Click No to keep working and run `agy-unlock relaunch` later."
                )
            };
            if ask_yes_no_dialog(title, &body) {
                state.last_auto_relaunch_sha256 = Some(cur_sha);
                journal::save_state(&state)?;
                relaunch::spawn_detached_relaunch(600, cdp, state.allow_partial, false, &extra)?;
                Ok(StartupResult {
                    action: "user-approved-relaunch".into(),
                    cli_action,
                    toast_sent: false,
                    detail: "user approved; detached relaunch worker started".into(),
                })
            } else {
                Ok(StartupResult {
                    action: "user-deferred".into(),
                    cli_action,
                    toast_sent: false,
                    detail: "user chose to defer; queued as pending".into(),
                })
            }
        }
    }
}

fn set_config_plugin_enabled(cfg_dir: &Path, enabled: bool) -> Result<()> {
    fs::create_dir_all(cfg_dir)?;
    let cfg_path = cfg_dir.join("config.json");
    let mut root: serde_json::Value = if cfg_path.is_file() {
        let text = fs::read_to_string(&cfg_path)?;
        if text.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&text).map_err(|e| {
                UnlockError::Config(format!("invalid JSON in `{}`: {e}", cfg_path.display()))
            })?
        }
    } else if enabled {
        serde_json::json!({})
    } else {
        return Ok(());
    };

    let obj = root.as_object_mut().ok_or_else(|| {
        UnlockError::Config(format!("`{}` root is not a JSON object", cfg_path.display()))
    })?;

    if enabled {
        let plugins = obj
            .entry("plugins")
            .or_insert_with(|| serde_json::json!({}));
        if let Some(pmap) = plugins.as_object_mut() {
            pmap.insert(PLUGIN_NAME.into(), serde_json::json!({ "enabled": true }));
        }
    } else {
        if let Some(pmap) = obj.get_mut("plugins").and_then(|v| v.as_object_mut()) {
            pmap.remove(PLUGIN_NAME);
        }
        if let Some(smap) = obj.get_mut("sidecars").and_then(|v| v.as_object_mut()) {
            smap.remove(SIDECAR_KEY);
        }
    }

    let tmp = cfg_path.with_extension(format!("json.{}.tmp", std::process::id()));
    let pretty = serde_json::to_string_pretty(&root)
        .map_err(|e| UnlockError::Config(format!("serialize config.json: {e}")))?;
    fs::write(&tmp, format!("{pretty}\n"))?;
    journal::replace_file(&tmp, &cfg_path)
}

fn read_config_plugin_enabled(cfg_dir: &Path) -> bool {
    let cfg_path = cfg_dir.join("config.json");
    let Ok(text) = fs::read_to_string(cfg_path) else {
        return false;
    };
    let Ok(root) = serde_json::from_str::<serde_json::Value>(&text) else {
        return false;
    };
    root.get("plugins")
        .and_then(|p| p.get(PLUGIN_NAME))
        .and_then(|e| e.get("enabled"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false)
}

#[cfg(windows)]
fn ask_yes_no_dialog(title: &str, body: &str) -> bool {
    win_message_box(title, body, 0x0000_0004 | 0x0000_0020 | 0x0004_0000) == 6 // MB_YESNO | MB_ICONQUESTION | MB_TOPMOST -> IDYES=6
}

#[cfg(windows)]
fn show_info_dialog(title: &str, body: &str) {
    let _ = win_message_box(title, body, 0x0000_0000 | 0x0000_0030 | 0x0004_0000); // MB_OK | MB_ICONWARNING | MB_TOPMOST
}

/// Lazily load `user32.dll` (`MessageBoxW`) so static-CRT CLI binaries never fail startup
/// (`0xC0000142`) inside headless/sandboxed subshells without a Windows desktop heap.
#[cfg(windows)]
fn win_message_box(title: &str, body: &str, flags: u32) -> i32 {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    type FnMessageBoxW = unsafe extern "system" fn(*mut c_void, *const u16, *const u16, u32) -> i32;
    unsafe {
        let dll: Vec<u16> = "user32.dll\0".encode_utf16().collect();
        let h = LoadLibraryW(dll.as_ptr());
        if h.is_null() {
            return 0;
        }
        let rc = if let Some(sym) = GetProcAddress(h, b"MessageBoxW\0".as_ptr()) {
            let msg_box: FnMessageBoxW = std::mem::transmute(sym);
            let t_w: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
            let b_w: Vec<u16> = body.encode_utf16().chain(Some(0)).collect();
            msg_box(std::ptr::null_mut(), b_w.as_ptr(), t_w.as_ptr(), flags)
        } else {
            0
        };
        FreeLibrary(h);
        rc
    }
}

#[cfg(target_os = "macos")]
fn ask_yes_no_dialog(title: &str, body: &str) -> bool {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
    let script = format!(
        "display dialog \"{}\" with title \"{}\" buttons {{\"No\", \"Yes\"}} default button \"Yes\"",
        esc(body),
        esc(title)
    );
    std::process::Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains("Yes"))
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn show_info_dialog(title: &str, body: &str) {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n");
    let script = format!(
        "display notification \"{}\" with title \"{}\"",
        esc(body),
        esc(title)
    );
    let _ = std::process::Command::new("osascript")
        .args(["-e", &script])
        .output();
}

#[cfg(all(unix, not(target_os = "macos")))]
fn ask_yes_no_dialog(title: &str, body: &str) -> bool {
    if let Ok(st) = std::process::Command::new("zenity")
        .args(["--question", "--title", title, "--text", body])
        .status()
    {
        return st.success();
    }
    let _ = std::process::Command::new("notify-send")
        .args([title, body])
        .status();
    false
}

#[cfg(all(unix, not(target_os = "macos")))]
fn show_info_dialog(title: &str, body: &str) {
    let _ = std::process::Command::new("notify-send")
        .args([title, body])
        .status();
}
