use crate::error::{Result, UnlockError};
use crate::journal;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const PLUGIN_NAME: &str = "agy-unlock";
const SIDECAR_DIR: &str = "agy_unlock";
const SIDECAR_KEY: &str = "agy-unlock/agy_unlock";
const LOGO_SVG: &str = include_str!("../assets/logo.svg");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardMode {
    /// Automatically hot-patch on disk once an update is detected, then notify user to restart (default).
    Auto,
    /// Show an in-app Antigravity panel / optional CDP bar; hot-patch on disk when clicked.
    Prompt,
}

impl Default for GuardMode {
    fn default() -> Self {
        GuardMode::Auto
    }
}

/// Controls when the optional in-app CDP overlay renders a soft auto-dismissing toast inside Antigravity.
/// Zero OS dialogs or Windows tray balloons are ever shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToastPolicy {
    OnChange,
    Always,
    Off,
}

impl Default for ToastPolicy {
    fn default() -> Self {
        ToastPolicy::OnChange
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginStatus {
    pub installed: bool,
    pub enabled_in_config: bool,
    pub mode: GuardMode,
    pub toast_policy: ToastPolicy,
    pub footer_badge: bool,
    pub preserve_cdp: bool,
    pub cdp_shortcuts_updated: Option<String>,
    pub plugin_dir: String,
    pub executable: Option<String>,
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

pub fn install(
    mode: GuardMode,
    toast_policy: ToastPolicy,
    footer_badge: bool,
    preserve_cdp: Option<bool>,
) -> Result<PluginStatus> {
    let exe = std::env::current_exe()
        .map_err(|e| UnlockError::Service(format!("cannot locate current executable: {e}")))?;
    let cfg_dir = gemini_config_dir()?;
    let pdir = cfg_dir.join("plugins").join(PLUGIN_NAME);
    let sdir = pdir.join("sidecars").join(SIDECAR_DIR);
    fs::create_dir_all(&sdir)?;

    fs::write(pdir.join("logo.svg"), LOGO_SVG)?;

    let plugin_json = serde_json::json!({
        "name": PLUGIN_NAME,
        "displayName": "agy-unlock",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "In-app Antigravity context & rules budget panel with Update & Restart auto-heal.",
        "logo": "logo.svg"
    });
    fs::write(
        pdir.join("plugin.json"),
        serde_json::to_string_pretty(&plugin_json).unwrap(),
    )?;

    let sidecar_json = serde_json::json!({
        "command": exe.to_string_lossy(),
        "args": ["sidecar"],
        "display_name": "agy-unlock",
        "description": "In-app context & rules budget status, preset switcher, and optional CDP soft overlay.",
        "has_web_ui": true,
        "restart_policy": "always",
        "ui_config": {
            "display_name": "agy-unlock",
            "views": [
                {
                    "entrypoint": "SIDECAR_UI_ENTRYPOINT_AUX_PANE",
                    "path": "/",
                    "title": "agy-unlock"
                }
            ]
        }
    });
    fs::write(
        sdir.join("sidecar.json"),
        serde_json::to_string_pretty(&sidecar_json).unwrap(),
    )?;

    set_config_plugin_enabled(&cfg_dir, true)?;

    let cdp = preserve_cdp.unwrap_or(true);
    let isolated_test = std::env::var_os("AGY_UNLOCK_GEMINI_CONFIG")
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    let cdp_shortcuts_updated = if cdp && !isolated_test {
        crate::cdp::configure_shortcuts(true).ok()
    } else {
        None
    };

    let mut st = journal::load_state()?;
    st.guard_mode = mode;
    st.toast_policy = toast_policy;
    st.footer_badge = footer_badge;
    st.preserve_cdp = cdp;
    journal::save_state(&st)?;

    Ok(PluginStatus {
        installed: true,
        enabled_in_config: true,
        mode,
        toast_policy,
        footer_badge,
        preserve_cdp: cdp,
        cdp_shortcuts_updated,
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
    crate::cdp::cleanup_overlay();
    let st = journal::load_state().unwrap_or_default();
    Ok(PluginStatus {
        installed: false,
        enabled_in_config: false,
        mode: st.guard_mode,
        toast_policy: st.toast_policy,
        footer_badge: st.footer_badge,
        preserve_cdp: st.preserve_cdp,
        cdp_shortcuts_updated: None,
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
        toast_policy: st.toast_policy,
        footer_badge: st.footer_badge,
        preserve_cdp: st.preserve_cdp,
        cdp_shortcuts_updated: None,
        plugin_dir: pdir.to_string_lossy().into_owned(),
        executable,
    })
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
