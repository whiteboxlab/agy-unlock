use crate::cdp::{self, CdpAction, OverlayState};
use crate::discovery::{self, TargetKind};
use crate::engine::{self, ApplyOptions, PatchState, TargetStatus};
use crate::error::{Result, UnlockError};
use crate::i18n::{self, Lang};
use crate::journal;
use crate::plugin::{GuardMode, ToastPolicy};
use crate::relaunch;
use crate::rules::{self, PatchProfile, Preset};
use crate::shim;
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PANEL_HTML: &str = include_str!("../assets/panel.html");
const LOGO_SVG: &str = include_str!("../assets/logo.svg");

const FALLBACK_PRELOAD_JS: &str = r#"(function(){
  const p = new URLSearchParams(location.search);
  const tok = p.get('token');
  window.sidecar = {
    conversationId: p.get('conversationId') || '',
    fetch(url, opts = {}) {
      const h = new Headers(opts.headers || {});
      h.set('Content-Type', 'application/json');
      if (tok) h.set('X-Sidecar-Token', tok);
      return fetch(url, { ...opts, headers: h });
    },
    ui: { setTabTitle(t){ if (t) document.title = 'agy-unlock · ' + t; }, toggleAuxPane(){} },
    getWorkspaceUris: async () => [],
    onWorkspaceChange: () => () => {}
  };
})();"#;

#[derive(Debug, Clone)]
struct AutoRepatchPending {
    sha256: String,
    force: bool,
    deadline: Instant,
    shown_in_cdp: bool,
}

struct SharedState {
    cached_targets: Vec<TargetStatus>,
    last_scan: Option<Instant>,
    cdp_connected: bool,
    dismissed_sha: Option<String>,
    pending_preview_toast: Option<String>,
    auto_repatch: Option<AutoRepatchPending>,
}

/// Run the native Antigravity `SIDECAR_UI_ENTRYPOINT_AUX_PANE` loopback HTTP server plus the
/// optional CDP in-app overlay sync thread (zero Node dependency, ~3–4 MB RSS, zero OS popups).
pub fn run_sidecar(preview_port: Option<u16>) -> Result<()> {
    let is_preview = preview_port.is_some();
    let port: u16 = match preview_port {
        Some(p) => p,
        None => std::env::var("ANTIGRAVITY_SIDECAR_WEB_PORT")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| {
                UnlockError::Config(
                    "missing ANTIGRAVITY_SIDECAR_WEB_PORT (pass --preview-port <port> for standalone browser preview)".into(),
                )
            })?,
    };
    let token = if is_preview {
        None
    } else {
        let t = std::env::var("ANTIGRAVITY_SIDECAR_UI_TOKEN")
            .unwrap_or_default()
            .trim()
            .to_string();
        if t.is_empty() {
            return Err(UnlockError::Config(
                "refusing to start sidecar UI without ANTIGRAVITY_SIDECAR_UI_TOKEN".into(),
            ));
        }
        Some(t)
    };

    let preload_js = Arc::new(load_host_preload_js());
    let shared = Arc::new(Mutex::new(SharedState {
        cached_targets: vec![],
        last_scan: None,
        cdp_connected: false,
        dismissed_sha: None,
        pending_preview_toast: None,
        auto_repatch: None,
    }));
    let stop = Arc::new(AtomicBool::new(false));

    // Opportunistic startup pass (auto-heals idle `agy` CLI and auto-relaunches if mode == auto).
    if !is_preview {
        let _ = startup_pass(&shared);
    }

    // Bind strictly to loopback 127.0.0.1.
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))?;
    let bound_port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    println!("[agy-unlock] listening on 127.0.0.1:{bound_port}");

    // Watchdog thread: exits cleanly when the parent Antigravity language server stops.
    // Parses URL / host:port formats and ONLY arms exit after at least one confirmed connect
    // (never falsely kills the sidecar when the host passes e.g. `https://127.0.0.1:PORT`).
    if !is_preview {
        if let Some(sa) = std::env::var("ANTIGRAVITY_LS_ADDRESS")
            .ok()
            .and_then(|s| parse_ls_socket_addr(&s))
        {
            let stop_w = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut ever_connected = false;
                let mut misses = 0u32;
                while !stop_w.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(5));
                    let alive = TcpStream::connect_timeout(&sa, Duration::from_millis(900)).is_ok();
                    if alive {
                        ever_connected = true;
                        misses = 0;
                    } else if ever_connected {
                        misses += 1;
                        if misses >= 3 {
                            cdp::cleanup_overlay();
                            stop_w.store(true, Ordering::Relaxed);
                            break;
                        }
                    }
                }
            });
        }

        // Optional CDP in-app overlay + auto-repatch countdown loop.
        let stop_c = Arc::clone(&stop);
        let shared_c = Arc::clone(&shared);
        std::thread::spawn(move || {
            // Brief initial delay so Electron finishes rendering the main composer window.
            std::thread::sleep(Duration::from_millis(1400));
            let mut tick = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                let force_rescan = tick % 15 == 0;
                cdp_tick(&shared_c, force_rescan);
                let counting = shared_c
                    .lock()
                    .map(|g| g.auto_repatch.is_some())
                    .unwrap_or(false);
                tick = tick.wrapping_add(1);
                std::thread::sleep(Duration::from_millis(if counting { 600 } else { 2000 }));
            }
        });
    }

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let tok = token.clone();
                let pre = Arc::clone(&preload_js);
                let sh = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let _ = handle_conn(stream, tok.as_deref(), &pre, &sh, is_preview);
                });
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Ok(())
}

fn startup_pass(shared: &Arc<Mutex<SharedState>>) -> Result<()> {
    let state = journal::load_state()?;
    let profile = state.saved_profile.clone().unwrap_or_default();
    let rules_path = state.rules_override_path.clone().map(PathBuf::from);
    let specs = rules::load_rules(rules_path.as_deref())?;
    let targets = discovery::discover_all();

    // Heal idle `agy` CLI silently when already managed.
    for t in targets.iter().filter(|t| t.kind == TargetKind::Cli) {
        if let Ok(cur_sha) = journal::sha256_file(&t.path) {
            if let Ok(Some(j)) = journal::load_journal(&t.path) {
                if j.patched_sha256 != cur_sha || journal::journal_needs_rule_upgrade(&j) {
                    let _ = engine::apply_patch(
                        &t.path,
                        &profile,
                        &specs,
                        &ApplyOptions {
                            allow_partial: state.allow_partial,
                            defer_if_locked: true,
                            ..ApplyOptions::default()
                        },
                    );
                }
            }
        }
    }

    // Prime status cache.
    let statuses = scan_targets_fresh();
    let ide_status = statuses.iter().find(|s| s.kind == "ide").cloned();
    if let Ok(mut guard) = shared.lock() {
        guard.cached_targets = statuses;
        guard.last_scan = Some(Instant::now());
    }

    // In `auto` mode, if Desktop was overwritten by an update, verify rules via `dry_run` and arm
    // a visible 4-second in-app countdown (with Cancel / Restart Now) instead of killing abruptly.
    if state.guard_mode == GuardMode::Auto {
        if let Some(ide) = ide_status {
            let needs = ide.state == PatchState::UpdatedNeedsRepatch || ide.patch_upgrade_available;
            if needs && state.last_auto_relaunch_sha256.as_deref() != Some(ide.sha256.as_str()) {
                let p = PathBuf::from(&ide.path);
                let dry = engine::apply_patch(
                    &p,
                    &profile,
                    &specs,
                    &ApplyOptions {
                        dry_run: true,
                        allow_partial: state.allow_partial,
                        force: ide.patch_upgrade_available,
                        ..ApplyOptions::default()
                    },
                );
                if dry.is_ok() {
                    if let Ok(mut guard) = shared.lock() {
                        guard.auto_repatch = Some(AutoRepatchPending {
                            sha256: ide.sha256.clone(),
                            force: ide.patch_upgrade_available,
                            deadline: Instant::now() + Duration::from_secs(6),
                            shown_in_cdp: false,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn cdp_tick(shared: &Arc<Mutex<SharedState>>, force_rescan: bool) {
    let port_ready = cdp::read_active_port().is_some();
    if !port_ready {
        let expired = shared
            .lock()
            .ok()
            .and_then(|mut g| {
                g.cdp_connected = false;
                if let Some(ref p) = g.auto_repatch {
                    if Instant::now() >= p.deadline {
                        return g.auto_repatch.take();
                    }
                }
                None
            });
        if let Some(pend) = expired {
            trigger_auto_repatch(&pend.sha256, pend.force);
        }
        return;
    }

    let targets = get_or_refresh_targets(shared, force_rescan);
    let Some(ide) = targets.iter().find(|t| t.kind == "ide") else {
        return;
    };
    let mut state = journal::load_state().unwrap_or_default();
    let lang = resolve_ui_lang(state.ui_lang.as_deref());
    let is_zh = lang == Lang::Zh;
    i18n::init(Some(lang));

    let (status_str, ctx_label, brief) = match ide.state {
        PatchState::UpdatedNeedsRepatch => {
            let prof = state.saved_profile.clone().unwrap_or_default();
            (
                "updated",
                i18n::fmt_tokens(prof.context_limit.unwrap_or(734_000)),
                i18n::fmt_profile_brief(&prof),
            )
        }
        PatchState::Patched | PatchState::PatchedPartial => {
            let prof = ide
                .active_profile
                .clone()
                .or_else(|| state.saved_profile.clone())
                .unwrap_or_default();
            let st = if ide.patch_upgrade_available {
                "upgrade"
            } else {
                "patched"
            };
            (
                st,
                i18n::fmt_tokens(prof.context_limit.unwrap_or(256_000)),
                i18n::fmt_profile_brief(&prof),
            )
        }
        _ => ("stock", "256K".into(), "256K · 24 KB · 20K".into()),
    };

    let (dismissed, preview_nonce, pending_auto) = shared
        .lock()
        .map(|mut g| {
            let pa = g.auto_repatch.clone();
            (g.dismissed_sha.clone(), g.pending_preview_toast.take(), pa)
        })
        .unwrap_or((None, None, None));

    // If user toggled auto-repatch OFF mid-countdown, cancel immediately.
    let pending_auto = if state.guard_mode != GuardMode::Auto {
        if let Ok(mut g) = shared.lock() {
            g.auto_repatch = None;
        }
        None
    } else {
        pending_auto.filter(|p| p.sha256 == ide.sha256)
    };

    let auto_repatch_secs = pending_auto.as_ref().map(|p| {
        if !p.shown_in_cdp {
            4u32
        } else {
            let rem = p.deadline.saturating_duration_since(Instant::now());
            rem.as_secs().clamp(0, 10) as u32
        }
    });

    let show_update_bar = (status_str == "updated" || status_str == "upgrade")
        && dismissed.as_deref() != Some(ide.sha256.as_str());

    let mut toast_id = None;
    let mut toast_title = None;
    let mut toast_body = None;
    let mut mark_notified = false;
    let mut clear_auto_notice = false;

    if let Some(nonce) = preview_nonce {
        toast_id = Some(nonce);
        toast_title = Some(if is_zh {
            format!("{ctx_label} 已生效")
        } else {
            format!("{ctx_label} active")
        });
        toast_body = Some(brief.clone());
    } else if status_str == "patched" && state.last_auto_repatch_notice {
        let ver = ide
            .version_hint
            .as_deref()
            .map(|v| format!(" (v{v})"))
            .unwrap_or_default();
        toast_id = Some(format!(
            "auto-{}-{}",
            std::process::id(),
            cdp::short_nonce(&ide.sha256)
        ));
        toast_title = Some(if is_zh {
            format!("已自动续补 · {ctx_label} 已生效")
        } else {
            format!("Auto-repatched · {ctx_label} active")
        });
        toast_body = Some(format!("{brief}{ver}"));
        mark_notified = true;
        clear_auto_notice = true;
    } else if status_str == "patched"
        && should_show_toast(
            state.toast_policy,
            state.last_notified_patched_sha256.as_deref(),
            &ide.sha256,
        )
    {
        let ver = ide
            .version_hint
            .as_deref()
            .map(|v| format!(" (v{v})"))
            .unwrap_or_default();
        toast_id = Some(format!(
            "boot-{}-{}",
            std::process::id(),
            cdp::short_nonce(&ide.sha256)
        ));
        toast_title = Some(if is_zh {
            format!("{ctx_label} 已生效")
        } else {
            format!("{ctx_label} active")
        });
        toast_body = Some(format!("{brief}{ver}"));
        mark_notified = true;
    }

    let overlay = OverlayState {
        version: env!("CARGO_PKG_VERSION").into(),
        lang: if is_zh { "zh".into() } else { "en".into() },
        status: status_str.into(),
        context_label: ctx_label,
        brief,
        ide_version: ide.version_hint.clone(),
        show_footer_badge: state.footer_badge,
        show_update_bar,
        auto_repatch_secs: auto_repatch_secs.filter(|&n| n > 0),
        toast_id,
        toast_title,
        toast_body,
    };

    let (connected, action) = cdp::sync_overlay(&overlay);
    let mut fire_countdown: Option<AutoRepatchPending> = None;
    let mut cancelled_sha: Option<String> = None;
    if let Ok(mut g) = shared.lock() {
        g.cdp_connected = connected;
        if action == Some(CdpAction::DismissUpdate) {
            g.dismissed_sha = Some(ide.sha256.clone());
            if let Some(p) = g.auto_repatch.take() {
                cancelled_sha = Some(p.sha256);
            }
        } else if action == Some(CdpAction::Relaunch) {
            g.auto_repatch = None;
        } else if let Some(ref mut p) = g.auto_repatch {
            if connected && !p.shown_in_cdp {
                // Guarantee a full 4-second visible countdown once rendered inside the window.
                p.shown_in_cdp = true;
                p.deadline = Instant::now() + Duration::from_secs(4);
            } else if Instant::now() >= p.deadline {
                fire_countdown = g.auto_repatch.take();
            }
        }
    }
    let mut state_dirty = false;
    if action == Some(CdpAction::HideFooterBadge) {
        state.footer_badge = false;
        state_dirty = true;
    }
    if let Some(sha) = cancelled_sha {
        state.last_auto_relaunch_sha256 = Some(sha);
        state_dirty = true;
    }
    if connected && clear_auto_notice {
        state.last_auto_repatch_notice = false;
        state_dirty = true;
    }
    if connected && mark_notified && state.toast_policy == ToastPolicy::OnChange {
        state.last_notified_patched_sha256 = Some(ide.sha256.clone());
        state_dirty = true;
    }
    if state_dirty {
        let _ = journal::save_state(&state);
    }
    if action == Some(CdpAction::Relaunch) {
        trigger_auto_repatch(&ide.sha256, status_str == "upgrade");
    } else if let Some(pend) = fire_countdown {
        trigger_auto_repatch(&pend.sha256, pend.force);
    }
}

fn trigger_auto_repatch(sha256: &str, force: bool) {
    let mut st = journal::load_state().unwrap_or_default();
    st.last_auto_relaunch_sha256 = Some(sha256.to_string());
    st.last_auto_repatch_notice = true;
    let _ = journal::save_state(&st);
    let cdp_on = st.preserve_cdp || relaunch::detect_cdp_active();
    let _ = relaunch::spawn_detached_relaunch(
        300,
        cdp_on,
        st.allow_partial,
        force,
        false,
        &st.extra_launch_args,
    );
}

/// Parse `ANTIGRAVITY_LS_ADDRESS` in bare (`127.0.0.1:12345`, `localhost:12345`, `[::1]:12345`)
/// or URL (`http://127.0.0.1:12345`, `https://localhost:12345/api`) form strictly to a loopback SocketAddr.
pub fn parse_ls_socket_addr(raw: &str) -> Option<SocketAddr> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    for scheme in ["https://", "http://", "dns:///", "unix://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            if scheme == "unix://" {
                return None;
            }
            s = rest;
            break;
        }
    }
    let host_port = s.split('/').next()?.trim();
    if let Ok(sa) = host_port.parse::<SocketAddr>() {
        return sa.ip().is_loopback().then_some(sa);
    }
    if let Some(port_str) = host_port
        .strip_prefix("localhost:")
        .or_else(|| host_port.strip_prefix("LOCALHOST:"))
    {
        let port: u16 = port_str.parse().ok()?;
        if port > 0 {
            return Some(SocketAddr::from(([127, 0, 0, 1], port)));
        }
    }
    None
}

pub fn should_show_toast(policy: ToastPolicy, last_notified: Option<&str>, cur_sha: &str) -> bool {
    match policy {
        ToastPolicy::Off => false,
        ToastPolicy::Always => true,
        ToastPolicy::OnChange => last_notified != Some(cur_sha),
    }
}

fn get_or_refresh_targets(shared: &Arc<Mutex<SharedState>>, force: bool) -> Vec<TargetStatus> {
    if !force {
        if let Ok(g) = shared.lock() {
            if let Some(ts) = g.last_scan {
                if ts.elapsed() < Duration::from_secs(12) && !g.cached_targets.is_empty() {
                    return g.cached_targets.clone();
                }
            }
        }
    }
    let fresh = scan_targets_fresh();
    if let Ok(mut g) = shared.lock() {
        g.cached_targets = fresh.clone();
        g.last_scan = Some(Instant::now());
    }
    fresh
}

fn scan_targets_fresh() -> Vec<TargetStatus> {
    discovery::discover_all()
        .into_iter()
        .filter_map(|t| {
            engine::inspect_status(&t.path, &t.label, t.kind.as_str(), t.version_hint).ok()
        })
        .collect()
}

fn load_host_preload_js() -> String {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    if let Some(h) = home {
        let p = h
            .join(".gemini")
            .join("antigravity")
            .join("lib")
            .join("node_modules")
            .join("sidecar_sdk")
            .join("preload.js");
        if let Ok(text) = std::fs::read_to_string(p) {
            return text;
        }
    }
    FALLBACK_PRELOAD_JS.to_string()
}

fn resolve_ui_lang(pref: Option<&str>) -> Lang {
    match pref {
        Some("zh") => Lang::Zh,
        Some("en") => Lang::En,
        _ => i18n::current(),
    }
}

fn handle_conn(
    mut stream: TcpStream,
    expected_token: Option<&str>,
    preload_js: &str,
    shared: &Arc<Mutex<SharedState>>,
    is_preview: bool,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 32 * 1024 {
            return write_resp(&mut stream, 413, "text/plain", b"Header too large");
        }
    };

    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let mut content_len = 0usize;
    let mut hdr_token: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "content-length" {
                content_len = vt.parse().unwrap_or(0);
            } else if kl == "x-sidecar-token" {
                hdr_token = Some(vt.to_string());
            }
        }
    }

    if content_len > 256 * 1024 {
        return write_resp(&mut stream, 413, "text/plain", b"Payload too large");
    }
    let mut body = raw[header_end..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);

    // Token validation on all non-GET routes (mirrors official sidecar_sdk).
    if method != "GET" {
        if let Some(exp) = expected_token {
            let qtok = query_param(query, "token");
            let provided = hdr_token.as_deref().or(qtok.as_deref());
            if provided != Some(exp) {
                return write_json(&mut stream, 401, &serde_json::json!({ "error": "unauthorized" }));
            }
        }
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/ui.html") | ("GET", "/index.html") => {
            write_resp(&mut stream, 200, "text/html; charset=utf-8", PANEL_HTML.as_bytes())
        }
        ("GET", "/preload.js") => {
            write_resp(&mut stream, 200, "application/javascript; charset=utf-8", preload_js.as_bytes())
        }
        ("GET", "/logo.svg") => {
            write_resp(&mut stream, 200, "image/svg+xml; charset=utf-8", LOGO_SVG.as_bytes())
        }
        ("POST", "/_sidecar/get-conversation-metadata") => {
            write_json(&mut stream, 200, &serde_json::json!({}))
        }
        ("POST", "/api/status") => {
            let targets = get_or_refresh_targets(shared, false);
            let st = journal::load_state().unwrap_or_default();
            let cdp_on = shared
                .lock()
                .map(|g| g.cdp_connected)
                .unwrap_or(false)
                || cdp::read_active_port().is_some();
            let auto_secs = shared.lock().ok().and_then(|g| {
                g.auto_repatch.as_ref().map(|p| {
                    p.deadline
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        .clamp(1, 10) as u32
                })
            });
            let shim_on = shim::status(None).map(|s| s.installed).unwrap_or(false);
            let payload = serde_json::json!({
                "ok": true,
                "tool_version": env!("CARGO_PKG_VERSION"),
                "lang": st.ui_lang,
                "guard_mode": st.guard_mode,
                "toast_policy": st.toast_policy,
                "footer_badge": st.footer_badge,
                "auto_repatch_secs": auto_secs,
                "preserve_cdp": st.preserve_cdp,
                "cdp_connected": cdp_on,
                "shim_installed": shim_on,
                "last_relaunch_error": st.last_relaunch_error,
                "saved_profile": st.saved_profile.unwrap_or_default(),
                "targets": targets,
            });
            write_json(&mut stream, 200, &payload)
        }
        ("POST", "/api/settings") => {
            #[derive(Deserialize, Default)]
            struct PatchReq {
                guard_mode: Option<GuardMode>,
                toast_policy: Option<ToastPolicy>,
                footer_badge: Option<bool>,
                lang: Option<String>,
            }
            let req: PatchReq = serde_json::from_slice(&body).unwrap_or_default();
            let mut st = journal::load_state().unwrap_or_default();
            if let Some(m) = req.guard_mode {
                st.guard_mode = m;
            }
            if let Some(tp) = req.toast_policy {
                st.toast_policy = tp;
            }
            if let Some(fb) = req.footer_badge {
                st.footer_badge = fb;
            }
            if let Some(l) = req.lang {
                if l == "zh" || l == "en" {
                    st.ui_lang = Some(l);
                } else {
                    st.ui_lang = None;
                }
            }
            match journal::save_state(&st) {
                Ok(_) => write_json(&mut stream, 200, &serde_json::json!({ "ok": true })),
                Err(e) => write_json(&mut stream, 500, &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/apply-relaunch") => {
            if is_preview {
                return write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "preview": true }));
            }
            match parse_profile_body(&body) {
                Ok(prof) => {
                    if let Ok(mut g) = shared.lock() {
                        g.auto_repatch = None;
                    }
                    let mut st = journal::load_state().unwrap_or_default();
                    st.saved_profile = Some(prof);
                    st.last_auto_relaunch_sha256 = None;
                    st.last_relaunch_error = None;
                    if let Err(e) = journal::save_state(&st) {
                        return write_json(&mut stream, 500, &serde_json::json!({ "error": e.to_string() }));
                    }
                    let cdp_on = st.preserve_cdp || relaunch::detect_cdp_active();
                    match relaunch::spawn_detached_relaunch(
                        500,
                        cdp_on,
                        st.allow_partial,
                        false,
                        false,
                        &st.extra_launch_args,
                    ) {
                        Ok(_) => write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "restarting": true })),
                        Err(e) => write_json(&mut stream, 500, &serde_json::json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => write_json(&mut stream, 400, &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/apply-cli") => {
            if is_preview {
                return write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "status": "preview" }));
            }
            let prof = match parse_profile_body(&body) {
                Ok(p) => p,
                Err(e) => return write_json(&mut stream, 400, &serde_json::json!({ "error": e.to_string() })),
            };
            let st = journal::load_state().unwrap_or_default();
            let specs = match rules::load_rules(st.rules_override_path.as_deref().map(std::path::Path::new)) {
                Ok(s) => s,
                Err(e) => return write_json(&mut stream, 500, &serde_json::json!({ "error": e.to_string() })),
            };
            let Some(cli_t) = discovery::discover_all().into_iter().find(|t| t.kind == TargetKind::Cli) else {
                return write_json(&mut stream, 404, &serde_json::json!({ "error": "agy CLI not found" }));
            };
            match engine::apply_patch(
                &cli_t.path,
                &prof,
                &specs,
                &ApplyOptions {
                    allow_partial: st.allow_partial,
                    ..ApplyOptions::default()
                },
            ) {
                Ok(out) => {
                    if let Ok(mut g) = shared.lock() {
                        g.last_scan = None;
                    }
                    write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "status": out.status }))
                }
                Err(e) => write_json(&mut stream, 409, &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/restore-relaunch") => {
            if is_preview {
                return write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "preview": true }));
            }
            if let Ok(mut g) = shared.lock() {
                g.auto_repatch = None;
            }
            let mut st = journal::load_state().unwrap_or_default();
            st.last_relaunch_error = None;
            let _ = journal::save_state(&st);
            let cdp_on = st.preserve_cdp || relaunch::detect_cdp_active();
            match relaunch::spawn_detached_relaunch(
                500,
                cdp_on,
                st.allow_partial,
                false,
                true,
                &st.extra_launch_args,
            ) {
                Ok(_) => write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "restarting": true })),
                Err(e) => write_json(&mut stream, 500, &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/shim-toggle") => {
            if is_preview {
                return write_json(&mut stream, 200, &serde_json::json!({ "ok": true }));
            }
            #[derive(Deserialize)]
            struct Req {
                enable: bool,
            }
            let enable = serde_json::from_slice::<Req>(&body).map(|r| r.enable).unwrap_or(true);
            let res = if enable {
                shim::install(None)
            } else {
                shim::uninstall(None)
            };
            match res {
                Ok(s) => write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "installed": s.installed })),
                Err(e) => write_json(&mut stream, 500, &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/cdp-enable") => {
            if is_preview {
                return write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "preview": true }));
            }
            if let Ok(mut g) = shared.lock() {
                g.auto_repatch = None;
            }
            let shortcuts = cdp::configure_shortcuts(true).ok();
            let mut st = journal::load_state().unwrap_or_default();
            st.preserve_cdp = true;
            st.last_relaunch_error = None;
            let _ = journal::save_state(&st);
            match relaunch::spawn_detached_relaunch(
                450,
                true,
                st.allow_partial,
                false,
                false,
                &st.extra_launch_args,
            ) {
                Ok(_) => write_json(
                    &mut stream,
                    200,
                    &serde_json::json!({ "ok": true, "restarting": true, "shortcuts": shortcuts }),
                ),
                Err(e) => write_json(&mut stream, 500, &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/cancel-auto-repatch") => {
            let cancelled = shared.lock().ok().and_then(|mut g| {
                let p = g.auto_repatch.take();
                if let Some(ref pend) = p {
                    g.dismissed_sha = Some(pend.sha256.clone());
                }
                p
            });
            if let Some(pend) = cancelled {
                let mut st = journal::load_state().unwrap_or_default();
                st.last_auto_relaunch_sha256 = Some(pend.sha256);
                let _ = journal::save_state(&st);
            }
            write_json(&mut stream, 200, &serde_json::json!({ "ok": true }))
        }
        ("POST", "/api/toast-preview") => {
            let nonce = format!("preview-{}", journal::unix_now());
            let cdp_on = cdp::read_active_port().is_some();
            if cdp_on {
                if let Ok(mut g) = shared.lock() {
                    g.pending_preview_toast = Some(nonce);
                }
            }
            write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "cdp_connected": cdp_on }))
        }
        _ => write_resp(&mut stream, 404, "text/plain", b"Not found"),
    }
}

fn parse_profile_body(body: &[u8]) -> Result<PatchProfile> {
    #[derive(Deserialize)]
    struct Req {
        preset: Option<String>,
        context_limit: Option<u64>,
        rule_file_bytes: Option<u64>,
        rules_budget: Option<u64>,
    }
    let req: Req = serde_json::from_slice(body)
        .map_err(|e| UnlockError::Config(format!("invalid JSON body: {e}")))?;
    let mut prof = match req.preset.as_deref() {
        Some("balanced") => Preset::Balanced.to_profile(),
        Some("max") => Preset::Max.to_profile(),
        _ => Preset::Extended.to_profile(),
    };
    if let Some(c) = req.context_limit {
        prof.context_limit = Some(c);
    }
    if let Some(r) = req.rule_file_bytes {
        prof.rule_file_bytes = Some(r);
    }
    if let Some(b) = req.rules_budget {
        prof.rules_budget = Some(b);
    }
    if req.preset.is_none() {
        prof.preset_name = None;
    }
    prof.validate()?;
    Ok(prof)
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case(key) {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn write_json(stream: &mut TcpStream, status: u16, value: &serde_json::Value) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_resp(stream, status, "application/json; charset=utf-8", &body)
}

fn write_resp(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}
