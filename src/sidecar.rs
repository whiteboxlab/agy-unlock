use crate::cdp::{self, CdpAction, OverlayState};
use crate::discovery::{self, TargetKind};
use crate::engine::{self, ApplyOptions, PatchState, TargetStatus};
use crate::error::{Result, UnlockError};
use crate::i18n::{self, Lang};
use crate::journal;
use crate::plugin::{GuardMode, ToastPolicy};
use crate::rules::{self, PatchProfile, Preset};
use crate::shim;
use serde::Deserialize;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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

struct PendingToast {
    id: String,
    title: String,
    body: String,
}

struct SharedState {
    cached_targets: Vec<TargetStatus>,
    last_scan: Option<Instant>,
    cdp_connected: bool,
    dismissed_sha: Option<String>,
    pending_toast: Option<PendingToast>,
}

/// Run the native Antigravity `SIDECAR_UI_ENTRYPOINT_AUX_PANE` loopback HTTP server plus the
/// optional CDP in-app overlay sync thread (zero Node dependency, zero OS popups, zero forced restarts).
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
        pending_toast: None,
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let patching = Arc::new(AtomicBool::new(false));
    let cdp_wake = Arc::new((Mutex::new(0u64), Condvar::new()));

    // Bind strictly to loopback 127.0.0.1 FIRST (before scanning 250 MB binaries) so the host
    // webview connects immediately and never times out to a blank white screen.
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))?;
    let bound_port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    println!("[agy-unlock] listening on 127.0.0.1:{bound_port}");
    let _ = std::io::stdout().flush();

    if !is_preview {
        // Watchdog thread: exits cleanly when the parent Antigravity language server stops.
        // Parses URL / host:port formats and ONLY arms exit after at least one confirmed connect.
        if let Some(sa) = std::env::var("ANTIGRAVITY_LS_ADDRESS")
            .ok()
            .and_then(|s| parse_ls_socket_addr(&s))
        {
            let stop_w = Arc::clone(&stop);
            let wake_w = Arc::clone(&cdp_wake);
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
                            notify_cdp(&wake_w);
                            break;
                        }
                    }
                }
            });
        }

        // Background startup pass + CDP overlay loop (hot-patches updated binaries on disk silently
        // in Auto mode without ever killing or closing Antigravity; wakes in <50ms on settings/toast).
        let stop_c = Arc::clone(&stop);
        let shared_c = Arc::clone(&shared);
        let patching_c = Arc::clone(&patching);
        let wake_c = Arc::clone(&cdp_wake);
        std::thread::spawn(move || {
            let _ = startup_pass(&shared_c, &patching_c, &wake_c);
            std::thread::sleep(Duration::from_millis(600));
            let mut tick = 0u64;
            let mut seen_seq = 0u64;
            while !stop_c.load(Ordering::Relaxed) {
                let force_rescan = tick % 15 == 0;
                cdp_tick(&shared_c, &patching_c, &wake_c, force_rescan);
                tick = tick.wrapping_add(1);
                let (lock, cvar) = &*wake_c;
                if let Ok(guard) = lock.lock() {
                    let (g, _) = cvar
                        .wait_timeout_while(guard, Duration::from_millis(2000), |s| *s == seen_seq)
                        .unwrap_or_else(|e| e.into_inner());
                    seen_seq = *g;
                } else {
                    std::thread::sleep(Duration::from_millis(2000));
                }
            }
        });
    }

    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let tok = token.clone();
                let pre = Arc::clone(&preload_js);
                let sh = Arc::clone(&shared);
                let pat = Arc::clone(&patching);
                let wk = Arc::clone(&cdp_wake);
                std::thread::spawn(move || {
                    let _ = handle_conn(stream, tok.as_deref(), &pre, &sh, &pat, &wk, is_preview);
                });
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    Ok(())
}

fn notify_cdp(wake: &Arc<(Mutex<u64>, Condvar)>) {
    let (lock, cvar) = &**wake;
    if let Ok(mut seq) = lock.lock() {
        *seq = seq.wrapping_add(1);
        cvar.notify_all();
    }
}

fn startup_pass(
    shared: &Arc<Mutex<SharedState>>,
    patching: &Arc<AtomicBool>,
    cdp_wake: &Arc<(Mutex<u64>, Condvar)>,
) -> Result<()> {
    let state = journal::load_state()?;
    let profile = state.saved_profile.clone().unwrap_or_default();
    let rules_path = state.rules_override_path.clone().map(PathBuf::from);
    let specs = rules::load_rules(rules_path.as_deref())?;
    let targets = discovery::discover_all();

    // Clean unlocked stale `.agy-old*` files from prior sessions & auto-heal managed `agy` CLI.
    for t in &targets {
        let _ = journal::cleanup_stale_old_binaries(&t.path);
        if t.kind == TargetKind::Cli {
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
    }

    let statuses = scan_targets_fresh();
    let ide_status = statuses.iter().find(|s| s.kind == "ide").cloned();
    if let Ok(mut guard) = shared.lock() {
        guard.cached_targets = statuses;
        guard.last_scan = Some(Instant::now());
    }

    // In Auto mode, when Antigravity Desktop updated on disk, hot-patch it in place right away
    // (zero killing, zero closing) and queue a soft toast reminding the user to restart when ready.
    if state.guard_mode == GuardMode::Auto {
        if let Some(ide) = ide_status {
            let needs = ide.state == PatchState::UpdatedNeedsRepatch || ide.patch_upgrade_available;
            if needs {
                hot_patch_desktop_now(shared, patching, cdp_wake, &profile, ide.patch_upgrade_available);
            }
        }
    }
    Ok(())
}

fn hot_patch_desktop_now(
    shared: &Arc<Mutex<SharedState>>,
    patching: &Arc<AtomicBool>,
    cdp_wake: &Arc<(Mutex<u64>, Condvar)>,
    profile: &PatchProfile,
    force: bool,
) {
    if patching
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }
    let state = journal::load_state().unwrap_or_default();
    let rules_path = state.rules_override_path.clone().map(PathBuf::from);
    if let Ok(specs) = rules::load_rules(rules_path.as_deref()) {
        if let Some(ide_t) = discovery::discover_all()
            .into_iter()
            .find(|t| t.kind == TargetKind::Ide)
        {
            let opts = ApplyOptions {
                dry_run: false,
                allow_partial: state.allow_partial,
                defer_if_locked: false,
                force,
                ..ApplyOptions::default()
            };
            if let Ok(out) = engine::apply_patch(&ide_t.path, profile, &specs, &opts) {
                if matches!(out.status.as_str(), "patched" | "repatched") {
                    let lang = resolve_ui_lang(state.ui_lang.as_deref());
                    let is_zh = lang == Lang::Zh;
                    i18n::init(Some(lang));
                    let ctx = i18n::fmt_tokens(profile.context_limit.unwrap_or(734_000));
                    let (title, body) = if out.restart_required {
                        if is_zh {
                            (
                                format!("新版补丁已打好（{ctx}）"),
                                "手动重启 Antigravity 即可生效".to_string(),
                            )
                        } else {
                            (
                                format!("Patch ready ({ctx})"),
                                "Restart Antigravity when convenient to activate".to_string(),
                            )
                        }
                    } else if is_zh {
                        (format!("{ctx} 已生效"), i18n::fmt_profile_brief(profile))
                    } else {
                        (format!("{ctx} active"), i18n::fmt_profile_brief(profile))
                    };
                    if let Ok(mut g) = shared.lock() {
                        g.last_scan = None;
                        g.pending_toast = Some(PendingToast {
                            id: format!("hot-{}-{}", std::process::id(), cdp::short_nonce(&out.new_sha256)),
                            title,
                            body,
                        });
                    }
                    notify_cdp(cdp_wake);
                }
            }
        }
    }
    patching.store(false, Ordering::SeqCst);
}

fn cdp_tick(
    shared: &Arc<Mutex<SharedState>>,
    patching: &Arc<AtomicBool>,
    cdp_wake: &Arc<(Mutex<u64>, Condvar)>,
    force_rescan: bool,
) {
    if cdp::read_active_port().is_none() {
        if let Ok(mut g) = shared.lock() {
            g.cdp_connected = false;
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
            } else if ide.restart_required {
                "restart-required"
            } else {
                "patched"
            };
            (
                st,
                i18n::fmt_tokens(prof.context_limit.unwrap_or(256_000)),
                i18n::fmt_profile_brief(&prof),
            )
        }
        _ => {
            if ide.restart_required {
                (
                    "restart-required",
                    "256K".into(),
                    if is_zh {
                        "已还原官方原版 · 手动重启 Antigravity 生效".into()
                    } else {
                        "Restored to stock — restart Antigravity to activate".into()
                    },
                )
            } else {
                ("stock", "256K".into(), "256K · 24 KB · 20K".into())
            }
        }
    };

    let (dismissed, queued_toast) = shared
        .lock()
        .map(|mut g| (g.dismissed_sha.clone(), g.pending_toast.take()))
        .unwrap_or((None, None));

    let show_update_bar = (status_str == "updated" || status_str == "upgrade")
        && dismissed.as_deref() != Some(ide.sha256.as_str());

    let mut toast_id = None;
    let mut toast_title = None;
    let mut toast_body = None;
    let mut mark_notified = false;

    if let Some(pt) = queued_toast {
        toast_id = Some(pt.id);
        toast_title = Some(pt.title);
        toast_body = Some(pt.body);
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
        toast_id,
        toast_title,
        toast_body,
    };

    let (connected, action) = cdp::sync_overlay(&overlay);
    if let Ok(mut g) = shared.lock() {
        g.cdp_connected = connected;
        if action == Some(CdpAction::DismissUpdate) {
            g.dismissed_sha = Some(ide.sha256.clone());
        }
    }
    let mut state_dirty = false;
    if action == Some(CdpAction::HideFooterBadge) {
        state.footer_badge = false;
        state_dirty = true;
    }
    if connected && mark_notified && state.toast_policy == ToastPolicy::OnChange {
        state.last_notified_patched_sha256 = Some(ide.sha256.clone());
        state_dirty = true;
    }
    if state_dirty {
        let _ = journal::save_state(&state);
    }
    if action == Some(CdpAction::PatchNow) {
        let sh = Arc::clone(shared);
        let pat = Arc::clone(patching);
        let wk = Arc::clone(cdp_wake);
        let prof = state.saved_profile.clone().unwrap_or_default();
        let force = status_str == "upgrade";
        std::thread::spawn(move || {
            hot_patch_desktop_now(&sh, &pat, &wk, &prof, force);
        });
    }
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

fn read_chunk_blocking(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn handle_conn(
    mut stream: TcpStream,
    expected_token: Option<&str>,
    preload_js: &str,
    shared: &Arc<Mutex<SharedState>>,
    patching: &Arc<AtomicBool>,
    cdp_wake: &Arc<(Mutex<u64>, Condvar)>,
    is_preview: bool,
) -> std::io::Result<()> {
    // CRITICAL on Windows: sockets accepted from a non-blocking `TcpListener` inherit
    // non-blocking mode (`FIONBIO`). Switch back to blocking BEFORE reading so delayed
    // HTTP headers never trip `WSAEWOULDBLOCK` and white-screen the sidecar webview.
    stream.set_nonblocking(false)?;
    let _ = stream.set_nodelay(true);
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut raw = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = read_chunk_blocking(&mut stream, &mut chunk)?;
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
        let n = read_chunk_blocking(&mut stream, &mut chunk)?;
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
            #[derive(Deserialize, Default)]
            struct StatusReq {
                force: Option<bool>,
            }
            let force = serde_json::from_slice::<StatusReq>(&body)
                .ok()
                .and_then(|r| r.force)
                .unwrap_or(false);
            let targets = get_or_refresh_targets(shared, force);
            let st = journal::load_state().unwrap_or_default();
            let cdp_on = shared
                .lock()
                .map(|g| g.cdp_connected)
                .unwrap_or(false)
                || cdp::read_active_port().is_some();
            let shim_on = shim::status(None).map(|s| s.installed).unwrap_or(false);
            let payload = serde_json::json!({
                "ok": true,
                "tool_version": env!("CARGO_PKG_VERSION"),
                "lang": st.ui_lang,
                "guard_mode": st.guard_mode,
                "toast_policy": st.toast_policy,
                "footer_badge": st.footer_badge,
                "preserve_cdp": st.preserve_cdp,
                "cdp_connected": cdp_on,
                "shim_installed": shim_on,
                "patching": patching.load(Ordering::Relaxed),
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
            let flipped_auto_on = req.guard_mode == Some(GuardMode::Auto) && st.guard_mode != GuardMode::Auto;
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
                Ok(_) => {
                    notify_cdp(cdp_wake);
                    if flipped_auto_on && !is_preview {
                        let sh = Arc::clone(shared);
                        let pat = Arc::clone(patching);
                        let wk = Arc::clone(cdp_wake);
                        let prof = st.saved_profile.clone().unwrap_or_default();
                        std::thread::spawn(move || {
                            let targets = get_or_refresh_targets(&sh, false);
                            if let Some(ide) = targets.iter().find(|t| t.kind == "ide") {
                                if ide.state == PatchState::UpdatedNeedsRepatch || ide.patch_upgrade_available {
                                    hot_patch_desktop_now(&sh, &pat, &wk, &prof, ide.patch_upgrade_available);
                                }
                            }
                        });
                    }
                    write_json(&mut stream, 200, &serde_json::json!({ "ok": true }))
                }
                Err(e) => write_json(&mut stream, 500, &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/apply") => {
            if is_preview {
                return write_json(
                    &mut stream,
                    200,
                    &serde_json::json!({ "ok": true, "preview": true, "restart_required": true }),
                );
            }
            let prof = match parse_profile_body(&body) {
                Ok(p) => p,
                Err(e) => return write_json(&mut stream, 400, &serde_json::json!({ "error": e.to_string() })),
            };
            if patching
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return write_json(
                    &mut stream,
                    409,
                    &serde_json::json!({ "error": "patch operation already in progress" }),
                );
            }
            let res = apply_all_hot(shared, &prof);
            patching.store(false, Ordering::SeqCst);
            notify_cdp(cdp_wake);
            match res {
                Ok((patched, restart_required)) => write_json(
                    &mut stream,
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "patched_count": patched,
                        "restart_required": restart_required,
                    }),
                ),
                Err(e) => write_json(&mut stream, 409, &serde_json::json!({ "error": e.to_string() })),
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
                    write_json(
                        &mut stream,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "status": out.status,
                            "restart_required": out.restart_required,
                        }),
                    )
                }
                Err(e) => write_json(&mut stream, 409, &serde_json::json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/restore") => {
            if is_preview {
                return write_json(
                    &mut stream,
                    200,
                    &serde_json::json!({ "ok": true, "preview": true, "restart_required": true }),
                );
            }
            if patching
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return write_json(
                    &mut stream,
                    409,
                    &serde_json::json!({ "error": "another operation is in progress" }),
                );
            }
            let res = restore_all_hot(shared);
            patching.store(false, Ordering::SeqCst);
            notify_cdp(cdp_wake);
            match res {
                Ok((restored, restart_required)) => write_json(
                    &mut stream,
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "restored_count": restored,
                        "already_stock": restored == 0,
                        "restart_required": restart_required,
                    }),
                ),
                Err(e) => write_json(&mut stream, 409, &serde_json::json!({ "error": e.to_string() })),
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
            let shortcuts = cdp::configure_shortcuts(true).ok();
            let mut st = journal::load_state().unwrap_or_default();
            st.preserve_cdp = true;
            let _ = journal::save_state(&st);
            write_json(
                &mut stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "restart_required": true,
                    "shortcuts": shortcuts,
                }),
            )
        }
        ("POST", "/api/toast-preview") => {
            let st = journal::load_state().unwrap_or_default();
            let lang = resolve_ui_lang(st.ui_lang.as_deref());
            let is_zh = lang == Lang::Zh;
            i18n::init(Some(lang));
            let prof = st.saved_profile.unwrap_or_default();
            let ctx = i18n::fmt_tokens(prof.context_limit.unwrap_or(734_000));
            let cdp_on = cdp::read_active_port().is_some();
            if cdp_on {
                if let Ok(mut g) = shared.lock() {
                    g.pending_toast = Some(PendingToast {
                        id: format!("preview-{}", journal::unix_now()),
                        title: if is_zh {
                            format!("{ctx} 已生效")
                        } else {
                            format!("{ctx} active")
                        },
                        body: i18n::fmt_profile_brief(&prof),
                    });
                }
                notify_cdp(cdp_wake);
            }
            write_json(&mut stream, 200, &serde_json::json!({ "ok": true, "cdp_connected": cdp_on }))
        }
        _ => write_resp(&mut stream, 404, "text/plain", b"Not found"),
    }
}

fn apply_all_hot(shared: &Arc<Mutex<SharedState>>, prof: &PatchProfile) -> Result<(usize, bool)> {
    let mut st = journal::load_state().unwrap_or_default();
    st.saved_profile = Some(prof.clone());
    journal::save_state(&st)?;
    let specs = rules::load_rules(st.rules_override_path.as_deref().map(std::path::Path::new))?;
    let targets = discovery::discover_all();
    if targets.is_empty() {
        return Err(UnlockError::NoTargets);
    }

    let mut patched = 0usize;
    let mut restart_required = false;
    let mut ide_err: Option<UnlockError> = None;

    for t in &targets {
        let opts = ApplyOptions {
            allow_partial: st.allow_partial,
            ..ApplyOptions::default()
        };
        match engine::apply_patch(&t.path, prof, &specs, &opts) {
            Ok(out) => {
                if matches!(out.status.as_str(), "patched" | "repatched" | "restored-to-stock") {
                    patched += 1;
                }
                if t.kind == TargetKind::Ide && out.restart_required {
                    restart_required = true;
                }
            }
            Err(e) => {
                if t.kind == TargetKind::Ide {
                    ide_err = Some(e);
                }
            }
        }
    }

    if let Ok(mut g) = shared.lock() {
        g.last_scan = None;
    }
    if let Some(err) = ide_err {
        return Err(err);
    }
    Ok((patched, restart_required))
}

fn restore_all_hot(shared: &Arc<Mutex<SharedState>>) -> Result<(usize, bool)> {
    let targets = discovery::discover_all();
    if targets.is_empty() {
        return Err(UnlockError::NoTargets);
    }
    let mut restored = 0usize;
    let mut restart_required = false;
    let mut ide_err: Option<UnlockError> = None;

    for t in &targets {
        match engine::restore_binary(&t.path, false, false, false) {
            Ok(out) => {
                if out.status == "restored" {
                    restored += 1;
                }
                if t.kind == TargetKind::Ide && out.restart_required {
                    restart_required = true;
                }
            }
            Err(UnlockError::Journal(_)) => {}
            Err(e) => {
                if t.kind == TargetKind::Ide {
                    ide_err = Some(e);
                }
            }
        }
    }

    if let Ok(mut st) = journal::load_state() {
        st.last_notified_patched_sha256 = None;
        let _ = journal::save_state(&st);
    }
    if let Ok(mut g) = shared.lock() {
        g.last_scan = None;
    }
    if let Some(err) = ide_err {
        return Err(err);
    }
    Ok((restored, restart_required))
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
