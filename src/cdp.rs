use crate::error::{Result, UnlockError};
use crate::relaunch;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Optional CDP-based in-app overlay state pushed strictly over `127.0.0.1` when Antigravity
/// exposes `DevToolsActivePort`. If CDP is off, everything silently no-ops and the native
/// `SIDECAR_UI_ENTRYPOINT_AUX_PANE` panel still works 100%.
#[derive(Debug, Clone, Serialize)]
pub struct OverlayState {
    pub version: String,
    pub lang: String,
    /// `patched` | `updated` | `upgrade` | `stock`
    pub status: String,
    pub context_label: String,
    pub brief: String,
    pub ide_version: Option<String>,
    pub show_footer_badge: bool,
    pub show_update_bar: bool,
    /// When `Some(n)`, render an in-app auto-repatch countdown (`n` seconds left) with Cancel & Restart Now buttons.
    pub auto_repatch_secs: Option<u32>,
    /// Non-empty unique nonce triggers a single fade-in/fade-out in-app toast inside Antigravity.
    pub toast_id: Option<String>,
    pub toast_title: Option<String>,
    pub toast_body: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct CdpTarget {
    #[serde(default)]
    r#type: String,
    #[serde(default)]
    url: String,
    #[serde(rename = "webSocketDebuggerUrl")]
    ws_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CdpAction {
    Relaunch,
    DismissUpdate,
    HideFooterBadge,
}

/// Map the string polled from `window.__agyUnlockPendingAction` to a typed action.
pub fn parse_cdp_action(raw: Option<&str>) -> Option<CdpAction> {
    match raw {
        Some("relaunch") => Some(CdpAction::Relaunch),
        Some("dismiss") => Some(CdpAction::DismissUpdate),
        Some("hide_badge") => Some(CdpAction::HideFooterBadge),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CdpShortcutStatus {
    pub active_port: Option<u16>,
    pub port_file: Option<String>,
    pub detail: String,
}

/// Read local Antigravity `DevToolsActivePort` strictly validating loopback port `1..=65535`.
pub fn read_active_port() -> Option<u16> {
    let p = relaunch::devtools_active_port_path()?;
    let text = std::fs::read_to_string(p).ok()?;
    let first = text.lines().next()?.trim();
    let port: u16 = first.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

pub fn shortcut_status() -> CdpShortcutStatus {
    let pf = relaunch::devtools_active_port_path();
    let port = read_active_port();
    let detail = match port {
        Some(p) => format!("CDP connected on 127.0.0.1:{p}"),
        None => "CDP not active (native side panel still works; run `agy-unlock cdp enable` for in-app toast & footer pill)".into(),
    };
    CdpShortcutStatus {
        active_port: port,
        port_file: pf.map(|p| p.to_string_lossy().into_owned()),
        detail,
    }
}

/// Sync the Shadow-DOM-isolated in-app overlay across visible Antigravity page targets and poll
/// any user click action (`window.__agyUnlockPendingAction`) without requiring CORS or CSP changes.
pub fn sync_overlay(state: &OverlayState) -> (bool, Option<CdpAction>) {
    let Some(port) = read_active_port() else {
        return (false, None);
    };
    let Ok(targets) = list_page_targets(port) else {
        return (false, None);
    };
    let state_json = match serde_json::to_string(state) {
        Ok(s) => s,
        Err(_) => return (false, None),
    };
    let expr = build_overlay_script(&state_json);
    let mut connected_any = false;
    let mut action: Option<CdpAction> = None;

    for t in targets {
        let Some(ws_url) = t.ws_url else { continue };
        let Some(ws_path) = extract_loopback_ws_path(&ws_url, port) else {
            continue;
        };
        if let Ok(val) = cdp_eval(port, &ws_path, &expr) {
            connected_any = true;
            if action.is_none() {
                action = parse_cdp_action(val.as_deref());
            }
        }
    }
    (connected_any, action)
}

/// Cleanly remove injected Shadow-DOM nodes from all open Antigravity windows (e.g. on shutdown).
pub fn cleanup_overlay() {
    let Some(port) = read_active_port() else {
        return;
    };
    let Ok(targets) = list_page_targets(port) else {
        return;
    };
    let expr = r#"(() => {
      if (window.__agyUnlockObserver) { try { window.__agyUnlockObserver.disconnect(); } catch {} delete window.__agyUnlockObserver; }
      if (window.__agyUnlockCdTimer) { clearInterval(window.__agyUnlockCdTimer); delete window.__agyUnlockCdTimer; }
      if (window.__agyUnlockTipTimer) { clearTimeout(window.__agyUnlockTipTimer); delete window.__agyUnlockTipTimer; }
      delete window.__agyUnlockState;
      delete window.__agyUnlockMount;
      delete window.__agyUnlockShowTip;
      delete window.__agyUnlockHideTip;
      document.querySelectorAll('#agy-unlock-overlay-host, [data-agy-unlock-pill]').forEach(el => el.remove());
      delete window.__agyUnlockPendingAction;
      return 'ok';
    })()"#;
    for t in targets {
        if let Some(ws_url) = t.ws_url {
            if let Some(ws_path) = extract_loopback_ws_path(&ws_url, port) {
                let _ = cdp_eval(port, &ws_path, expr);
            }
        }
    }
}

/// Toggle `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1` on Antigravity Windows shortcuts.
pub fn configure_shortcuts(enable: bool) -> Result<String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = if enable {
            r#"
$dirs = @(
  [Environment]::GetFolderPath('Desktop'),
  [Environment]::GetFolderPath('StartMenu'),
  (Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar')
) | Where-Object { $_ -and (Test-Path $_) }
$sh = New-Object -ComObject WScript.Shell
$updated = 0; $total = 0
foreach ($d in $dirs) {
  Get-ChildItem $d -Filter '*.lnk' -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
    try {
      $l = $sh.CreateShortcut($_.FullName)
      if ($l.TargetPath -and ((Split-Path -Leaf $l.TargetPath) -ieq 'Antigravity.exe')) {
        $total++
        $a = [string]$l.Arguments
        if ($a -notmatch '(^|\s)--remote-debugging-port(=|\s|$)') {
          $next = ($a + ' --remote-debugging-port=0 --remote-debugging-address=127.0.0.1').Trim()
          $l.Arguments = $next
          if ($l.Arguments -ceq $next) { $l.Save(); $updated++ }
        }
      }
    } catch {}
  }
}
Write-Output "$updated/$total"
"#
        } else {
            r#"
$dirs = @(
  [Environment]::GetFolderPath('Desktop'),
  [Environment]::GetFolderPath('StartMenu'),
  (Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar')
) | Where-Object { $_ -and (Test-Path $_) }
$sh = New-Object -ComObject WScript.Shell
$updated = 0; $total = 0
foreach ($d in $dirs) {
  Get-ChildItem $d -Filter '*.lnk' -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
    try {
      $l = $sh.CreateShortcut($_.FullName)
      if ($l.TargetPath -and ((Split-Path -Leaf $l.TargetPath) -ieq 'Antigravity.exe')) {
        $total++
        $a = [string]$l.Arguments
        $next = ($a -replace '(^|\s)--remote-debugging-port(?:=\S+|\s+\S+)?','' -replace '(^|\s)--remote-debugging-address(?:=127\.0\.0\.1|\s+127\.0\.0\.1)','').Trim()
        if ($next -cne $a) {
          $l.Arguments = $next
          $l.Save(); $updated++
        }
      }
    } catch {}
  }
}
Write-Output "$updated/$total"
"#
        };
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| UnlockError::Config(format!("failed running powershell: {e}")))?;
        if !out.status.success() {
            return Err(UnlockError::Config(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = enable;
        Err(UnlockError::Config(
            "Launch Antigravity with `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1` (or run `agy-unlock relaunch --cdp`)"
                .into(),
        ))
    }
}

fn list_page_targets(port: u16) -> Result<Vec<CdpTarget>> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(450))?;
    stream.set_read_timeout(Some(Duration::from_millis(700)))?;
    stream.set_write_timeout(Some(Duration::from_millis(500)))?;
    let req = format!(
        "GET /json/list HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    let raw = String::from_utf8_lossy(&buf);
    let (_, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| UnlockError::Config("invalid CDP /json/list response".into()))?;
    let body_trimmed = if body.trim_start().starts_with('[') {
        body.trim().to_string()
    } else {
        decode_chunked_simple(body)
    };
    let all: Vec<CdpTarget> = serde_json::from_str(&body_trimmed)
        .map_err(|e| UnlockError::Config(format!("parse CDP list: {e}")))?;
    Ok(all
        .into_iter()
        .filter(|t| {
            t.r#type == "page"
                && !t.url.starts_with("devtools://")
                && !t.url.starts_with("chrome-extension://")
                && !t.url.starts_with("about:blank")
                && !t.url.contains("/preload.js")
        })
        .collect())
}

fn decode_chunked_simple(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some((hex_sz, after)) = rest.split_once("\r\n") {
        let sz = usize::from_str_radix(hex_sz.trim(), 16).unwrap_or(0);
        if sz == 0 || sz > after.len() {
            break;
        }
        out.push_str(&after[..sz]);
        rest = after.get(sz + 2..).unwrap_or("");
    }
    out
}

fn extract_loopback_ws_path(ws_url: &str, expected_port: u16) -> Option<String> {
    let rest = ws_url.strip_prefix("ws://")?;
    let (host_port, path) = rest.split_once('/')?;
    let expected_a = format!("127.0.0.1:{expected_port}");
    let expected_b = format!("localhost:{expected_port}");
    if host_port != expected_a && host_port != expected_b {
        return None;
    }
    Some(format!("/{path}"))
}

/// Minimal RFC 6455 loopback WebSocket client for single `Runtime.evaluate` command.
fn cdp_eval(port: u16, ws_path: &str, expression: &str) -> Result<Option<String>> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(450))?;
    stream.set_read_timeout(Some(Duration::from_millis(900)))?;
    stream.set_write_timeout(Some(Duration::from_millis(600)))?;

    let key = "YWd5LXVubG9jay1jZHBrZXk="; // fixed 16-byte nonce base64 (loopback-only)
    let handshake = format!(
        "GET {ws_path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes())?;

    let mut hdr = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    while hdr.len() < 8192 {
        stream.read_exact(&mut b)?;
        hdr.push(b[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let hdr_str = String::from_utf8_lossy(&hdr);
    if !hdr_str.contains("101 ") {
        return Err(UnlockError::Config("CDP WebSocket upgrade failed".into()));
    }

    let payload = serde_json::json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": expression,
            "returnByValue": true
        }
    })
    .to_string();

    ws_write_text(&mut stream, payload.as_bytes())?;

    // Read frames until we see `"id":1`.
    for _ in 0..8 {
        let Some(frame) = ws_read_text(&mut stream)? else {
            break;
        };
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&frame) {
            if v.get("id").and_then(|x| x.as_u64()) == Some(1) {
                let _ = ws_write_close(&mut stream);
                let val = v
                    .pointer("/result/result/value")
                    .and_then(|x| x.as_str())
                    .map(str::to_string);
                return Ok(val);
            }
        }
    }
    let _ = ws_write_close(&mut stream);
    Ok(None)
}

fn ws_write_text(stream: &mut TcpStream, data: &[u8]) -> Result<()> {
    let mut out = Vec::with_capacity(data.len() + 14);
    out.push(0x81); // FIN + text frame
    let len = data.len();
    if len < 126 {
        out.push(0x80 | (len as u8));
    } else if len <= 0xFFFF {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask: [u8; 4] = [0x37, 0xFA, 0x21, 0x3D];
    out.extend_from_slice(&mask);
    for (i, &byte) in data.iter().enumerate() {
        out.push(byte ^ mask[i & 3]);
    }
    stream.write_all(&out)?;
    Ok(())
}

fn ws_write_close(stream: &mut TcpStream) -> Result<()> {
    stream.write_all(&[0x88, 0x80, 0x00, 0x00, 0x00, 0x00])?;
    Ok(())
}

fn ws_read_text(stream: &mut TcpStream) -> Result<Option<String>> {
    let mut h = [0u8; 2];
    stream.read_exact(&mut h)?;
    let opcode = h[0] & 0x0F;
    let masked = (h[1] & 0x80) != 0;
    let mut len = (h[1] & 0x7F) as u64;
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext)?;
        len = u16::from_be_bytes(ext) as u64;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext)?;
        len = u64::from_be_bytes(ext);
    }
    if len > 2 * 1024 * 1024 {
        return Err(UnlockError::Config("CDP frame too large".into()));
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m)?;
        Some(m)
    } else {
        None
    };
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf)?;
    if let Some(m) = mask {
        for (i, b) in buf.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    match opcode {
        0x8 => Ok(None),
        0x9 => {
            // Pong
            let _ = stream.write_all(&[0x8A, 0x80, 0, 0, 0, 0]);
            Ok(Some(String::new()))
        }
        0x1 => Ok(Some(String::from_utf8_lossy(&buf).into_owned())),
        _ => Ok(Some(String::new())),
    }
}

/// Compute a short deterministic digest for dismissing one update prompt per build.
pub fn short_nonce(input: &str) -> String {
    let mut h = sha2::Sha256::new();
    h.update(input.as_bytes());
    let d = h.finalize();
    format!("{:02x}{:02x}{:02x}{:02x}", d[0], d[1], d[2], d[3])
}

/// Shadow-DOM-isolated in-app overlay script injected cleanly into Antigravity's Electron renderer.
/// Renders zero OS dialogs — strictly refined translucent in-app UI adapting to Antigravity's theme.
fn build_overlay_script(state_json: &str) -> String {
    format!(
        r#"(() => {{
  const S = {state_json};
  const isZh = S.lang === 'zh';
  const bodyBg = getComputedStyle(document.body).backgroundColor || '';
  const m = bodyBg.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
  const lum = m ? (0.299 * +m[1] + 0.587 * +m[2] + 0.114 * +m[3]) : 16;
  const dark = lum < 140;

  if (window.__agyUnlockPendingAction === 'hide_badge') {{
    S.show_footer_badge = false;
  }}

  let host = document.getElementById('agy-unlock-overlay-host');
  if (!host) {{
    host = document.createElement('div');
    host.id = 'agy-unlock-overlay-host';
    host.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483000;';
    document.documentElement.appendChild(host);
    host.attachShadow({{ mode: 'open' }});
  }}
  const sr = host.shadowRoot;
  if (host.dataset.ver !== '2') {{
    host.dataset.ver = '2';
    document.querySelectorAll('[data-agy-unlock-pill]').forEach(p => p.remove());
    sr.innerHTML = `<style>
      :host {{ all: initial; font-family: 'Inter','PingFang SC','Microsoft YaHei',system-ui,sans-serif; }}
      .stack {{ position:fixed; right:18px; bottom:54px; display:flex; flex-direction:column; gap:8px; align-items:flex-end; pointer-events:none; }}
      .card {{
        pointer-events:auto; display:flex; align-items:center; gap:10px;
        padding:9px 12px 9px 13px; border-radius:10px; max-width:360px;
        font-size:12px; line-height:1.45; letter-spacing:-0.01em;
        border:1px solid var(--bd); background:var(--bg); color:var(--fg);
        box-shadow:0 12px 32px -12px rgba(0,0,0,var(--sh)), 0 1px 2px rgba(0,0,0,0.08);
        backdrop-filter:blur(14px); -webkit-backdrop-filter:blur(14px);
        opacity:0; transform:translateY(6px); transition:opacity .2s ease, transform .2s ease;
      }}
      .card.show {{ opacity:1; transform:translateY(0); }}
      .dot {{ width:6px; height:6px; border-radius:999px; flex:none; }}
      .dot.ok {{ background:#34D399; }}
      .dot.warn {{ background:#F59E0B; }}
      .copy {{ display:flex; flex-direction:column; gap:1px; min-width:0; }}
      .ttl {{ font-weight:550; font-size:12px; color:var(--fg); white-space:nowrap; }}
      .sub {{ font-size:11px; color:var(--mut); font-variant-numeric:tabular-nums; }}
      .btn {{
        appearance:none; border:none; border-radius:7px; padding:5px 10px; cursor:pointer;
        font:600 11.5px/1 'Inter','PingFang SC','Microsoft YaHei',sans-serif; white-space:nowrap;
        background:var(--btn-bg); color:var(--btn-fg); transition:opacity .14s ease;
      }}
      .btn:hover {{ opacity:0.88; }}
      .btn:disabled {{ opacity:0.5; cursor:default; }}
      .btn-ghost {{
        appearance:none; border:1px solid var(--bd); border-radius:7px; padding:5px 9px; cursor:pointer;
        font:500 11.5px/1 'Inter','PingFang SC','Microsoft YaHei',sans-serif; white-space:nowrap;
        background:transparent; color:var(--mut); transition:background .14s ease, color .14s ease;
      }}
      .btn-ghost:hover {{ background:var(--hov); color:var(--fg); }}
      .x {{
        appearance:none; border:none; background:transparent; color:var(--mut); cursor:pointer;
        width:20px; height:20px; border-radius:5px; display:grid; place-items:center; font-size:14px; padding:0;
      }}
      .x:hover {{ background:var(--hov); color:var(--fg); }}
      .tip {{
        position:fixed; left:0; top:0; pointer-events:none;
        padding:7px 10px; border-radius:8px;
        background:var(--bg); border:1px solid var(--bd); color:var(--fg);
        box-shadow:0 10px 26px -10px rgba(0,0,0,var(--sh));
        backdrop-filter:blur(14px); -webkit-backdrop-filter:blur(14px);
        font-size:11px; line-height:1.45; white-space:nowrap;
        font-variant-numeric:tabular-nums;
        opacity:0; transform:translateY(3px); transition:opacity .12s ease, transform .12s ease;
      }}
      .tip::after {{ content:''; position:absolute; left:0; right:0; top:100%; height:12px; }}
      .tip.show {{ opacity:1; transform:translateY(0); pointer-events:auto; }}
      .tip-head {{ display:flex; align-items:center; justify-content:space-between; gap:14px; margin-bottom:2px; }}
      .tip b {{ font-weight:600; color:var(--fg); }}
      .tip-body {{ color:var(--mut); display:block; }}
      .tip-hide {{
        appearance:none; border:none; background:transparent; color:var(--mut);
        height:18px; padding:0 5px; margin-right:-4px; border-radius:4px; cursor:pointer;
        font:500 10.5px/1 'Inter','PingFang SC','Microsoft YaHei',system-ui,sans-serif;
        display:inline-flex; align-items:center; gap:2px;
        transition:background .12s ease, color .12s ease;
      }}
      .tip-hide:hover {{ background:var(--hov); color:var(--fg); }}
    </style><div class="stack" id="stack"></div><div class="tip" id="tip"></div>`;
  }}

  host.style.setProperty('--bg', dark ? 'rgba(17, 17, 19, 0.94)' : 'rgba(255, 255, 255, 0.96)');
  host.style.setProperty('--bd', dark ? 'rgba(255, 255, 255, 0.10)' : 'rgba(15, 23, 42, 0.10)');
  host.style.setProperty('--fg', dark ? '#F4F4F5' : '#111827');
  host.style.setProperty('--mut', dark ? '#9A9AA6' : '#525B69');
  host.style.setProperty('--hov', dark ? 'rgba(255,255,255,0.07)' : 'rgba(15,23,42,0.06)');
  host.style.setProperty('--btn-bg', dark ? '#F4F4F5' : '#111827');
  host.style.setProperty('--btn-fg', dark ? '#09090B' : '#FFFFFF');
  host.style.setProperty('--sh', dark ? '0.62' : '0.16');
  const stack = sr.getElementById('stack');
  const tip = sr.getElementById('tip');

  // 1. Quiet monochrome auto-dismissing in-app Toast
  if (S.toast_id && window.__agyUnlockLastToast !== S.toast_id) {{
    window.__agyUnlockLastToast = S.toast_id;
    const old = sr.getElementById('agy-toast');
    if (old) old.remove();
    const t = document.createElement('div');
    t.id = 'agy-toast';
    t.className = 'card';
    t.innerHTML = `<span class="dot ok"></span><div class="copy"><div class="ttl"></div><div class="sub"></div></div><button class="x" aria-label="Close">×</button>`;
    t.querySelector('.ttl').textContent = S.toast_title || '';
    t.querySelector('.sub').textContent = S.toast_body || '';
    const close = () => {{ t.classList.remove('show'); setTimeout(() => t.remove(), 220); }};
    t.querySelector('.x').addEventListener('click', close);
    stack.appendChild(t);
    requestAnimationFrame(() => t.classList.add('show'));
    setTimeout(close, 4200);
  }}

  // 2. Refined monochrome in-app Update Action Bar (with live countdown in Auto mode)
  let bar = sr.getElementById('agy-update-bar');
  const isCountdown = typeof S.auto_repatch_secs === 'number' && S.auto_repatch_secs > 0;
  const barMode = isCountdown ? 'auto' : 'manual';
  if (S.show_update_bar) {{
    if (bar && bar.dataset.mode !== barMode) {{
      if (window.__agyUnlockCdTimer) {{ clearInterval(window.__agyUnlockCdTimer); delete window.__agyUnlockCdTimer; }}
      bar.remove();
      bar = null;
    }}
    if (!bar) {{
      bar = document.createElement('div');
      bar.id = 'agy-update-bar';
      bar.dataset.mode = barMode;
      bar.className = 'card';
      if (isCountdown) {{
        let left = Math.max(1, Math.round(S.auto_repatch_secs));
        bar.dataset.left = String(left);
        const fmtTitle = (n) => isZh
          ? `检测到更新，${{n}}s 后自动续补重启`
          : `Update detected — repatching in ${{n}}s`;
        bar.innerHTML = `<span class="dot warn"></span><div class="copy"><div class="ttl"></div><div class="sub"></div></div><button class="btn" id="cdGo"></button><button class="btn-ghost" id="cdNo"></button>`;
        const ttl = bar.querySelector('.ttl');
        ttl.textContent = fmtTitle(left);
        bar.querySelector('.sub').textContent = S.brief;
        const go = bar.querySelector('#cdGo');
        const no = bar.querySelector('#cdNo');
        go.textContent = isZh ? '立即重启' : 'Restart';
        no.textContent = isZh ? '取消' : 'Cancel';
        const stopTimer = () => {{ if (window.__agyUnlockCdTimer) {{ clearInterval(window.__agyUnlockCdTimer); delete window.__agyUnlockCdTimer; }} }};
        stopTimer();
        window.__agyUnlockCdTimer = setInterval(() => {{
          left = Math.max(0, left - 1);
          bar.dataset.left = String(left);
          if (left <= 0) {{
            stopTimer();
            ttl.textContent = isZh ? '正在续补并重启…' : 'Repatching & restarting…';
            go.disabled = true;
            no.disabled = true;
          }} else {{
            ttl.textContent = fmtTitle(left);
          }}
        }}, 1000);
        go.addEventListener('click', () => {{
          stopTimer();
          go.disabled = true;
          no.disabled = true;
          go.textContent = isZh ? '重启中…' : 'Restarting…';
          window.__agyUnlockPendingAction = 'relaunch';
        }});
        no.addEventListener('click', () => {{
          stopTimer();
          bar.classList.remove('show');
          setTimeout(() => bar.remove(), 200);
          window.__agyUnlockPendingAction = 'dismiss';
        }});
      }} else {{
        const title = S.status === 'upgrade'
          ? (isZh ? 'agy-unlock 有规则更新' : 'agy-unlock rule update')
          : (isZh ? 'Antigravity 已更新，待续补' : 'Antigravity updated — repatch ready');
        const btnText = isZh ? '续补并重启' : 'Patch & Restart';
        bar.innerHTML = `<span class="dot warn"></span><div class="copy"><div class="ttl"></div><div class="sub"></div></div><button class="btn"></button><button class="x" aria-label="Dismiss">×</button>`;
        bar.querySelector('.ttl').textContent = title;
        bar.querySelector('.sub').textContent = S.brief;
        const btn = bar.querySelector('.btn');
        btn.textContent = btnText;
        btn.addEventListener('click', () => {{
          btn.disabled = true;
          btn.textContent = isZh ? '正在重启…' : 'Restarting…';
          window.__agyUnlockPendingAction = 'relaunch';
        }});
        bar.querySelector('.x').addEventListener('click', () => {{
          bar.classList.remove('show');
          setTimeout(() => bar.remove(), 200);
          window.__agyUnlockPendingAction = 'dismiss';
        }});
      }}
      stack.prepend(bar);
      requestAnimationFrame(() => bar.classList.add('show'));
    }}
  }} else if (bar) {{
    if (window.__agyUnlockCdTimer) {{ clearInterval(window.__agyUnlockCdTimer); delete window.__agyUnlockCdTimer; }}
    bar.remove();
  }}

  // 3. Seamless borderless inline composer footer status (matches Antigravity's native toolbar typography)
  //    Persist latest state + attach a single rAF-throttled MutationObserver so React re-renders never flicker.
  window.__agyUnlockState = {{ S, isZh, dark }};
  const cancelTipHide = () => {{
    if (window.__agyUnlockTipTimer) {{ clearTimeout(window.__agyUnlockTipTimer); delete window.__agyUnlockTipTimer; }}
  }};
  const hideTipNow = () => {{
    cancelTipHide();
    if (tip) tip.classList.remove('show');
  }};
  const scheduleHideTip = () => {{
    cancelTipHide();
    window.__agyUnlockTipTimer = setTimeout(() => {{
      if (tip) tip.classList.remove('show');
    }}, 180);
  }};
  if (tip && !tip.dataset.bound) {{
    tip.dataset.bound = '1';
    tip.addEventListener('mouseenter', cancelTipHide);
    tip.addEventListener('mouseleave', scheduleHideTip);
  }}
  const showToastLocal = (title, body, ms) => {{
    const old = sr.getElementById('agy-toast');
    if (old) old.remove();
    const t = document.createElement('div');
    t.id = 'agy-toast';
    t.className = 'card';
    t.innerHTML = `<span class="dot ok"></span><div class="copy"><div class="ttl"></div><div class="sub"></div></div><button class="x" aria-label="Close">×</button>`;
    t.querySelector('.ttl').textContent = title;
    t.querySelector('.sub').textContent = body;
    const close = () => {{ t.classList.remove('show'); setTimeout(() => t.remove(), 220); }};
    t.querySelector('.x').addEventListener('click', close);
    stack.appendChild(t);
    requestAnimationFrame(() => t.classList.add('show'));
    setTimeout(close, ms);
  }};
  const showTip = (anchor) => {{
    const cur = window.__agyUnlockState;
    if (!cur || !tip) return;
    cancelTipHide();
    const r = anchor.getBoundingClientRect();
    const st = cur.S;
    const head = st.status === 'updated' || st.status === 'upgrade'
      ? (cur.isZh ? '点击立即续补并重启' : 'Click to repatch & restart')
      : ('agy-unlock v' + st.version);
    tip.innerHTML = `<div class="tip-head"><b></b><button class="tip-hide" type="button"></button></div><span class="tip-body"></span>`;
    tip.querySelector('b').textContent = head;
    tip.querySelector('.tip-body').textContent = st.brief;
    const hb = tip.querySelector('.tip-hide');
    hb.textContent = cur.isZh ? '隐藏' : 'Hide';
    hb.setAttribute('aria-label', cur.isZh ? '隐藏底栏状态文字' : 'Hide footer status');
    hb.addEventListener('click', (ev) => {{
      ev.stopPropagation();
      hideTipNow();
      if (window.__agyUnlockState) window.__agyUnlockState.S.show_footer_badge = false;
      document.querySelectorAll('[data-agy-unlock-pill]').forEach(p => p.remove());
      window.__agyUnlockPendingAction = 'hide_badge';
      showToastLocal(
        cur.isZh ? '已隐藏底栏状态' : 'Footer status hidden',
        cur.isZh ? '可随时在右侧面板「底栏状态」重新开启' : 'Re-enable anytime in the agy-unlock side panel',
        3200
      );
    }});
    tip.classList.add('show');
    const tw = tip.offsetWidth || 200;
    const th = tip.offsetHeight || 42;
    const left = Math.max(10, Math.min(window.innerWidth - tw - 10, r.left + r.width / 2 - tw / 2));
    const top = Math.max(10, r.top - th - 8);
    tip.style.left = left + 'px';
    tip.style.top = top + 'px';
  }};
  const hideTip = hideTipNow;
  window.__agyUnlockShowTip = showTip;
  window.__agyUnlockHideTip = scheduleHideTip;

  window.__agyUnlockMount = () => {{
    const cur = window.__agyUnlockState;
    if (!cur) return;
    const st = cur.S;
    const zh = cur.isZh;
    const isDark = cur.dark;
    if (!st.show_footer_badge) {{
      document.querySelectorAll('[data-agy-unlock-pill]').forEach(p => p.remove());
      hideTip();
      return;
    }}
    const nonMain = '[data-side-panel-composer],[data-testid="side-question-tab-content"],[data-testid="subagent-tab-composer"],[data-testid="voice-dock-composer"]';
    const footers = [...document.querySelectorAll('.agy-composer-footer > div:first-child')].filter(el => !el.closest(nonMain));
    const isWarn = st.status === 'updated' || st.status === 'upgrade';
    const isOk = st.status === 'patched';
    const label = isWarn
      ? (zh ? '已更新 · 点此续补' : 'Update · Repatch')
      : isOk
        ? (zh ? (st.context_label + ' 已生效') : (st.context_label + ' active'))
        : (zh ? '原版 256K' : '256K stock');
    const key = [st.status, label, isDark ? 'd' : 'l'].join('|');

    for (const footer of footers) {{
      let el = footer.querySelector('[data-agy-unlock-pill]');
      if (!el) {{
        el = document.createElement('button');
        el.type = 'button';
        el.setAttribute('data-agy-unlock-pill', '1');
        el.style.cssText = 'appearance:none;border:none;background:transparent;display:inline-flex;align-items:center;gap:5px;height:22px;padding:0 2px;margin-left:6px;font:450 11.5px/1 Inter,"PingFang SC","Microsoft YaHei",system-ui,sans-serif;font-variant-numeric:tabular-nums;white-space:nowrap;flex-shrink:0;transition:color .14s ease,opacity .14s ease;';
        el.addEventListener('mouseenter', () => {{
          const c = window.__agyUnlockState;
          if (!c) return;
          const w = c.S.status === 'updated' || c.S.status === 'upgrade';
          el.style.color = w ? (c.dark ? '#FCD34D' : '#92400E') : (c.dark ? 'rgba(244,244,245,0.88)' : 'rgba(17,24,39,0.88)');
          if (window.__agyUnlockShowTip) window.__agyUnlockShowTip(el);
        }});
        el.addEventListener('mouseleave', () => {{
          const c = window.__agyUnlockState;
          if (c) {{
            const w = c.S.status === 'updated' || c.S.status === 'upgrade';
            el.style.color = w ? (c.dark ? '#FBBF24' : '#B45309') : (c.dark ? 'rgba(244,244,245,0.52)' : 'rgba(17,24,39,0.54)');
          }}
          if (window.__agyUnlockHideTip) window.__agyUnlockHideTip();
        }});
        el.addEventListener('click', () => {{
          const cst = el.dataset.agyStatus || '';
          if (cst === 'updated' || cst === 'upgrade') {{
            window.__agyUnlockPendingAction = 'relaunch';
          }}
        }});
        footer.appendChild(el);
      }}
      if (el.dataset.agyKey === key) continue;
      el.dataset.agyKey = key;
      el.dataset.agyStatus = st.status;
      const sepColor = isDark ? 'rgba(255,255,255,0.12)' : 'rgba(15,23,42,0.14)';
      el.style.cursor = isWarn ? 'pointer' : 'default';
      el.style.color = isWarn
        ? (isDark ? '#FBBF24' : '#B45309')
        : (isDark ? 'rgba(244,244,245,0.52)' : 'rgba(17,24,39,0.54)');
      const dotColor = isWarn ? '#F59E0B' : isOk ? (isDark ? 'rgba(52,211,153,0.82)' : '#10B981') : (isDark ? 'rgba(255,255,255,0.28)' : 'rgba(15,23,42,0.28)');
      el.innerHTML = `<span style="width:1px;height:11px;background:${{sepColor}};display:inline-block;margin-right:4px;flex:none;"></span><span style="width:5px;height:5px;border-radius:999px;background:${{dotColor}};display:inline-block;flex:none;"></span><span></span>`;
      el.lastElementChild.textContent = label;
    }}
  }};

  window.__agyUnlockMount();

  if (!window.__agyUnlockObserver && document.body) {{
    let raf = 0;
    const obs = new MutationObserver(() => {{
      if (raf) return;
      raf = requestAnimationFrame(() => {{
        raf = 0;
        if (window.__agyUnlockMount) window.__agyUnlockMount();
      }});
    }});
    obs.observe(document.body, {{ childList: true, subtree: true }});
    window.__agyUnlockObserver = obs;
  }}

  const act = window.__agyUnlockPendingAction || null;
  if (act) delete window.__agyUnlockPendingAction;
  return act;
}})()"#
    )
}
