use crate::error::{Result, UnlockError};
use crate::rules::PatchProfile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const JOURNAL_SCHEMA_VERSION: u32 = 1;
/// Increment ONLY when built-in binary patch rules or instruction encodings actually change.
/// Pure CLI / UI / sidecar releases keep the same revision so users never get false upgrade alerts.
pub const BUILTIN_RULES_REV: u32 = 2;

/// Return `true` when an existing journal was written by an older built-in rule revision
/// (e.g. legacy `v0.1.0` before `jle -> jmp` remote-budget guards were introduced in `v0.1.1`).
pub fn journal_needs_rule_upgrade(jr: &TargetJournal) -> bool {
    if let Some(rev) = jr.rules_rev {
        return rev < BUILTIN_RULES_REV;
    }
    match jr.tool_version.as_deref() {
        None | Some("") | Some("0.1.0") => true,
        Some(_) => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalHunk {
    pub rule_id: String,
    pub symbol: String,
    pub file_offset: u64,
    pub va: u64,
    /// Lowercase hex encoding of exact original bytes before patching.
    pub orig_hex: String,
    /// Lowercase hex encoding of exact patched bytes written.
    pub new_hex: String,
    pub orig_disasm: String,
    pub new_disasm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetJournal {
    pub schema_version: u32,
    #[serde(default)]
    pub tool_version: Option<String>,
    #[serde(default)]
    pub rules_rev: Option<u32>,
    pub target_path: String,
    pub original_size: u64,
    pub original_sha256: String,
    /// SHA-256 right after hunk application, before any macOS ad-hoc `codesign`.
    pub presign_sha256: String,
    /// Final on-disk SHA-256 (equals `presign_sha256` on PE/ELF; differs if macOS `codesign` ran).
    pub patched_sha256: String,
    pub codesigned: bool,
    pub updated_at_unix: u64,
    pub profile: PatchProfile,
    pub partial: bool,
    pub applied_rules: Vec<String>,
    pub skipped_rules: Vec<String>,
    pub hunks: Vec<JournalHunk>,
    /// Optional path to full untouched backup (always captured when `--full-backup` or Mach-O `codesign` runs).
    pub full_backup_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingEntry {
    pub target_path: String,
    pub detected_sha256: String,
    pub reason: String,
    pub queued_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestartPendingEntry {
    pub target_path: String,
    /// SHA-256 of the binary image that was running in memory before the first hot-swap.
    pub running_sha256: String,
    pub pids: Vec<u32>,
    pub swapped_at_unix: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppState {
    pub schema_version: u32,
    pub saved_profile: Option<PatchProfile>,
    pub rules_override_path: Option<String>,
    #[serde(default)]
    pub allow_partial: bool,
    #[serde(default)]
    pub guard_mode: crate::plugin::GuardMode,
    #[serde(default, alias = "notify_policy")]
    pub toast_policy: crate::plugin::ToastPolicy,
    #[serde(default = "default_true")]
    pub footer_badge: bool,
    #[serde(default)]
    pub ui_lang: Option<String>,
    #[serde(default)]
    pub last_notified_patched_sha256: Option<String>,
    #[serde(default)]
    pub preserve_cdp: bool,
    #[serde(default)]
    pub pending: Vec<PendingEntry>,
    #[serde(default)]
    pub restart_pending: Vec<RestartPendingEntry>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            schema_version: JOURNAL_SCHEMA_VERSION,
            saved_profile: None,
            rules_override_path: None,
            allow_partial: false,
            guard_mode: crate::plugin::GuardMode::default(),
            toast_policy: crate::plugin::ToastPolicy::default(),
            footer_badge: true,
            ui_lang: None,
            last_notified_patched_sha256: None,
            preserve_cdp: false,
            pending: Vec::new(),
            restart_pending: Vec::new(),
        }
    }
}

/// Resolve the state root directory (`$AGY_UNLOCK_HOME`, otherwise `~/.agy-unlock`).
pub fn state_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("AGY_UNLOCK_HOME") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or_else(|| UnlockError::Config("cannot determine user home directory".into()))?;
    Ok(home.join(".agy-unlock"))
}

pub fn journals_dir() -> Result<PathBuf> {
    Ok(state_dir()?.join("journals"))
}

pub fn backups_dir() -> Result<PathBuf> {
    Ok(state_dir()?.join("backups"))
}

pub fn state_file_path() -> Result<PathBuf> {
    Ok(state_dir()?.join("state.json"))
}

pub fn target_key(target: &Path) -> String {
    let canonical = normalize_key_path(target);
    let mut h = Sha256::new();
    h.update(canonical.as_bytes());
    let digest = hex_encode(&h.finalize());
    digest[..16].to_string()
}

pub fn journal_path_for(target: &Path) -> Result<PathBuf> {
    Ok(journals_dir()?.join(format!("{}.json", target_key(target))))
}

pub fn load_journal(target: &Path) -> Result<Option<TargetJournal>> {
    let p = journal_path_for(target)?;
    if !p.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&p)
        .map_err(|e| UnlockError::Journal(format!("failed reading `{}`: {e}", p.display())))?;
    let j: TargetJournal = serde_json::from_str(&text)
        .map_err(|e| UnlockError::Journal(format!("corrupted journal `{}`: {e}", p.display())))?;
    if j.schema_version != JOURNAL_SCHEMA_VERSION {
        return Err(UnlockError::Journal(format!(
            "unsupported journal schema {} in `{}`",
            j.schema_version,
            p.display()
        )));
    }
    Ok(Some(j))
}

pub fn save_journal(target: &Path, journal: &TargetJournal) -> Result<PathBuf> {
    let dir = journals_dir()?;
    fs::create_dir_all(&dir)?;
    let p = journal_path_for(target)?;
    let json = serde_json::to_string_pretty(journal)
        .map_err(|e| UnlockError::Journal(format!("serialize journal: {e}")))?;
    atomic_write_text(&p, &json)?;
    Ok(p)
}

pub fn remove_journal(target: &Path) -> Result<()> {
    let p = journal_path_for(target)?;
    if p.exists() {
        fs::remove_file(&p)?;
    }
    Ok(())
}

pub fn load_state() -> Result<AppState> {
    let p = state_file_path()?;
    if !p.exists() {
        return Ok(AppState {
            schema_version: JOURNAL_SCHEMA_VERSION,
            ..AppState::default()
        });
    }
    let text = fs::read_to_string(&p)?;
    let st: AppState = serde_json::from_str(&text)
        .map_err(|e| UnlockError::Config(format!("corrupted state file `{}`: {e}", p.display())))?;
    Ok(st)
}

pub fn save_state(state: &AppState) -> Result<()> {
    let dir = state_dir()?;
    fs::create_dir_all(&dir)?;
    let mut s = state.clone();
    s.schema_version = JOURNAL_SCHEMA_VERSION;
    let json = serde_json::to_string_pretty(&s)
        .map_err(|e| UnlockError::Config(format!("serialize state: {e}")))?;
    atomic_write_text(&state_file_path()?, &json)?;
    Ok(())
}

pub fn set_pending(target: &Path, sha256: &str, reason: &str) -> Result<()> {
    let mut st = load_state()?;
    let norm = normalize_key_path(target);
    st.pending
        .retain(|e| normalize_key_path(Path::new(&e.target_path)) != norm);
    st.pending.push(PendingEntry {
        target_path: target.to_string_lossy().into_owned(),
        detected_sha256: sha256.to_string(),
        reason: reason.to_string(),
        queued_at_unix: unix_now(),
    });
    save_state(&st)
}

pub fn clear_pending(target: &Path) -> Result<()> {
    let mut st = load_state()?;
    let norm = normalize_key_path(target);
    let before = st.pending.len();
    st.pending
        .retain(|e| normalize_key_path(Path::new(&e.target_path)) != norm);
    if st.pending.len() != before {
        save_state(&st)?;
    }
    Ok(())
}

pub fn get_pending(target: &Path) -> Result<Option<PendingEntry>> {
    let st = load_state()?;
    let norm = normalize_key_path(target);
    Ok(st
        .pending
        .into_iter()
        .find(|e| normalize_key_path(Path::new(&e.target_path)) == norm))
}

/// Record that `target` was hot-swapped while running `running_sha256`.
/// Preserves the original `running_sha256` if a swap was already pending in the same session.
pub fn record_restart_pending(target: &Path, running_sha256: &str, pids: &[u32]) -> Result<()> {
    let mut st = load_state()?;
    let norm = normalize_key_path(target);
    if let Some(existing) = st
        .restart_pending
        .iter_mut()
        .find(|e| normalize_key_path(Path::new(&e.target_path)) == norm)
    {
        let still_alive = existing.pids.iter().any(|&p| crate::process::is_pid_alive(p));
        if still_alive {
            existing.swapped_at_unix = unix_now();
            return save_state(&st);
        }
    }
    st.restart_pending
        .retain(|e| normalize_key_path(Path::new(&e.target_path)) != norm);
    st.restart_pending.push(RestartPendingEntry {
        target_path: target.to_string_lossy().into_owned(),
        running_sha256: running_sha256.to_string(),
        pids: pids.to_vec(),
        swapped_at_unix: unix_now(),
    });
    save_state(&st)
}

/// Sweep unlocked `.agy-old*` sibling files for `target`.
/// Returns `true` if at least one `.agy-old*` file is still locked by an active old process.
pub fn cleanup_stale_old_binaries(target: &Path) -> bool {
    let Some(parent) = target.parent() else {
        return false;
    };
    let Some(fname) = target.file_name().map(|s| s.to_string_lossy().into_owned()) else {
        return false;
    };
    let prefix = format!("{fname}.agy-old");
    let Ok(entries) = fs::read_dir(parent) else {
        return false;
    };
    let mut still_locked = false;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) {
            continue;
        }
        let p = entry.path();
        if fs::remove_file(&p).is_err() && p.exists() {
            still_locked = true;
        }
    }
    still_locked
}

/// Check whether `target` has been hot-replaced on disk while an older process image is still running.
/// Automatically cleans up stale `.agy-old*` files and expired `restart_pending` records once restarted.
pub fn check_restart_required(target: &Path, current_disk_sha256: &str) -> bool {
    let old_locked = cleanup_stale_old_binaries(target);
    let Ok(mut st) = load_state() else {
        return old_locked;
    };
    let norm = normalize_key_path(target);
    let idx = st
        .restart_pending
        .iter()
        .position(|e| normalize_key_path(Path::new(&e.target_path)) == norm);

    let Some(i) = idx else {
        return old_locked;
    };

    let pid_alive = st.restart_pending[i]
        .pids
        .iter()
        .any(|&p| crate::process::is_pid_alive(p));

    if !old_locked && !pid_alive {
        st.restart_pending.remove(i);
        let _ = save_state(&st);
        return false;
    }

    // If the user patched and then restored back to the exact same bytes still running in memory,
    // no restart is needed even while the old renamed file remains open until exit.
    st.restart_pending[i].running_sha256 != current_disk_sha256
}

/// Atomically replace an executable `dst` with staged sibling `src`, supporting zero-kill hot swap
/// even while `dst` is actively running:
/// - Windows NTFS: if direct `MoveFileExW` hits `ACCESS_DENIED`/`SHARING_VIOLATION`, renames the
///   running `dst` aside to `<dst>.agy-old*` (leaving the mapped `SEC_IMAGE` running undisturbed)
///   and immediately moves `src` into `dst` (rolling back cleanly if the second move fails).
/// - Unix: POSIX `rename()` atomically swaps the directory entry while the old inode keeps running.
///
/// Returns `Ok(true)` when a running process was hot-swapped (user restart needed for new image),
/// or `Ok(false)` when replaced directly with no running locker.
pub fn replace_executable_hot(src: &Path, dst: &Path) -> Result<bool> {
    let _ = cleanup_stale_old_binaries(dst);

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let to_w = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(Some(0)).collect() };
        let src_w = to_w(src);
        let dst_w = to_w(dst);

        // Fast path: direct atomic replacement when target is idle.
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(false);
        }
        let err = std::io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(5 | 32 | 33)) {
            let _ = fs::remove_file(src);
            return Err(UnlockError::Io(err));
        }

        // Running-executable hot-swap: move live image aside in the same directory, then move staged in.
        let old_path = next_old_binary_path(dst);
        let old_w = to_w(&old_path);
        let moved_old = unsafe { MoveFileExW(dst_w.as_ptr(), old_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if moved_old == 0 {
            let move_err = std::io::Error::last_os_error();
            let _ = fs::remove_file(src);
            if matches!(move_err.raw_os_error(), Some(5 | 32 | 33)) {
                return Err(UnlockError::FileLocked(format!(
                    "`{}` ({move_err})",
                    dst.display()
                )));
            }
            return Err(UnlockError::Io(move_err));
        }

        let moved_new = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if moved_new == 0 {
            let swap_err = std::io::Error::last_os_error();
            // Crash-safe rollback: restore original filename immediately.
            let _ = unsafe { MoveFileExW(old_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
            let _ = fs::remove_file(src);
            return Err(UnlockError::Io(swap_err));
        }
        Ok(true)
    }

    #[cfg(not(windows))]
    {
        let was_running = !crate::process::find_locking_processes(dst).is_empty();
        if let Err(err) = fs::rename(src, dst) {
            let _ = fs::remove_file(src);
            return Err(UnlockError::Io(err));
        }
        Ok(was_running)
    }
}

#[cfg(windows)]
fn next_old_binary_path(dst: &Path) -> PathBuf {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    let fname = dst
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "target".into());
    let primary = parent.join(format!("{fname}.agy-old"));
    if !primary.exists() || fs::remove_file(&primary).is_ok() {
        return primary;
    }
    let pid = std::process::id();
    for seq in 0..64u32 {
        let cand = parent.join(format!("{fname}.agy-old.{pid}-{seq}"));
        if !cand.exists() {
            return cand;
        }
    }
    parent.join(format!("{fname}.agy-old.{pid}-{}", unix_now()))
}

/// Remove superseded full backups for a target when an upstream update installs a new binary.
pub fn prune_old_backups_for(target: &Path, keep_path: Option<&str>) -> Result<()> {
    let dir = backups_dir()?;
    if !dir.exists() {
        return Ok(());
    }
    let prefix = format!("{}-", target_key(target));
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(&prefix) {
            continue;
        }
        let full = entry.path().to_string_lossy().into_owned();
        if keep_path.map_or(false, |k| k == full) {
            continue;
        }
        let _ = fs::remove_file(entry.path());
    }
    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>> {
    let h = hex.trim();
    if h.len() % 2 != 0 {
        return Err(UnlockError::Journal(format!("odd-length hex string: `{h}`")));
    }
    let mut out = Vec::with_capacity(h.len() / 2);
    let bytes = h.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = nibble(bytes[i])?;
        let lo = nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(UnlockError::Journal(format!("invalid hex digit `{}`", b as char))),
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn normalize_key_path(path: &Path) -> String {
    let p = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = p.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
        stripped.replace('/', "\\").to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s
    }
}

fn atomic_write_text(dest: &Path, content: &str) -> Result<()> {
    let tmp = dest.with_extension(format!("json.{}.tmp", std::process::id()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    replace_file(&tmp, dest)
}

pub fn replace_file(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            let _ = fs::remove_file(src);
            if matches!(err.raw_os_error(), Some(5 | 32 | 33)) {
                return Err(UnlockError::FileLocked(format!(
                    "`{}` ({err})",
                    dst.display()
                )));
            }
            return Err(UnlockError::Io(err));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if let Err(err) = fs::rename(src, dst) {
            let _ = fs::remove_file(src);
            return Err(UnlockError::Io(err));
        }
        Ok(())
    }
}

pub fn journal_schema_version() -> u32 {
    JOURNAL_SCHEMA_VERSION
}
