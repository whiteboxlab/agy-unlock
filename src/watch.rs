use crate::discovery::{self, TargetKind};
use crate::engine::{self, ApplyOptions, PatchState};
use crate::error::{Result, UnlockError};
use crate::journal;
use crate::rules::{self, PatchProfile, RuleSpec};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct WatchEvent {
    pub target_path: String,
    pub action: String,
    pub detail: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub explicit_targets: Vec<PathBuf>,
    pub only: Option<TargetKind>,
    pub profile: Option<PatchProfile>,
    pub rules_override: Option<PathBuf>,
    pub allow_partial: bool,
    pub full_backup: bool,
    pub interval_secs: u64,
    pub settle_ms: u64,
    pub once: bool,
    pub quiet: bool,
    pub json: bool,
    /// When false (default), only targets already patched once (or queued as pending) are auto-healed.
    /// When true, stock targets are also patched automatically.
    pub include_stock: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    mtime_ns: u128,
}

pub fn run_watch(cfg: &WatchConfig) -> Result<Vec<WatchEvent>> {
    let state = journal::load_state()?;
    let profile = cfg
        .profile
        .clone()
        .or(state.saved_profile.clone())
        .unwrap_or_default();
    profile.validate()?;

    let rules_path = cfg
        .rules_override
        .clone()
        .or_else(|| state.rules_override_path.clone().map(PathBuf::from));
    let rule_specs = rules::load_rules(rules_path.as_deref())?;
    let allow_partial = cfg.allow_partial || state.allow_partial;

    let mut seen_stamps: HashMap<String, FileStamp> = HashMap::new();
    let mut failed_hashes: HashMap<String, String> = HashMap::new();

    if cfg.once {
        return sweep_once(
            cfg,
            &profile,
            &rule_specs,
            allow_partial,
            &mut seen_stamps,
            &mut failed_hashes,
            true,
        );
    }

    if !cfg.quiet && !cfg.json {
        eprintln!(
            "agy-unlock watch started (interval={}s, preset={}, include_stock={})",
            cfg.interval_secs,
            profile.preset_name.as_deref().unwrap_or("custom"),
            cfg.include_stock
        );
    }

    loop {
        let events = sweep_once(
            cfg,
            &profile,
            &rule_specs,
            allow_partial,
            &mut seen_stamps,
            &mut failed_hashes,
            false,
        )?;
        for ev in &events {
            if cfg.json {
                println!(
                    "{}",
                    serde_json::to_string(ev).unwrap_or_else(|_| "{}".into())
                );
            } else if !cfg.quiet && ev.action != "unchanged" {
                println!("[{}] {} — {}", ev.action, ev.target_path, ev.detail);
            }
        }
        std::thread::sleep(Duration::from_secs(cfg.interval_secs.max(2)));
    }
}

fn sweep_once(
    cfg: &WatchConfig,
    profile: &PatchProfile,
    rule_specs: &[RuleSpec],
    allow_partial: bool,
    seen_stamps: &mut HashMap<String, FileStamp>,
    failed_hashes: &mut HashMap<String, String>,
    force_check: bool,
) -> Result<Vec<WatchEvent>> {
    let targets = match discovery::resolve_targets(&cfg.explicit_targets, cfg.only) {
        Ok(t) => t,
        Err(UnlockError::NoTargets) => return Ok(vec![]),
        Err(e) => return Err(e),
    };

    let mut events = Vec::new();
    for t in targets {
        let key = journal::normalize_key_path(&t.path);
        let Some(stamp) = read_stamp(&t.path) else {
            continue;
        };
        let has_pending = journal::get_pending(&t.path)?.is_some();

        // Fast skip in daemon mode when file metadata is unchanged and nothing is pending.
        if !force_check && !has_pending && seen_stamps.get(&key) == Some(&stamp) {
            continue;
        }

        // Wait for updater writes to settle when mtime is very recent (< 5 seconds old).
        if !wait_for_settle(&t.path, cfg.settle_ms) {
            events.push(WatchEvent {
                target_path: t.path.to_string_lossy().into_owned(),
                action: "settling".into(),
                detail: "binary is still being written by updater; will retry next tick".into(),
                sha256: None,
            });
            continue;
        }

        let current_sha = match journal::sha256_file(&t.path) {
            Ok(s) => s,
            Err(e) => {
                events.push(WatchEvent {
                    target_path: t.path.to_string_lossy().into_owned(),
                    action: "skipped".into(),
                    detail: format!("cannot hash target: {e}"),
                    sha256: None,
                });
                continue;
            }
        };

        let existing = journal::load_journal(&t.path)?;
        let target_state = match existing.as_ref() {
            None => PatchState::Stock,
            Some(j)
                if j.patched_sha256 == current_sha
                    && j.tool_version.as_deref() == Some(env!("CARGO_PKG_VERSION")) =>
            {
                PatchState::Patched
            }
            // An existing journal implies the target is actively managed (`restore` removes it),
            // so repair reinstalls, upstream updates, or tool rule upgrades all trigger heal.
            Some(_) => PatchState::UpdatedNeedsRepatch,
        };

        if target_state == PatchState::Patched {
            let _ = journal::clear_pending(&t.path);
            seen_stamps.insert(key, stamp);
            events.push(WatchEvent {
                target_path: t.path.to_string_lossy().into_owned(),
                action: "unchanged".into(),
                detail: "already patched".into(),
                sha256: Some(current_sha),
            });
            continue;
        }

        if target_state == PatchState::Stock && !has_pending && !cfg.include_stock {
            seen_stamps.insert(key, stamp);
            events.push(WatchEvent {
                target_path: t.path.to_string_lossy().into_owned(),
                action: "unchanged".into(),
                detail: "stock (not managed yet; run `apply` once or pass --include-stock)".into(),
                sha256: Some(current_sha),
            });
            continue;
        }

        // Avoid spamming repeated rule-drift failures against the exact same unpatchable binary hash.
        if !force_check && failed_hashes.get(&key).map(String::as_str) == Some(current_sha.as_str()) {
            continue;
        }

        let opts = ApplyOptions {
            dry_run: false,
            allow_partial,
            full_backup: cfg.full_backup,
            defer_if_locked: true,
            kill_blockers: false, // Hard invariant: watch NEVER force-kills live sessions.
            force_kill_self: false,
            force: false,
        };

        match engine::apply_patch(&t.path, profile, rule_specs, &opts) {
            Ok(outcome) => {
                if outcome.status == "deferred-pending" {
                    events.push(WatchEvent {
                        target_path: outcome.target_path,
                        action: "pending".into(),
                        detail: "binary locked by running process; queued for next idle tick".into(),
                        sha256: Some(current_sha),
                    });
                } else {
                    failed_hashes.remove(&key);
                    if let Some(new_stamp) = read_stamp(&t.path) {
                        seen_stamps.insert(key, new_stamp);
                    }
                    events.push(WatchEvent {
                        target_path: outcome.target_path,
                        action: outcome.status,
                        detail: format!(
                            "{} hunk(s), {} bytes patched{}",
                            outcome.hunk_count,
                            outcome.bytes_modified,
                            if outcome.partial { " (partial)" } else { "" }
                        ),
                        sha256: Some(outcome.new_sha256),
                    });
                }
            }
            Err(UnlockError::Validation(msg)) => {
                let _ = journal::set_pending(&t.path, &current_sha, &msg);
                failed_hashes.insert(key, current_sha.clone());
                events.push(WatchEvent {
                    target_path: t.path.to_string_lossy().into_owned(),
                    action: "drift-refused".into(),
                    detail: msg,
                    sha256: Some(current_sha),
                });
            }
            Err(e) => {
                events.push(WatchEvent {
                    target_path: t.path.to_string_lossy().into_owned(),
                    action: "error".into(),
                    detail: e.to_string(),
                    sha256: Some(current_sha),
                });
            }
        }
    }
    Ok(events)
}

fn read_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    let mtime_ns = mtime.duration_since(UNIX_EPOCH).ok()?.as_nanos();
    Some(FileStamp {
        len: meta.len(),
        mtime_ns,
    })
}

fn wait_for_settle(path: &Path, settle_ms: u64) -> bool {
    if settle_ms == 0 {
        return true;
    }
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if let Ok(mtime) = meta.modified() {
        if let Ok(age) = SystemTime::now().duration_since(mtime) {
            if age >= Duration::from_secs(5) {
                return true;
            }
        }
    }
    let s1 = read_stamp(path);
    std::thread::sleep(Duration::from_millis(settle_ms));
    let s2 = read_stamp(path);
    s1.is_some() && s1 == s2
}
