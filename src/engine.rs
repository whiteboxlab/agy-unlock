use crate::binary::{self, BinarySlice, CpuArch, ExecFormat};
use crate::disasm_arm64;
use crate::disasm_x86;
use crate::error::{Result, UnlockError};
use crate::gopclntab::{GoSymTable, PclntabVersion};
use crate::journal::{
    self, JournalHunk, PendingEntry, TargetJournal,
};
use crate::process::{self, BlockingProcess};
use crate::rules::{
    self, PatchProfile, PlannedHunk, ProbedConstant, RuleResolution, RuleSpec,
};
use memmap2::Mmap;
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PatchState {
    Stock,
    Patched,
    PatchedPartial,
    UpdatedNeedsRepatch,
    ModifiedExternally,
}

#[derive(Debug, Clone, Serialize)]
pub struct SliceSummary {
    pub format: ExecFormat,
    pub arch: CpuArch,
    pub slice_offset: u64,
    pub slice_size: u64,
    pub has_code_signature: bool,
    pub go_version: Option<String>,
    pub pclntab_version: PclntabVersion,
    pub pclntab_offset: u64,
    pub text_start: u64,
    pub nfunc: usize,
    pub has_cli_autocompact_env: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetStatus {
    pub label: String,
    pub kind: String,
    pub path: String,
    pub version_hint: Option<String>,
    pub file_size: u64,
    pub sha256: String,
    pub state: PatchState,
    pub slices: Vec<SliceSummary>,
    pub active_profile: Option<PatchProfile>,
    pub patch_tool_version: Option<String>,
    pub patch_upgrade_available: bool,
    pub applied_rules: Vec<String>,
    pub skipped_rules: Vec<String>,
    pub journal_hunk_count: usize,
    pub codesigned: bool,
    pub has_full_backup: bool,
    pub pending: Option<PendingEntry>,
    pub blocking_processes: Vec<BlockingProcess>,
    pub restart_required: bool,
    pub cli_autocompact_env_active: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SlicePlan {
    pub arch: CpuArch,
    pub slice_offset: u64,
    pub resolutions: Vec<RuleResolution>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PatchPlan {
    pub target_path: String,
    pub current_sha256: String,
    pub baseline_sha256: String,
    pub rebased_from_journal: bool,
    pub already_up_to_date: bool,
    pub all_matched: bool,
    pub partial: bool,
    pub applied_rules: Vec<String>,
    pub skipped_rules: Vec<String>,
    pub failed_rules: Vec<String>,
    pub slices: Vec<SlicePlan>,
    pub hunks: Vec<PlannedHunk>,
    pub blocking_processes: Vec<BlockingProcess>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyOutcome {
    pub target_path: String,
    pub status: String,
    pub dry_run: bool,
    pub original_sha256: String,
    pub new_sha256: String,
    pub rebased_from_journal: bool,
    pub partial: bool,
    pub codesigned: bool,
    pub hunk_count: usize,
    pub bytes_modified: usize,
    pub applied_rules: Vec<String>,
    pub skipped_rules: Vec<String>,
    pub full_backup_path: Option<String>,
    pub journal_path: Option<String>,
    pub restart_required: bool,
    pub plan: PatchPlan,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreOutcome {
    pub target_path: String,
    pub status: String,
    pub dry_run: bool,
    pub before_sha256: String,
    pub restored_sha256: String,
    pub method: String,
    pub hunks_reverted: usize,
    pub verified_bit_exact: bool,
    pub restart_required: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    pub target_path: String,
    pub file_size: u64,
    pub sha256: String,
    pub state: PatchState,
    pub slices: Vec<SliceSummary>,
    pub rule_checks: Vec<SlicePlan>,
    pub probed_constants: Vec<ProbedConstant>,
    pub disassembly: Vec<DisasmBlock>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DisasmBlock {
    pub arch: CpuArch,
    pub symbol: String,
    pub va: u64,
    pub file_offset: u64,
    pub size: u64,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ApplyOptions {
    pub dry_run: bool,
    pub allow_partial: bool,
    pub full_backup: bool,
    pub defer_if_locked: bool,
    pub kill_blockers: bool,
    pub force_kill_self: bool,
    pub force: bool,
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Collect full read-only status for a single executable.
pub fn inspect_status(
    path: &Path,
    label: &str,
    kind: &str,
    version_hint: Option<String>,
) -> Result<TargetStatus> {
    let meta = fs::metadata(path)?;
    let sha256 = journal::sha256_file(path)?;
    let f = File::open(path)?;
    let map = unsafe { Mmap::map(&f)? };
    let slices_raw = binary::parse_executable(&map)?;
    let mut slices = Vec::with_capacity(slices_raw.len());
    for s in &slices_raw {
        let syms = GoSymTable::parse(s, &map)?;
        slices.push(summarize_slice(s, &map, &syms));
    }
    drop(map);
    drop(f);

    let j = journal::load_journal(path)?;
    let (
        state,
        active_profile,
        patch_tool_version,
        patch_upgrade_available,
        applied_rules,
        skipped_rules,
        journal_hunk_count,
        codesigned,
        has_full_backup,
    ) = match j {
        None => (PatchState::Stock, None, None, false, vec![], vec![], 0, false, false),
        Some(ref jr) if jr.patched_sha256 == sha256 => {
            let st = if jr.partial {
                PatchState::PatchedPartial
            } else {
                PatchState::Patched
            };
            let has_bak = jr
                .full_backup_path
                .as_deref()
                .map_or(false, |p| Path::new(p).exists());
            let upgrade_avail = journal::journal_needs_rule_upgrade(jr);
            (
                st,
                Some(jr.profile.clone()),
                jr.tool_version.clone(),
                upgrade_avail,
                jr.applied_rules.clone(),
                jr.skipped_rules.clone(),
                jr.hunks.len(),
                jr.codesigned,
                has_bak,
            )
        }
        Some(ref jr) if jr.original_sha256 == sha256 => {
            (PatchState::Stock, None, None, false, vec![], vec![], 0, false, false)
        }
        Some(ref jr) => {
            // Binary changed on disk after we patched it (almost always an auto-update).
            let st = if meta.len() != jr.original_size || slices_raw.iter().any(|s| s.has_code_signature) {
                PatchState::UpdatedNeedsRepatch
            } else {
                PatchState::ModifiedExternally
            };
            (
                st,
                Some(jr.profile.clone()),
                jr.tool_version.clone(),
                false,
                vec![],
                vec![],
                jr.hunks.len(),
                jr.codesigned,
                jr.full_backup_path
                    .as_deref()
                    .map_or(false, |p| Path::new(p).exists()),
            )
        }
    };

    let pending = journal::get_pending(path)?;
    let blocking_processes = process::find_locking_processes(path);
    let restart_required = journal::check_restart_required(path, &sha256);
    let cli_autocompact_env_active = if slices.iter().any(|s| s.has_cli_autocompact_env) {
        std::env::var("AGY_CLI_AUTO_COMPACT_OVERRIDE")
            .ok()
            .filter(|v| !v.trim().is_empty())
    } else {
        None
    };

    Ok(TargetStatus {
        label: label.to_string(),
        kind: kind.to_string(),
        path: path.to_string_lossy().into_owned(),
        version_hint,
        file_size: meta.len(),
        sha256,
        state,
        slices,
        active_profile,
        patch_tool_version,
        patch_upgrade_available,
        applied_rules,
        skipped_rules,
        journal_hunk_count,
        codesigned,
        has_full_backup,
        pending,
        blocking_processes,
        restart_required,
        cli_autocompact_env_active,
    })
}

/// Deep read-only binary inspection: symbol stats, rule resolutions, local size constant probe,
/// and optional annotated disassembly for matching symbols.
pub fn deep_inspect(
    path: &Path,
    profile: &PatchProfile,
    rule_specs: &[RuleSpec],
    probe_limit: usize,
    disasm_pattern: Option<&str>,
    disasm_max_insns: usize,
) -> Result<InspectReport> {
    profile.validate()?;
    let meta = fs::metadata(path)?;
    let sha256 = journal::sha256_file(path)?;
    let j = journal::load_journal(path)?;

    let (baseline_path, _guard, state) = prepare_baseline_file(path, &sha256, j.as_ref())?;
    let f = File::open(&baseline_path)?;
    let map = unsafe { Mmap::map(&f)? };
    let slices_raw = binary::parse_executable(&map)?;

    let mut slices = Vec::with_capacity(slices_raw.len());
    let mut rule_checks = Vec::with_capacity(slices_raw.len());
    let mut probed_constants = Vec::new();
    let mut disassembly = Vec::new();

    for s in &slices_raw {
        let syms = GoSymTable::parse(s, &map)?;
        slices.push(summarize_slice(s, &map, &syms));

        let mut resolutions = Vec::new();
        for spec in rule_specs {
            if let Some(val) = profile.value_for(spec.param) {
                resolutions.push(rules::resolve_rule(
                    spec,
                    s,
                    &map,
                    &syms,
                    val,
                    profile.skip_remote_budget_override,
                ));
            } else {
                resolutions.push(RuleResolution {
                    rule_id: spec.id.clone(),
                    description: spec.description.clone(),
                    param: spec.param,
                    enabled: false,
                    matched: false,
                    target_value: None,
                    resolved_symbol: None,
                    resolved_via: None,
                    hunks: vec![],
                    diagnostic: None,
                });
            }
        }
        rule_checks.push(SlicePlan {
            arch: s.arch,
            slice_offset: s.slice_offset,
            resolutions,
        });

        if probe_limit > 0 && probed_constants.len() < probe_limit {
            let remaining = probe_limit - probed_constants.len();
            probed_constants.extend(rules::probe_local_constants(s, &map, &syms, remaining));
        }

        if let Some(pat) = disasm_pattern {
            let hits = if let Some(suf) = pat.strip_prefix("suffix:") {
                syms.find_by_suffix(suf)
            } else {
                syms.search_contains_ci(pat)
            };
            for func in hits.into_iter().take(6) {
                let lines = match s.arch {
                    CpuArch::X86_64 => {
                        disasm_x86::format_annotated_disasm(s, &map, &syms, func, disasm_max_insns)
                    }
                    CpuArch::Aarch64 => {
                        disasm_arm64::format_annotated_disasm(&map, &syms, func, disasm_max_insns)
                    }
                };
                disassembly.push(DisasmBlock {
                    arch: s.arch,
                    symbol: func.name.clone(),
                    va: func.va,
                    file_offset: func.file_offset,
                    size: func.size,
                    lines,
                });
            }
        }
    }

    Ok(InspectReport {
        target_path: path.to_string_lossy().into_owned(),
        file_size: meta.len(),
        sha256,
        state,
        slices,
        rule_checks,
        probed_constants,
        disassembly,
    })
}

/// Apply (or dry-run) a `PatchProfile` to `path` with full atomicity, hot preset switching,
/// overlapping-hunk guards, and lossless Undo Journal persistence.
pub fn apply_patch(
    path: &Path,
    profile: &PatchProfile,
    rule_specs: &[RuleSpec],
    opts: &ApplyOptions,
) -> Result<ApplyOutcome> {
    profile.validate()?;
    let current_sha256 = journal::sha256_file(path)?;
    let existing_journal = journal::load_journal(path)?;

    // Fast path: already patched by this exact tool version with the same profile and no drift.
    // Older journals (e.g. v0.1.0 -> v0.1.1 rule improvements) automatically skip this fast path.
    if !opts.force {
        if let Some(ref jr) = existing_journal {
            if jr.patched_sha256 == current_sha256
                && !journal::journal_needs_rule_upgrade(jr)
                && jr.profile == *profile
                && (!jr.partial || opts.allow_partial)
                && jr.skipped_rules.is_empty()
            {
            if !opts.dry_run {
                let _ = journal::clear_pending(path);
            }
            let plan = PatchPlan {
                target_path: path.to_string_lossy().into_owned(),
                current_sha256: current_sha256.clone(),
                baseline_sha256: jr.original_sha256.clone(),
                rebased_from_journal: true,
                already_up_to_date: true,
                all_matched: true,
                partial: jr.partial,
                applied_rules: jr.applied_rules.clone(),
                skipped_rules: jr.skipped_rules.clone(),
                failed_rules: vec![],
                slices: vec![],
                hunks: vec![],
                blocking_processes: process::find_locking_processes(path),
            };
            let restart_required = journal::check_restart_required(path, &current_sha256);
            return Ok(ApplyOutcome {
                target_path: path.to_string_lossy().into_owned(),
                status: "up-to-date".into(),
                dry_run: opts.dry_run,
                original_sha256: jr.original_sha256.clone(),
                new_sha256: current_sha256,
                rebased_from_journal: true,
                partial: jr.partial,
                codesigned: jr.codesigned,
                hunk_count: 0,
                bytes_modified: 0,
                applied_rules: jr.applied_rules.clone(),
                skipped_rules: jr.skipped_rules.clone(),
                full_backup_path: jr.full_backup_path.clone(),
                journal_path: journal::journal_path_for(path)
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned()),
                restart_required,
                plan,
            });
        }
    }
    }

    // Prepare verified clean baseline (zero-RAM-bloat temp file only when rebasing an already-patched binary).
    let rebased = existing_journal
        .as_ref()
        .map_or(false, |jr| jr.patched_sha256 == current_sha256);
    let (baseline_path, _baseline_guard, _) =
        prepare_baseline_file(path, &current_sha256, existing_journal.as_ref())?;
    let baseline_sha256 = if rebased {
        existing_journal.as_ref().unwrap().original_sha256.clone()
    } else {
        current_sha256.clone()
    };
    let baseline_meta = fs::metadata(&baseline_path)?;

    let (plan, needs_macos_codesign) = build_plan(
        path,
        &baseline_path,
        &current_sha256,
        &baseline_sha256,
        rebased,
        profile,
        rule_specs,
        opts.allow_partial,
    )?;

    if !plan.all_matched && !opts.allow_partial {
        let details = format_failed_rules(&plan);
        return Err(UnlockError::Validation(format!(
            "refusing to patch `{}` (strict all-or-nothing mode; {} rule(s) failed): {details}",
            path.display(),
            plan.failed_rules.len()
        )));
    }
    if plan.applied_rules.is_empty() {
        return Err(UnlockError::Validation(format!(
            "no rules matched `{}`",
            path.display()
        )));
    }

    // Dry-run returns full verified plan without touching the target or journal.
    if opts.dry_run {
        let effective_hunks: Vec<_> = plan
            .hunks
            .iter()
            .filter(|h| h.orig_bytes != h.new_bytes)
            .collect();
        let bytes_modified: usize = effective_hunks.iter().map(|h| h.new_bytes.len()).sum();
        return Ok(ApplyOutcome {
            target_path: path.to_string_lossy().into_owned(),
            status: "dry-run".into(),
            dry_run: true,
            original_sha256: baseline_sha256,
            new_sha256: String::new(),
            rebased_from_journal: rebased,
            partial: plan.partial,
            codesigned: needs_macos_codesign,
            hunk_count: effective_hunks.len(),
            bytes_modified,
            applied_rules: plan.applied_rules.clone(),
            skipped_rules: plan.skipped_rules.clone(),
            full_backup_path: existing_journal
                .as_ref()
                .and_then(|j| j.full_backup_path.clone()),
            journal_path: None,
            restart_required: false,
            plan,
        });
    }

    // Verify we can replace target (direct write or running-exe hot-rename) before copying 250 MB.
    if let Err(lock_err) = ensure_target_replaceable(path, &current_sha256, opts) {
        if opts.defer_if_locked {
            let reason = lock_err.to_string();
            journal::set_pending(path, &current_sha256, &reason)?;
            return Ok(ApplyOutcome {
                target_path: path.to_string_lossy().into_owned(),
                status: "deferred-pending".into(),
                dry_run: false,
                original_sha256: baseline_sha256,
                new_sha256: current_sha256,
                rebased_from_journal: rebased,
                partial: plan.partial,
                codesigned: false,
                hunk_count: 0,
                bytes_modified: 0,
                applied_rules: vec![],
                skipped_rules: plan.skipped_rules.clone(),
                full_backup_path: existing_journal
                    .as_ref()
                    .and_then(|j| j.full_backup_path.clone()),
                journal_path: None,
                restart_required: false,
                plan,
            });
        }
        return Err(lock_err);
    }

    // Filter out no-op hunks (e.g., user explicitly requested stock 24000 bytes).
    let effective_hunks: Vec<PlannedHunk> = plan
        .hunks
        .iter()
        .filter(|h| h.orig_bytes != h.new_bytes)
        .cloned()
        .collect();

    if effective_hunks.is_empty() {
        if rebased {
            // Re-applying stock values onto a previously patched binary = exact restore!
            let res = restore_binary(path, false, false, false)?;
            return Ok(ApplyOutcome {
                target_path: path.to_string_lossy().into_owned(),
                status: "restored-to-stock".into(),
                dry_run: false,
                original_sha256: res.restored_sha256.clone(),
                new_sha256: res.restored_sha256,
                rebased_from_journal: true,
                partial: false,
                codesigned: false,
                hunk_count: 0,
                bytes_modified: 0,
                applied_rules: plan.applied_rules.clone(),
                skipped_rules: plan.skipped_rules.clone(),
                full_backup_path: None,
                journal_path: None,
                restart_required: res.restart_required,
                plan,
            });
        }
        return Ok(ApplyOutcome {
            target_path: path.to_string_lossy().into_owned(),
            status: "no-change".into(),
            dry_run: false,
            original_sha256: baseline_sha256.clone(),
            new_sha256: baseline_sha256,
            rebased_from_journal: false,
            partial: plan.partial,
            codesigned: false,
            hunk_count: 0,
            bytes_modified: 0,
            applied_rules: plan.applied_rules.clone(),
            skipped_rules: plan.skipped_rules.clone(),
            full_backup_path: None,
            journal_path: None,
            restart_required: false,
            plan,
        });
    }

    // Optional (or mandatory on macOS codesigned Mach-O) full clean backup.
    let need_full_backup = opts.full_backup || needs_macos_codesign;
    let full_backup_path = if need_full_backup {
        ensure_full_backup(path, &baseline_path, &baseline_sha256, existing_journal.as_ref())?
    } else if rebased {
        existing_journal
            .as_ref()
            .and_then(|j| j.full_backup_path.clone())
            .filter(|p| Path::new(p).exists())
    } else {
        None
    };

    // Stage patched binary as sibling temp file in the SAME directory (for atomic rename).
    let stage_path = sibling_temp_path(path, "apply");
    let _stage_guard = TempFileGuard(stage_path.clone());
    fs::copy(&baseline_path, &stage_path)?;
    let orig_perms = fs::metadata(path)?.permissions();

    {
        let mut out = OpenOptions::new().read(true).write(true).open(&stage_path)?;
        let mut verify_buf = Vec::new();
        for h in &effective_hunks {
            out.seek(SeekFrom::Start(h.file_offset))?;
            verify_buf.resize(h.orig_bytes.len(), 0);
            out.read_exact(&mut verify_buf)?;
            if verify_buf != h.orig_bytes {
                return Err(UnlockError::Validation(format!(
                    "baseline bytes mismatch at offset {:#x} for rule `{}`",
                    h.file_offset, h.rule_id
                )));
            }
            out.seek(SeekFrom::Start(h.file_offset))?;
            out.write_all(&h.new_bytes)?;
        }
        out.sync_all()?;
    }
    fs::set_permissions(&stage_path, orig_perms)?;

    let presign_sha256 = journal::sha256_file(&stage_path)?;
    let mut codesigned = false;
    if needs_macos_codesign {
        run_macos_adhoc_codesign(&stage_path)?;
        codesigned = true;
    }
    let final_sha256 = if codesigned {
        journal::sha256_file(&stage_path)?
    } else {
        presign_sha256.clone()
    };

    let journal_hunks: Vec<JournalHunk> = effective_hunks
        .iter()
        .map(|h| JournalHunk {
            rule_id: h.rule_id.clone(),
            symbol: h.symbol.clone(),
            file_offset: h.file_offset,
            va: h.va,
            orig_hex: journal::hex_encode(&h.orig_bytes),
            new_hex: journal::hex_encode(&h.new_bytes),
            orig_disasm: h.orig_disasm.clone(),
            new_disasm: h.new_disasm.clone(),
        })
        .collect();

    let new_journal = TargetJournal {
        schema_version: journal::journal_schema_version(),
        tool_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        rules_rev: Some(journal::BUILTIN_RULES_REV),
        target_path: path.to_string_lossy().into_owned(),
        original_size: baseline_meta.len(),
        original_sha256: baseline_sha256.clone(),
        presign_sha256,
        patched_sha256: final_sha256.clone(),
        codesigned,
        updated_at_unix: journal::unix_now(),
        profile: profile.clone(),
        partial: plan.partial,
        applied_rules: plan.applied_rules.clone(),
        skipped_rules: plan.skipped_rules.clone(),
        hunks: journal_hunks,
        full_backup_path: full_backup_path.clone(),
    };

    // Capture locking PIDs right before hot-swap so we can track restart-required state cleanly.
    let pre_swap_pids: Vec<u32> = process::find_locking_processes(path)
        .into_iter()
        .map(|p| p.pid)
        .collect();

    // Crash-safe ordering: persist Undo Journal BEFORE atomic replace, roll back journal if swap fails.
    let jpath = journal::save_journal(path, &new_journal)?;
    let hot_swapped = match journal::replace_executable_hot(&stage_path, path) {
        Ok(swapped) => swapped,
        Err(err) => {
            match existing_journal {
                Some(ref old) => {
                    let _ = journal::save_journal(path, old);
                }
                None => {
                    let _ = journal::remove_journal(path);
                }
            }
            return Err(err);
        }
    };

    // Disarm cleanup guard after successful rename and drop any superseded full backups.
    std::mem::forget(_stage_guard);
    if hot_swapped {
        let _ = journal::record_restart_pending(path, &current_sha256, &pre_swap_pids);
    }
    let restart_required = hot_swapped || journal::check_restart_required(path, &final_sha256);
    let _ = journal::clear_pending(path);
    let _ = journal::prune_old_backups_for(path, full_backup_path.as_deref());

    let bytes_modified: usize = effective_hunks.iter().map(|h| h.new_bytes.len()).sum();

    Ok(ApplyOutcome {
        target_path: path.to_string_lossy().into_owned(),
        status: if rebased { "repatched".into() } else { "patched".into() },
        dry_run: false,
        original_sha256: baseline_sha256,
        new_sha256: final_sha256,
        rebased_from_journal: rebased,
        partial: plan.partial,
        codesigned,
        hunk_count: effective_hunks.len(),
        bytes_modified,
        applied_rules: plan.applied_rules.clone(),
        skipped_rules: plan.skipped_rules.clone(),
        full_backup_path,
        journal_path: Some(jpath.to_string_lossy().into_owned()),
        restart_required,
        plan,
    })
}

/// Bit-exact restore using the lossless Undo Journal (or full backup if re-signed / requested).
pub fn restore_binary(
    path: &Path,
    dry_run: bool,
    use_full_backup: bool,
    kill_blockers: bool,
) -> Result<RestoreOutcome> {
    let jr = journal::load_journal(path)?.ok_or_else(|| {
        UnlockError::Journal(format!(
            "no undo journal found for `{}` (already stock or never patched by agy-unlock)",
            path.display()
        ))
    })?;
    let before_sha = journal::sha256_file(path)?;

    if before_sha == jr.original_sha256 {
        if !dry_run {
            let _ = journal::remove_journal(path);
            let _ = journal::clear_pending(path);
        }
        let restart_required = journal::check_restart_required(path, &before_sha);
        return Ok(RestoreOutcome {
            target_path: path.to_string_lossy().into_owned(),
            status: "already-stock".into(),
            dry_run,
            before_sha256: before_sha.clone(),
            restored_sha256: before_sha,
            method: "noop".into(),
            hunks_reverted: 0,
            verified_bit_exact: true,
            restart_required,
        });
    }

    if before_sha != jr.patched_sha256 {
        return Err(UnlockError::Journal(format!(
            "refusing to restore `{}`: on-disk SHA-256 {} does not match recorded patched hash {} (likely replaced by an upstream update)",
            path.display(),
            &before_sha[..12],
            &jr.patched_sha256[..12]
        )));
    }

    let restore_from_backup = jr.codesigned || use_full_backup;
    if restore_from_backup {
        let bak = jr.full_backup_path.as_deref().ok_or_else(|| {
            UnlockError::Journal(format!(
                "target `{}` requires full backup restore (codesigned={}) but no backup path is recorded",
                path.display(),
                jr.codesigned
            ))
        })?;
        let bak_path = Path::new(bak);
        if !bak_path.exists() {
            return Err(UnlockError::Journal(format!(
                "recorded full backup missing: `{bak}`"
            )));
        }
        let bak_sha = journal::sha256_file(bak_path)?;
        if bak_sha != jr.original_sha256 {
            return Err(UnlockError::Journal(format!(
                "full backup `{bak}` SHA-256 mismatch (expected {}, got {})",
                &jr.original_sha256[..12],
                &bak_sha[..12]
            )));
        }
        if dry_run {
            return Ok(RestoreOutcome {
                target_path: path.to_string_lossy().into_owned(),
                status: "dry-run".into(),
                dry_run: true,
                before_sha256: before_sha,
                restored_sha256: jr.original_sha256,
                method: "full-backup".into(),
                hunks_reverted: jr.hunks.len(),
                verified_bit_exact: true,
                restart_required: false,
            });
        }
        ensure_target_replaceable(
            path,
            &before_sha,
            &ApplyOptions {
                kill_blockers,
                ..ApplyOptions::default()
            },
        )?;
        let stage = sibling_temp_path(path, "restore");
        let _guard = TempFileGuard(stage.clone());
        fs::copy(bak_path, &stage)?;
        fs::set_permissions(&stage, fs::metadata(path)?.permissions())?;
        let stage_sha = journal::sha256_file(&stage)?;
        if stage_sha != jr.original_sha256 {
            return Err(UnlockError::Journal(
                "staged backup failed SHA-256 verification".into(),
            ));
        }
        let pre_pids: Vec<u32> = process::find_locking_processes(path)
            .into_iter()
            .map(|p| p.pid)
            .collect();
        let hot_swapped = journal::replace_executable_hot(&stage, path)?;
        std::mem::forget(_guard);
        if hot_swapped {
            let _ = journal::record_restart_pending(path, &before_sha, &pre_pids);
        }
        let restart_required = journal::check_restart_required(path, &stage_sha);
        let _ = journal::remove_journal(path);
        let _ = journal::clear_pending(path);
        let _ = fs::remove_file(bak_path);
        return Ok(RestoreOutcome {
            target_path: path.to_string_lossy().into_owned(),
            status: "restored".into(),
            dry_run: false,
            before_sha256: before_sha,
            restored_sha256: stage_sha,
            method: "full-backup".into(),
            hunks_reverted: jr.hunks.len(),
            verified_bit_exact: true,
            restart_required,
        });
    }

    // Lossless KB-sized Undo Journal reverse application.
    if dry_run {
        // Verify every hunk on disk matches recorded `new_hex`.
        let mut f = File::open(path)?;
        let mut buf = Vec::new();
        for h in &jr.hunks {
            let expected = journal::hex_decode(&h.new_hex)?;
            f.seek(SeekFrom::Start(h.file_offset))?;
            buf.resize(expected.len(), 0);
            f.read_exact(&mut buf)?;
            if buf != expected {
                return Err(UnlockError::Journal(format!(
                    "patched bytes mismatch at {:#x} for rule `{}`",
                    h.file_offset, h.rule_id
                )));
            }
        }
        return Ok(RestoreOutcome {
            target_path: path.to_string_lossy().into_owned(),
            status: "dry-run".into(),
            dry_run: true,
            before_sha256: before_sha,
            restored_sha256: jr.original_sha256,
            method: "undo-journal".into(),
            hunks_reverted: jr.hunks.len(),
            verified_bit_exact: true,
            restart_required: false,
        });
    }

    ensure_target_replaceable(
        path,
        &before_sha,
        &ApplyOptions {
            kill_blockers,
            ..ApplyOptions::default()
        },
    )?;

    let stage = sibling_temp_path(path, "restore");
    let _guard = TempFileGuard(stage.clone());
    fs::copy(path, &stage)?;
    let perms = fs::metadata(path)?.permissions();
    revert_hunks_in_place(&stage, &jr)?;
    fs::set_permissions(&stage, perms)?;

    let restored_sha = journal::sha256_file(&stage)?;
    if restored_sha != jr.original_sha256 {
        return Err(UnlockError::Journal(format!(
            "bit-exact restore check FAILED (expected {}, got {}); original file untouched",
            &jr.original_sha256[..12],
            &restored_sha[..12]
        )));
    }

    let pre_pids: Vec<u32> = process::find_locking_processes(path)
        .into_iter()
        .map(|p| p.pid)
        .collect();
    let hot_swapped = journal::replace_executable_hot(&stage, path)?;
    std::mem::forget(_guard);
    if hot_swapped {
        let _ = journal::record_restart_pending(path, &before_sha, &pre_pids);
    }
    let restart_required = journal::check_restart_required(path, &restored_sha);
    let _ = journal::remove_journal(path);
    let _ = journal::clear_pending(path);

    Ok(RestoreOutcome {
        target_path: path.to_string_lossy().into_owned(),
        status: "restored".into(),
        dry_run: false,
        before_sha256: before_sha,
        restored_sha256: restored_sha,
        method: "undo-journal".into(),
        hunks_reverted: jr.hunks.len(),
        verified_bit_exact: true,
        restart_required,
    })
}

fn prepare_baseline_file(
    path: &Path,
    current_sha256: &str,
    existing: Option<&TargetJournal>,
) -> Result<(PathBuf, Option<TempFileGuard>, PatchState)> {
    let Some(jr) = existing else {
        return Ok((path.to_path_buf(), None, PatchState::Stock));
    };
    if current_sha256 == jr.original_sha256 {
        return Ok((path.to_path_buf(), None, PatchState::Stock));
    }
    if current_sha256 != jr.patched_sha256 {
        return Ok((path.to_path_buf(), None, PatchState::UpdatedNeedsRepatch));
    }
    let st = if jr.partial {
        PatchState::PatchedPartial
    } else {
        PatchState::Patched
    };
    if jr.codesigned {
        let bak = jr.full_backup_path.as_deref().ok_or_else(|| {
            UnlockError::Journal(format!(
                "cannot rebase codesigned binary `{}` without recorded full backup",
                path.display()
            ))
        })?;
        let bak_path = PathBuf::from(bak);
        let bak_sha = journal::sha256_file(&bak_path)?;
        if bak_sha != jr.original_sha256 {
            return Err(UnlockError::Journal(format!(
                "full backup `{bak}` corrupted (SHA-256 mismatch)"
            )));
        }
        return Ok((bak_path, None, st));
    }

    // Reconstruct verified clean baseline under state_dir()/tmp (avoids RAM spike and Windows GetTempPath2W issues).
    let tmp_dir = journal::state_dir()?.join("tmp");
    fs::create_dir_all(&tmp_dir)?;
    let tmp = tmp_dir.join(format!(
        "base-{}-{}.bin",
        journal::target_key(path),
        std::process::id()
    ));
    let guard = TempFileGuard(tmp.clone());
    fs::copy(path, &tmp)?;
    revert_hunks_in_place(&tmp, jr)?;
    let check_sha = journal::sha256_file(&tmp)?;
    if check_sha != jr.original_sha256 {
        return Err(UnlockError::Journal(format!(
            "failed to reconstruct clean baseline for `{}` (expected {}, got {})",
            path.display(),
            &jr.original_sha256[..12],
            &check_sha[..12]
        )));
    }
    Ok((tmp, Some(guard), st))
}

fn revert_hunks_in_place(file_path: &Path, jr: &TargetJournal) -> Result<()> {
    let mut f = OpenOptions::new().read(true).write(true).open(file_path)?;
    let mut cur = Vec::new();
    for h in &jr.hunks {
        let orig = journal::hex_decode(&h.orig_hex)?;
        let expected_new = journal::hex_decode(&h.new_hex)?;
        if orig.len() != expected_new.len() {
            return Err(UnlockError::Journal(format!(
                "corrupted hunk length mismatch in rule `{}`",
                h.rule_id
            )));
        }
        f.seek(SeekFrom::Start(h.file_offset))?;
        cur.resize(expected_new.len(), 0);
        f.read_exact(&mut cur)?;
        if cur != expected_new {
            return Err(UnlockError::Journal(format!(
                "unexpected bytes at offset {:#x} during revert of `{}`",
                h.file_offset, h.rule_id
            )));
        }
        f.seek(SeekFrom::Start(h.file_offset))?;
        f.write_all(&orig)?;
    }
    f.sync_all()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_plan(
    target_path: &Path,
    baseline_path: &Path,
    current_sha256: &str,
    baseline_sha256: &str,
    rebased: bool,
    profile: &PatchProfile,
    rule_specs: &[RuleSpec],
    allow_partial: bool,
) -> Result<(PatchPlan, bool)> {
    let f = File::open(baseline_path)?;
    let map = unsafe { Mmap::map(&f)? };
    let file_len = map.len() as u64;
    let slices_raw = binary::parse_executable(&map)?;
    let needs_macos_codesign =
        cfg!(target_os = "macos") && slices_raw.iter().any(|s| s.format == ExecFormat::MachO);

    let mut slice_plans = Vec::with_capacity(slices_raw.len());
    let mut all_hunks = Vec::new();
    let mut applied_rules = Vec::new();
    let mut failed_rules = Vec::new();

    for s in &slices_raw {
        let syms = GoSymTable::parse(s, &map)?;
        let mut resolutions = Vec::new();
        for spec in rule_specs {
            let Some(val) = profile.value_for(spec.param) else {
                continue;
            };
            let res = rules::resolve_rule(
                spec,
                s,
                &map,
                &syms,
                val,
                profile.skip_remote_budget_override,
            );
            if res.matched {
                if !applied_rules.contains(&spec.id) {
                    applied_rules.push(spec.id.clone());
                }
                all_hunks.extend(res.hunks.clone());
            } else if !failed_rules.contains(&spec.id) {
                failed_rules.push(spec.id.clone());
            }
            resolutions.push(res);
        }
        slice_plans.push(SlicePlan {
            arch: s.arch,
            slice_offset: s.slice_offset,
            resolutions,
        });
    }

    // For universal fat binaries, if a rule matched one slice and failed another, treat it as failed.
    applied_rules.retain(|id| !failed_rules.contains(id));
    all_hunks.retain(|h| !failed_rules.contains(&h.rule_id));

    // Validate bounds and strictly non-overlapping byte intervals across every single hunk.
    validate_non_overlapping_hunks(&mut all_hunks, &map, file_len)?;

    let all_matched = failed_rules.is_empty();
    let skipped_rules = if allow_partial {
        failed_rules.clone()
    } else {
        vec![]
    };
    let partial = !all_matched && allow_partial;

    let plan = PatchPlan {
        target_path: target_path.to_string_lossy().into_owned(),
        current_sha256: current_sha256.to_string(),
        baseline_sha256: baseline_sha256.to_string(),
        rebased_from_journal: rebased,
        already_up_to_date: false,
        all_matched,
        partial,
        applied_rules,
        skipped_rules,
        failed_rules,
        slices: slice_plans,
        hunks: all_hunks,
        blocking_processes: process::find_locking_processes(target_path),
    };
    Ok((plan, needs_macos_codesign))
}

fn validate_non_overlapping_hunks(
    hunks: &mut [PlannedHunk],
    baseline: &[u8],
    file_len: u64,
) -> Result<()> {
    hunks.sort_by_key(|h| h.file_offset);
    let mut prev_end = 0u64;
    let mut prev_rule = String::new();
    for h in hunks.iter() {
        if h.orig_bytes.is_empty() || h.orig_bytes.len() != h.new_bytes.len() {
            return Err(UnlockError::Validation(format!(
                "invalid hunk length for rule `{}` at {:#x}",
                h.rule_id, h.file_offset
            )));
        }
        let end = h
            .file_offset
            .checked_add(h.orig_bytes.len() as u64)
            .ok_or_else(|| UnlockError::Validation("hunk offset overflow".into()))?;
        if end > file_len {
            return Err(UnlockError::Validation(format!(
                "hunk out of file bounds for rule `{}` at {:#x}",
                h.rule_id, h.file_offset
            )));
        }
        if h.file_offset < prev_end {
            return Err(UnlockError::Validation(format!(
                "overlapping patch hunks between `{prev_rule}` and `{}` near {:#x}",
                h.rule_id, h.file_offset
            )));
        }
        let start_u = h.file_offset as usize;
        let end_u = end as usize;
        if &baseline[start_u..end_u] != h.orig_bytes.as_slice() {
            return Err(UnlockError::Validation(format!(
                "decoded bytes differ from file contents at {:#x} for rule `{}`",
                h.file_offset, h.rule_id
            )));
        }
        prev_end = end;
        prev_rule = h.rule_id.clone();
    }
    Ok(())
}

fn ensure_full_backup(
    target: &Path,
    baseline_path: &Path,
    baseline_sha256: &str,
    existing: Option<&TargetJournal>,
) -> Result<Option<String>> {
    if let Some(jr) = existing {
        if jr.original_sha256 == baseline_sha256 {
            if let Some(ref p) = jr.full_backup_path {
                if Path::new(p).exists() {
                    if let Ok(s) = journal::sha256_file(Path::new(p)) {
                        if s == baseline_sha256 {
                            return Ok(Some(p.clone()));
                        }
                    }
                }
            }
        }
    }
    let dir = journal::backups_dir()?;
    fs::create_dir_all(&dir)?;
    let name = format!(
        "{}-{}.bak",
        journal::target_key(target),
        &baseline_sha256[..12]
    );
    let dest = dir.join(name);
    let tmp = dest.with_extension(format!("bak.{}.tmp", std::process::id()));
    fs::copy(baseline_path, &tmp)?;
    let check = journal::sha256_file(&tmp)?;
    if check != baseline_sha256 {
        let _ = fs::remove_file(&tmp);
        return Err(UnlockError::Journal("full backup verification failed".into()));
    }
    journal::replace_file(&tmp, &dest)?;
    Ok(Some(dest.to_string_lossy().into_owned()))
}

fn ensure_target_replaceable(path: &Path, _sha: &str, opts: &ApplyOptions) -> Result<()> {
    if process::probe_replaceable(path) {
        return Ok(());
    }
    let blockers = process::find_locking_processes(path);
    if opts.kill_blockers && !blockers.is_empty() {
        process::terminate_blockers(&blockers, opts.force_kill_self)?;
        for _ in 0..20 {
            if process::probe_replaceable(path) {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
    }
    let updated = process::find_locking_processes(path);
    let summary = if updated.is_empty() {
        format!(
            "`{}` cannot be replaced (check directory permissions or close Antigravity / agy processes)",
            path.display()
        )
    } else {
        let list = updated
            .iter()
            .map(|p| format!("{} (PID {})", p.name, p.pid))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "`{}` held exclusively by: {list} (close them and retry, or pass --defer)",
            path.display()
        )
    };
    Err(UnlockError::FileLocked(summary))
}

fn summarize_slice(slice: &BinarySlice, whole_file: &[u8], syms: &GoSymTable) -> SliceSummary {
    SliceSummary {
        format: slice.format,
        arch: slice.arch,
        slice_offset: slice.slice_offset,
        slice_size: slice.slice_size,
        has_code_signature: slice.has_code_signature,
        go_version: GoSymTable::detect_go_version(slice, whole_file),
        pclntab_version: syms.version,
        pclntab_offset: syms.table_offset,
        text_start: syms.text_start,
        nfunc: syms.nfunc,
        has_cli_autocompact_env: rules::has_cli_autocompact_env(syms),
    }
}

fn sibling_temp_path(target: &Path, tag: &str) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let fname = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "target".into());
    parent.join(format!(
        ".{fname}.agy-unlock-{tag}-{}.tmp",
        std::process::id()
    ))
}

fn format_failed_rules(plan: &PatchPlan) -> String {
    let mut msgs = Vec::new();
    for sp in &plan.slices {
        for r in &sp.resolutions {
            if !r.matched {
                let diag = r.diagnostic.as_deref().unwrap_or("unknown error");
                msgs.push(format!("{} ({diag})", r.rule_id));
            }
        }
    }
    msgs.join("; ")
}

#[cfg(target_os = "macos")]
fn run_macos_adhoc_codesign(staged: &Path) -> Result<()> {
    let output = std::process::Command::new("codesign")
        .args(["--force", "--sign", "-"])
        .arg(staged)
        .output()
        .map_err(|e| UnlockError::CodeSign(format!("failed to invoke codesign: {e}")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(UnlockError::CodeSign(format!(
            "codesign exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn run_macos_adhoc_codesign(_staged: &Path) -> Result<()> {
    Ok(())
}
