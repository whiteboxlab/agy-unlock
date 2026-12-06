use agy_unlock::cli::{Cli, Commands, RulesAction, ServiceAction};
use agy_unlock::discovery;
use agy_unlock::engine::{self, ApplyOptions, PatchState};
use agy_unlock::error::{Result, UnlockError};
use agy_unlock::journal;
use agy_unlock::rules::{self, Preset};
use agy_unlock::service;
use agy_unlock::watch::{self, WatchConfig};
use agy_unlock::wizard;
use clap::{CommandFactory, Parser};
use colored::Colorize;
use serde::Serialize;
use std::io::IsTerminal;

fn main() {
    let cli = Cli::parse();
    let json = cli.json;
    if let Err(err) = dispatch(cli) {
        if json {
            let payload = serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "exit_code": err.exit_code(),
            });
            println!("{payload}");
        } else {
            eprintln!("{} {err}", "error:".red().bold());
        }
        std::process::exit(err.exit_code());
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    let json = cli.json;
    let Some(cmd) = cli.command else {
        if !json && std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            return wizard::run_wizard();
        }
        Cli::command().print_help()?;
        println!();
        return Ok(());
    };

    match cmd {
        Commands::Status { target } => {
            let targets = discovery::resolve_targets(&target.targets, target.only.map(Into::into))?;
            let mut rows = Vec::with_capacity(targets.len());
            for t in targets {
                rows.push(engine::inspect_status(
                    &t.path,
                    &t.label,
                    t.kind.as_str(),
                    t.version_hint,
                )?);
            }
            if json {
                print_json(&serde_json::json!({ "ok": true, "targets": rows }))?;
            } else {
                for r in &rows {
                    let badge = match r.state {
                        PatchState::Stock => "STOCK".dimmed().bold(),
                        PatchState::Patched => "PATCHED".green().bold(),
                        PatchState::PatchedPartial => "PATCHED (PARTIAL)".yellow().bold(),
                        PatchState::UpdatedNeedsRepatch => "UPDATED — NEEDS REPATCH".yellow().bold(),
                        PatchState::ModifiedExternally => "MODIFIED EXTERNALLY".red().bold(),
                    };
                    let ver = r
                        .version_hint
                        .as_deref()
                        .map(|v| format!(" v{v}"))
                        .unwrap_or_default();
                    println!("{} {ver}  [{}]", r.label.bold(), badge);
                    println!("  path:    {}", r.path);
                    println!(
                        "  size:    {} bytes  sha256: {}...",
                        r.file_size,
                        &r.sha256[..16.min(r.sha256.len())]
                    );
                    for s in &r.slices {
                        println!(
                            "  binary:  {:?} {:?}  signed={}  nfunc={}  go={}",
                            s.format,
                            s.arch,
                            s.has_code_signature,
                            s.nfunc,
                            s.go_version.as_deref().unwrap_or("unknown")
                        );
                        if s.has_cli_autocompact_env {
                            match &r.cli_autocompact_env_active {
                                Some(val) => println!(
                                    "  env:     AGY_CLI_AUTO_COMPACT_OVERRIDE={} (active)",
                                    val.green()
                                ),
                                None => println!(
                                    "  hint:    CLI also supports native env AGY_CLI_AUTO_COMPACT_OVERRIDE (e.g. 734000 or 75%)"
                                ),
                            }
                        }
                    }
                    if let Some(ref p) = r.active_profile {
                        println!(
                            "  limits:  ctx={}  rule_file={}B  rules_budget={}  remote_override_skipped={}",
                            fmt_opt(p.context_limit),
                            fmt_opt(p.rule_file_bytes),
                            fmt_opt(p.rules_budget),
                            p.skip_remote_checkpoint_override
                        );
                        if r.journal_hunk_count > 0 {
                            println!(
                                "  journal: {} hunk(s), full_backup={}, codesigned={}",
                                r.journal_hunk_count, r.has_full_backup, r.codesigned
                            );
                        }
                    }
                    if let Some(ref pend) = r.pending {
                        println!("  pending: {}", pend.reason.yellow());
                    }
                    if !r.blocking_processes.is_empty() {
                        let procs = r
                            .blocking_processes
                            .iter()
                            .map(|p| {
                                let anc = if p.is_ancestor_or_self { " [ancestor]" } else { "" };
                                format!("{} (PID {}){anc}", p.name, p.pid)
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        println!("  locked:  {}", procs.red());
                    }
                    println!();
                }
            }
        }

        Commands::Apply {
            target,
            profile,
            dry_run,
            allow_partial,
            full_backup,
            defer,
            kill,
            rules: rules_path,
            no_save_profile,
            force,
        } => {
            let prof = profile.into_profile();
            prof.validate()?;
            let specs = rules::load_rules(rules_path.as_deref())?;
            let targets = discovery::resolve_targets(&target.targets, target.only.map(Into::into))?;
            let opts = ApplyOptions {
                dry_run,
                allow_partial,
                full_backup,
                defer_if_locked: defer,
                kill_blockers: kill,
                force_kill_self: false,
                force,
            };

            let mut outcomes = Vec::with_capacity(targets.len());
            for t in &targets {
                outcomes.push(engine::apply_patch(&t.path, &prof, &specs, &opts)?);
            }

            if !dry_run && !no_save_profile {
                let mut st = journal::load_state()?;
                st.saved_profile = Some(prof.clone());
                st.rules_override_path = rules_path.map(|p| p.to_string_lossy().into_owned());
                st.allow_partial = allow_partial;
                journal::save_state(&st)?;
            }

            if json {
                print_json(&serde_json::json!({ "ok": true, "profile": prof, "outcomes": outcomes }))?;
            } else {
                for o in &outcomes {
                    let tag = match o.status.as_str() {
                        "patched" | "repatched" | "restored-to-stock" => o.status.to_uppercase().green().bold(),
                        "up-to-date" | "no-change" | "dry-run" => o.status.to_uppercase().cyan().bold(),
                        "deferred-pending" => "PENDING (LOCKED)".yellow().bold(),
                        other => other.to_uppercase().normal(),
                    };
                    println!("[{tag}] {}", o.target_path.bold());
                    if o.rebased_from_journal && o.status != "up-to-date" {
                        println!("  note:    hot-switched directly from verified undo journal baseline");
                    }
                    if o.dry_run || o.hunk_count > 0 {
                        println!(
                            "  summary: {} hunk(s), {} byte(s) modified, rules={}/{}",
                            o.hunk_count,
                            o.bytes_modified,
                            o.applied_rules.len(),
                            o.applied_rules.len() + o.skipped_rules.len()
                        );
                        for h in &o.plan.hunks {
                            if h.orig_bytes == h.new_bytes {
                                continue;
                            }
                            println!(
                                "    {}  @{:#x}  {}  ->  {}  ({} -> {})",
                                h.rule_id.cyan(),
                                h.file_offset,
                                h.orig_disasm.dimmed(),
                                h.new_disasm.green(),
                                journal::hex_encode(&h.orig_bytes).dimmed(),
                                journal::hex_encode(&h.new_bytes).green()
                            );
                        }
                    }
                    if !o.skipped_rules.is_empty() {
                        println!(
                            "  skipped: {}",
                            o.skipped_rules.join(", ").yellow()
                        );
                    }
                    if !o.dry_run && !o.new_sha256.is_empty() && o.status != "deferred-pending" {
                        println!(
                            "  sha256:  {}... -> {}...",
                            &o.original_sha256[..12.min(o.original_sha256.len())],
                            &o.new_sha256[..12.min(o.new_sha256.len())]
                        );
                    }
                    if let Some(ref jp) = o.journal_path {
                        println!("  journal: {jp}");
                    }
                    if o.codesigned {
                        println!("  sign:    re-signed ad-hoc via codesign (full backup preserved for restore)");
                    } else if matches!(o.status.as_str(), "patched" | "repatched") {
                        println!("  sign:    original vendor signature invalidated (run `agy-unlock restore` to restore bit-exact)");
                    }
                    println!();
                }
            }
        }

        Commands::Restore {
            target,
            dry_run,
            use_full_backup,
            kill,
        } => {
            let targets = discovery::resolve_targets(&target.targets, target.only.map(Into::into))?;
            let mut outcomes = Vec::with_capacity(targets.len());
            for t in &targets {
                outcomes.push(engine::restore_binary(
                    &t.path,
                    dry_run,
                    use_full_backup,
                    kill,
                )?);
            }
            if json {
                print_json(&serde_json::json!({ "ok": true, "outcomes": outcomes }))?;
            } else {
                for o in &outcomes {
                    println!(
                        "[{}] {}  via={}  hunks={}  bit_exact={}  sha256={}...",
                        o.status.to_uppercase().green().bold(),
                        o.target_path,
                        o.method,
                        o.hunks_reverted,
                        o.verified_bit_exact,
                        &o.restored_sha256[..16.min(o.restored_sha256.len())]
                    );
                }
            }
        }

        Commands::Inspect {
            target,
            profile,
            rules: rules_path,
            probe_limit,
            disasm,
            disasm_lines,
        } => {
            let prof = profile.into_profile();
            prof.validate()?;
            let specs = rules::load_rules(rules_path.as_deref())?;
            let targets = discovery::resolve_targets(&target.targets, target.only.map(Into::into))?;
            let mut reports = Vec::with_capacity(targets.len());
            for t in &targets {
                reports.push(engine::deep_inspect(
                    &t.path,
                    &prof,
                    &specs,
                    probe_limit,
                    disasm.as_deref(),
                    disasm_lines,
                )?);
            }
            if json {
                print_json(&serde_json::json!({ "ok": true, "reports": reports }))?;
            } else {
                for rep in &reports {
                    println!("=== {} ({} bytes, {:?}) ===", rep.target_path.bold(), rep.file_size, rep.state);
                    println!("  sha256: {}", rep.sha256);
                    for s in &rep.slices {
                        println!(
                            "  slice:  {:?} {:?}  signed={}  pclntab={:?}@{:#x}  textStart={:#x}  nfunc={}",
                            s.format, s.arch, s.has_code_signature, s.pclntab_version, s.pclntab_offset, s.text_start, s.nfunc
                        );
                        if let Some(ref gv) = s.go_version {
                            println!("  go:     {gv}");
                        }
                        if s.has_cli_autocompact_env {
                            println!("  cli:    supports native AGY_CLI_AUTO_COMPACT_OVERRIDE env var");
                        }
                    }
                    println!("\n  {}:", "Rule resolution".bold());
                    for sp in &rep.rule_checks {
                        for r in &sp.resolutions {
                            if !r.enabled {
                                println!("    [OFF ] {} (opt-in)", r.rule_id.dimmed());
                                continue;
                            }
                            if r.matched {
                                let via = r
                                    .resolved_via
                                    .as_ref()
                                    .map(|v| format!("{v:?}"))
                                    .unwrap_or_default();
                                println!(
                                    "    [{}] {}  via={}  hunks={}  sym={}",
                                    "OK  ".green().bold(),
                                    r.rule_id,
                                    via.dimmed(),
                                    r.hunks.len(),
                                    r.resolved_symbol
                                        .as_deref()
                                        .and_then(|s| s.rsplit('/').next())
                                        .unwrap_or("")
                                );
                                for h in &r.hunks {
                                    println!(
                                        "           @{:#x} (va {:#x})  {} -> {}",
                                        h.file_offset,
                                        h.va,
                                        h.orig_disasm.dimmed(),
                                        h.new_disasm.green()
                                    );
                                }
                            } else {
                                println!(
                                    "    [{}] {}  {}",
                                    "MISS".red().bold(),
                                    r.rule_id,
                                    r.diagnostic.as_deref().unwrap_or("").yellow()
                                );
                            }
                        }
                    }
                    if !rep.probed_constants.is_empty() {
                        println!("\n  {} ({}):", "Probed local size/budget constants".bold(), rep.probed_constants.len());
                        for pc in &rep.probed_constants {
                            let short = pc.symbol.rsplit('/').next().unwrap_or(&pc.symbol);
                            println!(
                                "    {:>9}  {:<38}  @{:#x}  {}  [{}]",
                                pc.value,
                                pc.label.dimmed(),
                                pc.file_offset,
                                pc.instruction,
                                short.cyan()
                            );
                        }
                    }
                    for blk in &rep.disassembly {
                        println!(
                            "\n  FUNC {} ({:?}, va={:#x}, off={:#x}, size={}):",
                            blk.symbol.bold(),
                            blk.arch,
                            blk.va,
                            blk.file_offset,
                            blk.size
                        );
                        for line in &blk.lines {
                            println!("  {line}");
                        }
                    }
                    println!();
                }
            }
        }

        Commands::Watch {
            target,
            preset,
            rules,
            interval,
            settle_ms,
            once,
            allow_partial,
            full_backup,
            include_stock,
            quiet,
        } => {
            let cfg = WatchConfig {
                explicit_targets: target.targets,
                only: target.only.map(Into::into),
                profile: preset.map(|p| Preset::from(p).to_profile()),
                rules_override: rules,
                allow_partial,
                full_backup,
                interval_secs: interval,
                settle_ms,
                once,
                quiet,
                json,
                include_stock,
            };
            let events = watch::run_watch(&cfg)?;
            if json {
                print_json(&serde_json::json!({ "ok": true, "events": events }))?;
            } else if !quiet {
                if events.is_empty() {
                    println!("No targets found to watch.");
                } else {
                    for ev in &events {
                        println!("[{}] {} — {}", ev.action.to_uppercase(), ev.target_path, ev.detail);
                    }
                }
            }
        }

        Commands::Service { action } => {
            let st = match action {
                ServiceAction::Install {
                    interval_minutes,
                    include_stock,
                } => service::install(interval_minutes, include_stock)?,
                ServiceAction::Uninstall => service::uninstall()?,
                ServiceAction::Status => service::status()?,
            };
            if json {
                print_json(&serde_json::json!({ "ok": true, "service": st }))?;
            } else {
                let badge = if st.installed {
                    "INSTALLED".green().bold()
                } else {
                    "NOT INSTALLED".dimmed().bold()
                };
                println!("[{badge}] {} ({}) — {}", st.name, st.backend, st.detail);
            }
        }

        Commands::Rules { action } => match action {
            RulesAction::ExportTemplate { out } => {
                let tmpl = rules::export_rules_template()?;
                if let Some(path) = out {
                    std::fs::write(&path, &tmpl)?;
                    if json {
                        print_json(&serde_json::json!({ "ok": true, "written": path }))?;
                    } else {
                        println!("Wrote rule override template to {}", path.display());
                    }
                } else if json {
                    print_json(&serde_json::json!({ "ok": true, "template": tmpl }))?;
                } else {
                    print!("{tmpl}");
                }
            }
            RulesAction::Validate { path } => {
                let loaded = rules::load_rules(Some(&path))?;
                if json {
                    print_json(&serde_json::json!({
                        "ok": true,
                        "path": path,
                        "total_active_rules": loaded.len()
                    }))?;
                } else {
                    println!(
                        "[{}] `{}` passed schema and safety-policy validation ({} active rules).",
                        "VALID".green().bold(),
                        path.display(),
                        loaded.len()
                    );
                }
            }
        },

        Commands::Doctor { target } => {
            run_doctor(&target.targets, target.only.map(Into::into), json)?;
        }
    }

    Ok(())
}

#[derive(Serialize)]
struct DoctorReport {
    ok: bool,
    version: String,
    os: String,
    arch: String,
    state_dir: String,
    saved_profile: Option<rules::PatchProfile>,
    pending_count: usize,
    codesign_available: bool,
    service: service::ServiceStatus,
    targets: Vec<engine::TargetStatus>,
    issues: Vec<String>,
}

fn run_doctor(
    explicit: &[std::path::PathBuf],
    only: Option<discovery::TargetKind>,
    json: bool,
) -> Result<()> {
    let sdir = journal::state_dir()?;
    let st = journal::load_state()?;
    let svc = service::status()?;
    let mut issues = Vec::new();

    let codesign_available = if cfg!(target_os = "macos") {
        std::process::Command::new("codesign")
            .arg("--version")
            .output()
            .is_ok()
    } else {
        true
    };
    if cfg!(target_os = "macos") && !codesign_available {
        issues.push("macOS `codesign` tool not found in PATH; patched ARM64 Mach-O binaries may be killed by AMFI".into());
    }

    let targets_res = discovery::resolve_targets(explicit, only);
    let mut statuses = Vec::new();
    match targets_res {
        Ok(list) => {
            for t in list {
                match engine::inspect_status(&t.path, &t.label, t.kind.as_str(), t.version_hint) {
                    Ok(ts) => {
                        if ts.state == PatchState::UpdatedNeedsRepatch {
                            issues.push(format!(
                                "{} updated on disk — run `agy-unlock apply` to re-apply saved profile",
                                ts.label
                            ));
                        }
                        if !ts.blocking_processes.is_empty() {
                            issues.push(format!(
                                "{} is currently locked by {} running process(es)",
                                ts.label,
                                ts.blocking_processes.len()
                            ));
                        }
                        if let Some(ref p) = ts.pending {
                            issues.push(format!("{} has pending auto-heal: {}", ts.label, p.reason));
                        }
                        statuses.push(ts);
                    }
                    Err(e) => issues.push(format!("failed inspecting {}: {e}", t.path.display())),
                }
            }
        }
        Err(UnlockError::NoTargets) => {
            issues.push("no Antigravity Desktop or agy CLI binaries auto-discovered".into());
        }
        Err(e) => issues.push(e.to_string()),
    }

    let report = DoctorReport {
        ok: issues.is_empty(),
        version: env!("CARGO_PKG_VERSION").into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        state_dir: sdir.to_string_lossy().into_owned(),
        saved_profile: st.saved_profile,
        pending_count: st.pending.len(),
        codesign_available,
        service: svc,
        targets: statuses,
        issues,
    };

    if json {
        print_json(&report)?;
    } else {
        println!(
            "{} v{} ({}/{})",
            "agy-unlock doctor".bold(),
            report.version,
            report.os,
            report.arch
        );
        println!("  state dir:   {}", report.state_dir);
        println!(
            "  auto-heal:   {} ({})",
            if report.service.installed { "installed".green() } else { "not installed".dimmed() },
            report.service.detail
        );
        println!("  targets:     {} found", report.targets.len());
        println!("  pending:     {}", report.pending_count);
        if report.issues.is_empty() {
            println!("\n{} All checks clean.", "OK".green().bold());
        } else {
            println!("\n{}:", "Findings".yellow().bold());
            for item in &report.issues {
                println!("  - {item}");
            }
        }
    }
    Ok(())
}

fn fmt_opt(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "stock".into())
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let s = serde_json::to_string_pretty(value)
        .map_err(|e| UnlockError::Config(format!("json serialization error: {e}")))?;
    println!("{s}");
    Ok(())
}
