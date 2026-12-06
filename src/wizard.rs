use crate::discovery::{self, DiscoveredTarget};
use crate::engine::{self, ApplyOptions, PatchState};
use crate::error::Result;
use crate::journal;
use crate::rules::{self, PatchProfile, Preset};
use crate::service;
use colored::Colorize;
use std::io::{self, Write};
use std::path::PathBuf;

/// Run the interactive zero-argument TTY wizard.
pub fn run_wizard() -> Result<()> {
    println!(
        "\n{}  {}",
        "agy-unlock".bold().cyan(),
        format!("v{} — Antigravity Desktop & CLI threshold tuner", env!("CARGO_PKG_VERSION")).dimmed()
    );
    println!(
        "{}\n",
        "Clean-room Go pclntab + instruction-level patcher · lossless undo journal · zero telemetry"
            .dimmed()
    );

    let targets = discovery::discover_all();
    print_discovered(&targets);

    loop {
        println!("{}", "Actions:".bold());
        println!("  [1] Apply / switch patch preset (with dry-run preview)");
        println!("  [2] Restore original signed binary (bit-exact)");
        println!("  [3] Inspect binary & probe hardcoded constants");
        println!("  [4] Auto-heal background task (install / uninstall / status)");
        println!("  [5] Exit");

        let choice = prompt("\nChoose action [1-5] (default 1): ")?;
        match choice.as_str() {
            "" | "1" => wizard_apply(&targets)?,
            "2" => wizard_restore(&targets)?,
            "3" => wizard_inspect(&targets)?,
            "4" => wizard_service()?,
            "5" | "q" | "quit" | "exit" => break,
            _ => println!("{}", "Invalid choice, enter 1-5.".yellow()),
        }
        println!();
    }
    Ok(())
}

fn print_discovered(targets: &[DiscoveredTarget]) {
    if targets.is_empty() {
        println!(
            "{}",
            "No Antigravity Desktop or agy CLI binaries auto-discovered (you can enter a custom path)."
                .yellow()
        );
        return;
    }
    println!("{}", "Discovered targets:".bold());
    for (i, t) in targets.iter().enumerate() {
        let badge = match engine::inspect_status(&t.path, &t.label, t.kind.as_str(), t.version_hint.clone()) {
            Ok(st) => {
                let s = match st.state {
                    PatchState::Stock => "STOCK".dimmed().to_string(),
                    PatchState::Patched => "PATCHED".green().bold().to_string(),
                    PatchState::PatchedPartial => "PARTIAL".yellow().bold().to_string(),
                    PatchState::UpdatedNeedsRepatch => "UPDATED".yellow().bold().to_string(),
                    PatchState::ModifiedExternally => "MODIFIED".red().to_string(),
                };
                let lock = if st.blocking_processes.is_empty() {
                    String::new()
                } else {
                    format!(" {}", format!("[locked: {} proc]", st.blocking_processes.len()).red())
                };
                let ver = st
                    .version_hint
                    .map(|v| format!(" v{v}"))
                    .unwrap_or_default();
                format!("{s}{ver}{lock}")
            }
            Err(_) => "UNREADABLE".red().to_string(),
        };
        println!("  ({}) {}  {}  {}", i + 1, t.label.bold(), badge, t.path.display().to_string().dimmed());
    }
    println!();
}

fn select_targets(targets: &[DiscoveredTarget]) -> Result<Vec<PathBuf>> {
    if targets.is_empty() {
        let p = prompt("Enter executable path: ")?;
        if p.is_empty() {
            return Ok(vec![]);
        }
        return Ok(vec![PathBuf::from(p.trim_matches('"'))]);
    }
    println!("\nTarget selection:");
    println!("  [a] All discovered ({})", targets.len());
    for (i, t) in targets.iter().enumerate() {
        println!("  [{}] {} ({})", i + 1, t.label, t.path.display());
    }
    println!("  [c] Custom binary path");
    let ans = prompt("Select target [a]: ")?;
    if ans.is_empty() || ans.eq_ignore_ascii_case("a") {
        return Ok(targets.iter().map(|t| t.path.clone()).collect());
    }
    if ans.eq_ignore_ascii_case("c") {
        let p = prompt("Enter executable path: ")?;
        return if p.is_empty() {
            Ok(vec![])
        } else {
            Ok(vec![PathBuf::from(p.trim_matches('"'))])
        };
    }
    if let Ok(idx) = ans.parse::<usize>() {
        if idx >= 1 && idx <= targets.len() {
            return Ok(vec![targets[idx - 1].path.clone()]);
        }
    }
    println!("{}", "Unrecognized selection.".yellow());
    Ok(vec![])
}

fn select_profile() -> Result<Option<PatchProfile>> {
    println!("\nPreset profiles:");
    println!("  [1] extended (recommended) — 734,000 ctx / 1 MiB rule file / 131,072 rules budget");
    println!("  [2] balanced               — 512,000 ctx / 256 KiB rule file / 65,536 rules budget");
    println!("  [3] max                    — 820,000 ctx / 2 MiB rule file / 196,608 rules budget");
    println!("  [4] custom                 — enter custom token / byte values");
    let ans = prompt("Select profile [1]: ")?;
    let profile = match ans.as_str() {
        "" | "1" => Preset::Extended.to_profile(),
        "2" => Preset::Balanced.to_profile(),
        "3" => Preset::Max.to_profile(),
        "4" => {
            let ctx = prompt_opt_u64("Context auto-compaction clamp tokens [734000, 'off' to skip]: ", Some(734_000))?;
            let rf = prompt_opt_u64("Single rule file cap bytes [1048576, 'off' to skip]: ", Some(1_048_576))?;
            let rb = prompt_opt_u64("Aggregate rules budget tokens [131072, 'off' to skip]: ", Some(131_072))?;
            PatchProfile {
                preset_name: None,
                context_limit: ctx,
                skip_remote_checkpoint_override: true,
                rule_file_bytes: rf,
                rules_budget: rb,
                skip_remote_budget_override: true,
                workflow_file_bytes: None,
                customizations_budget: None,
            }
        }
        _ => {
            println!("{}", "Invalid profile choice.".yellow());
            return Ok(None);
        }
    };
    if let Err(e) = profile.validate() {
        println!("{} {e}", "Invalid profile:".red());
        return Ok(None);
    }
    Ok(Some(profile))
}

fn wizard_apply(targets: &[DiscoveredTarget]) -> Result<()> {
    let chosen = select_targets(targets)?;
    if chosen.is_empty() {
        return Ok(());
    }
    let Some(profile) = select_profile()? else {
        return Ok(());
    };
    let rule_specs = rules::load_rules(None)?;

    println!("\n{}", "Dry-run preview:".bold());
    for p in &chosen {
        let dry = engine::apply_patch(
            p,
            &profile,
            &rule_specs,
            &ApplyOptions {
                dry_run: true,
                ..ApplyOptions::default()
            },
        );
        match dry {
            Ok(out) => {
                if out.status == "up-to-date" {
                    println!("  {} — already up to date", p.display());
                } else {
                    println!(
                        "  {} — {} hunk(s), {} byte(s) ({} rules matched)",
                        p.display(),
                        out.hunk_count,
                        out.bytes_modified,
                        out.applied_rules.len()
                    );
                    for h in &out.plan.hunks {
                        println!(
                            "    {}  {:#x}  {}  ->  {}",
                            h.rule_id.cyan(),
                            h.file_offset,
                            h.orig_disasm.dimmed(),
                            h.new_disasm.green()
                        );
                    }
                }
            }
            Err(e) => {
                println!("  {} — {} {e}", p.display(), "FAILED:".red().bold());
                return Ok(());
            }
        }
    }

    let confirm = prompt("\nApply patch now? [Y/n]: ")?;
    if !(confirm.is_empty() || confirm.eq_ignore_ascii_case("y") || confirm.eq_ignore_ascii_case("yes")) {
        println!("Aborted; no files modified.");
        return Ok(());
    }

    let mut st = journal::load_state()?;
    st.saved_profile = Some(profile.clone());
    journal::save_state(&st)?;

    for p in &chosen {
        let res = engine::apply_patch(
            p,
            &profile,
            &rule_specs,
            &ApplyOptions {
                defer_if_locked: true,
                ..ApplyOptions::default()
            },
        );
        match res {
            Ok(out) if out.status == "deferred-pending" => {
                println!(
                    "  {} {}",
                    "PENDING".yellow().bold(),
                    format!("{} is locked by a running process; queued for next idle run (close app and re-run `agy-unlock apply`, or enable auto-heal service)", p.display())
                );
            }
            Ok(out) => {
                println!(
                    "  {} {} ({} hunks, {} bytes, sha256 {})",
                    out.status.to_uppercase().green().bold(),
                    out.target_path,
                    out.hunk_count,
                    out.bytes_modified,
                    &out.new_sha256[..12.min(out.new_sha256.len())]
                );
            }
            Err(e) => println!("  {} {}: {e}", "ERROR".red().bold(), p.display()),
        }
    }
    Ok(())
}

fn wizard_restore(targets: &[DiscoveredTarget]) -> Result<()> {
    let chosen = select_targets(targets)?;
    for p in &chosen {
        match engine::restore_binary(p, false, false, false) {
            Ok(out) => println!(
                "  {} {} via {} (sha256 {}, bit-exact={})",
                out.status.to_uppercase().green().bold(),
                out.target_path,
                out.method,
                &out.restored_sha256[..12.min(out.restored_sha256.len())],
                out.verified_bit_exact
            ),
            Err(e) => println!("  {} {}: {e}", "SKIPPED".yellow().bold(), p.display()),
        }
    }
    Ok(())
}

fn wizard_inspect(targets: &[DiscoveredTarget]) -> Result<()> {
    let chosen = select_targets(targets)?;
    let profile = Preset::Extended.to_profile();
    let rule_specs = rules::load_rules(None)?;
    for p in &chosen {
        match engine::deep_inspect(p, &profile, &rule_specs, 25, None, 0) {
            Ok(rep) => {
                println!("\n{} ({} bytes)", rep.target_path.bold(), rep.file_size);
                for s in &rep.slices {
                    println!(
                        "  {:?} {:?}  signed={}  nfunc={}  go={}",
                        s.format,
                        s.arch,
                        s.has_code_signature,
                        s.nfunc,
                        s.go_version.as_deref().unwrap_or("unknown")
                    );
                }
                for sp in &rep.rule_checks {
                    for r in &sp.resolutions {
                        if !r.enabled {
                            continue;
                        }
                        let tag = if r.matched {
                            "OK".green().bold()
                        } else {
                            "MISS".red().bold()
                        };
                        println!("  [{tag}] {} ({} hunk)", r.rule_id, r.hunks.len());
                    }
                }
                println!("  Probed {} local size constant(s).", rep.probed_constants.len());
            }
            Err(e) => println!("  {} {}: {e}", "ERROR".red().bold(), p.display()),
        }
    }
    Ok(())
}

fn wizard_service() -> Result<()> {
    let cur = service::status()?;
    println!("\nAuto-heal service ({}): {}", cur.backend, cur.detail);
    println!("  [1] Install / update (check on logon + every 5 minutes)");
    println!("  [2] Uninstall");
    println!("  [3] Back");
    let ans = prompt("Select [3]: ")?;
    match ans.as_str() {
        "1" => {
            let st = service::install(5, false)?;
            println!("  {} {}", "INSTALLED".green().bold(), st.detail);
        }
        "2" => {
            let st = service::uninstall()?;
            println!("  {} {}", "REMOVED".green().bold(), st.detail);
        }
        _ => {}
    }
    Ok(())
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn prompt_opt_u64(label: &str, default: Option<u64>) -> Result<Option<u64>> {
    let raw = prompt(label)?;
    if raw.is_empty() {
        return Ok(default);
    }
    if raw.eq_ignore_ascii_case("off") || raw.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    let clean = raw.replace(['_', ','], "");
    Ok(clean.parse::<u64>().ok().or(default))
}
