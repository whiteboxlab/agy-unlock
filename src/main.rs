use agy_unlock::cdp;
use agy_unlock::cli::{
    CdpAction, Cli, Commands, PluginAction, RulesAction, ServiceAction, ShimAction,
};
use agy_unlock::discovery;
use agy_unlock::engine::{self, ApplyOptions, PatchState};
use agy_unlock::error::{Result, UnlockError};
use agy_unlock::i18n::{self, is_zh, t};
use agy_unlock::journal;
use agy_unlock::plugin::{self, GuardMode, ToastPolicy};
use agy_unlock::rules::{self, Preset};
use agy_unlock::service;
use agy_unlock::shim;
use agy_unlock::sidecar;
use agy_unlock::watch::{self, WatchConfig};
use agy_unlock::wizard;
use clap::{CommandFactory, Parser};
use colored::Colorize;
use serde::Serialize;
use std::io::IsTerminal;

fn main() {
    let cli = Cli::parse();
    i18n::init(cli.lang.map(Into::into));
    let json = cli.json;
    let verbose = cli.verbose;
    if let Err(err) = dispatch(cli) {
        if json {
            let payload = serde_json::json!({
                "ok": false,
                "error": err.to_string(),
                "exit_code": err.exit_code(),
            });
            println!("{payload}");
        } else {
            print_friendly_error(&err, verbose);
        }
        std::process::exit(err.exit_code());
    }
}

fn print_friendly_error(err: &UnlockError, verbose: bool) {
    match err {
        UnlockError::FileLocked(_) => {
            if is_zh() {
                eprintln!("{} 目标文件被独占锁定或目录无写入权限。", "!".yellow().bold());
                eprintln!("  → 请先手动关闭占用进程（或检查目录权限），再运行 {}", "agy-unlock apply".cyan());
            } else {
                eprintln!("{} Target file is exclusively locked or directory is not writable.", "!".yellow().bold());
                eprintln!("  -> Close the holding process (or check permissions) and re-run {}", "agy-unlock apply".cyan());
            }
            if verbose {
                eprintln!("  {}", err.to_string().dimmed());
            }
        }
        UnlockError::Validation(_) => {
            if is_zh() {
                eprintln!("{} 新版规则未全部匹配，已安全中止（未改动任何文件）。", "✗".red().bold());
                eprintln!("  → 排查命令：{}", "agy-unlock inspect".cyan());
                eprintln!("  → 详情：{}", err.to_string().dimmed());
            } else {
                eprintln!("{} Rule check failed — aborted safely with zero bytes changed.", "✗".red().bold());
                eprintln!("  -> Diagnose: {}", "agy-unlock inspect".cyan());
                eprintln!("  -> Detail: {}", err.to_string().dimmed());
            }
        }
        UnlockError::NoTargets => {
            if is_zh() {
                eprintln!("{} 未找到 Antigravity 桌面端或 agy CLI。", "!".yellow().bold());
                eprintln!("  → 手动指定路径：{}", "agy-unlock apply --target <可执行文件路径>".cyan());
            } else {
                eprintln!("{} No Antigravity Desktop or agy CLI found.", "!".yellow().bold());
                eprintln!("  -> Specify manually: {}", "agy-unlock apply --target <path>".cyan());
            }
        }
        _ => {
            eprintln!("{} {err}", t("错误：", "error: ").red().bold());
        }
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    let json = cli.json;
    let verbose = cli.verbose;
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
            let pstat = plugin::status().ok();
            let sstat = shim::status(None).ok();
            let cdp_stat = cdp::shortcut_status();
            if json {
                print_json(&serde_json::json!({
                    "ok": true,
                    "targets": rows,
                    "plugin": pstat,
                    "cdp": cdp_stat,
                    "shim": sstat,
                }))?;
            } else if !verbose {
                for r in &rows {
                    let name = i18n::friendly_target_name(&r.path);
                    let ver = r
                        .version_hint
                        .as_deref()
                        .map(|v| format!(" (v{v})"))
                        .unwrap_or_default();
                    let (icon, badge) = match r.state {
                        PatchState::Stock if r.restart_required => (
                            "↻".yellow().bold(),
                            t("已还原，重启生效", "Restored — restart to apply").yellow().bold(),
                        ),
                        PatchState::Stock => ("·".dimmed(), t("未解锁", "Stock").dimmed()),
                        PatchState::Patched if r.restart_required => (
                            "↻".yellow().bold(),
                            if r.kind == "cli" {
                                t("已补好，新会话生效", "Patched — new sessions active").yellow().bold()
                            } else {
                                t("已补好，重启生效", "Patched — restart to apply").yellow().bold()
                            },
                        ),
                        PatchState::Patched => ("✓".green().bold(), t("已解锁", "Unlocked").green().bold()),
                        PatchState::PatchedPartial => ("!".yellow().bold(), t("部分解锁", "Partial").yellow().bold()),
                        PatchState::UpdatedNeedsRepatch => ("↻".yellow().bold(), t("已更新，需重打", "Updated — repatch needed").yellow().bold()),
                        PatchState::ModifiedExternally => ("!".red().bold(), t("外部已修改", "Modified").red().bold()),
                    };
                    let limits = r
                        .active_profile
                        .as_ref()
                        .filter(|_| matches!(r.state, PatchState::Patched | PatchState::PatchedPartial))
                        .map(|p| format!("  {}", i18n::fmt_profile_brief(p).dimmed()))
                        .unwrap_or_default();
                    let lock = if r.blocking_processes.is_empty() {
                        String::new()
                    } else {
                        t(" [运行中]", " [running]").yellow().to_string()
                    };
                    let upg = if r.patch_upgrade_available {
                        t(" [有规则更新]", " [rule update]").cyan().to_string()
                    } else {
                        String::new()
                    };
                    println!("{icon} {name}{ver}  {badge}{limits}{upg}{lock}");
                }
                let has_ide = rows.iter().any(|r| r.kind == "ide");
                let has_cli = rows.iter().any(|r| r.kind == "cli");
                let p_on = pstat.as_ref().map_or(false, |s| s.installed && s.enabled_in_config);
                let s_on = sstat.as_ref().map_or(false, |s| s.installed);
                let cdp_on = cdp_stat.active_port.is_some();
                let any_needs_patch = rows
                    .iter()
                    .any(|r| matches!(r.state, PatchState::Stock | PatchState::UpdatedNeedsRepatch) || r.patch_upgrade_available);
                let ide_restart = rows.iter().any(|r| r.kind == "ide" && r.restart_required);
                println!();
                if is_zh() {
                    if has_ide {
                        println!(
                            "应用内侧栏插件：{}  ·  浮层(CDP)：{}  ·  CLI 续补：{}",
                            if p_on { "已开启".green() } else { "未开启".dimmed() },
                            if cdp_on { "已连接".green() } else { "仅侧栏模式".dimmed() },
                            if s_on { "已开启".green() } else { "未开启".dimmed() }
                        );
                    } else {
                        println!(
                            "CLI 自动续补：{}",
                            if s_on { "已开启（每次运行 agy 前 <1ms 自动检测）".green() } else { "未开启".dimmed() }
                        );
                    }
                    if any_needs_patch {
                        println!("{} 运行 {}（支持运行中热替换，无需先关软件）", "下一步：".bold(), "agy-unlock apply".cyan());
                    } else if ide_restart {
                        println!("{} 补丁已写入磁盘，手动重启 Antigravity 即可生效。", "下一步：".bold());
                    } else if has_ide && !p_on {
                        println!("{} 运行 {} 开启原生右侧面板与更新自动热续补", "建议：".bold(), "agy-unlock plugin install".cyan());
                    } else if has_cli && !s_on {
                        println!("{} 运行 {} 开启 agy 启动前自动续补", "建议：".bold(), "agy-unlock shim install".cyan());
                    }
                    println!("{}", "提示：加 -v 查看路径、SHA-256 与进程详情；无参数运行进入引导菜单。".dimmed());
                } else {
                    if has_ide {
                        println!(
                            "In-app plugin: {}  ·  Overlay (CDP): {}  ·  CLI shim: {}",
                            if p_on { "enabled".green() } else { "off".dimmed() },
                            if cdp_on { "connected".green() } else { "panel only".dimmed() },
                            if s_on { "enabled".green() } else { "off".dimmed() }
                        );
                    } else {
                        println!(
                            "CLI auto-heal shim: {}",
                            if s_on { "enabled (<1ms check before every agy launch)".green() } else { "off".dimmed() }
                        );
                    }
                    if any_needs_patch {
                        println!("{} run {} (hot-swaps cleanly even while running)", "Next:".bold(), "agy-unlock apply".cyan());
                    } else if ide_restart {
                        println!("{} Patch written on disk — restart Antigravity manually to activate.", "Next:".bold());
                    } else if has_ide && !p_on {
                        println!("{} run {} for native in-app side panel & automatic hot-patch on updates", "Tip:".bold(), "agy-unlock plugin install".cyan());
                    } else if has_cli && !s_on {
                        println!("{} run {} for <1ms automatic repatch before every agy run", "Tip:".bold(), "agy-unlock shim install".cyan());
                    }
                    println!("{}", "Add -v for paths, SHA-256, and PIDs. Run with no args for the menu.".dimmed());
                }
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
                            "  limits:  ctx={}  rule_file={}B  rules_budget={}  remote_ckpt_skip={}  remote_budget_skip={}",
                            fmt_opt(p.context_limit),
                            fmt_opt(p.rule_file_bytes),
                            fmt_opt(p.rules_budget),
                            p.skip_remote_checkpoint_override,
                            p.skip_remote_budget_override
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
            } else if !verbose {
                let brief = i18n::fmt_profile_brief(&prof);
                let mut any_patched = false;
                let mut any_pending = false;
                let mut any_ide_restart = false;
                let mut any_cli_restart = false;
                let has_ide = targets.iter().any(|t| t.kind == discovery::TargetKind::Ide);
                let has_cli = targets.iter().any(|t| t.kind == discovery::TargetKind::Cli);
                for (t_item, o) in targets.iter().zip(outcomes.iter()) {
                    let name = i18n::friendly_target_name(&o.target_path);
                    let restart_tag = if o.restart_required {
                        if t_item.kind == discovery::TargetKind::Ide {
                            any_ide_restart = true;
                            t("（重启 Antigravity 生效）", " (restart Antigravity to activate)").yellow().to_string()
                        } else {
                            any_cli_restart = true;
                            t("（新会话立即生效）", " (active in new sessions)").yellow().to_string()
                        }
                    } else {
                        String::new()
                    };
                    match o.status.as_str() {
                        "patched" => {
                            any_patched = true;
                            println!("{} {name}  {}（{brief}）{restart_tag}", "✓".green().bold(), t("已解锁", "Unlocked").green().bold());
                        }
                        "repatched" => {
                            any_patched = true;
                            println!("{} {name}  {}（{brief}）{restart_tag}", "✓".green().bold(), t("已更新档位", "Updated").green().bold());
                        }
                        "restored-to-stock" => {
                            println!("{} {name}  {}{restart_tag}", "✓".green().bold(), t("已还原为原版", "Restored to stock").green());
                        }
                        "up-to-date" | "no-change" => {
                            println!("{} {name}  {}{restart_tag}", "·".dimmed(), t("已是最新，无需改动", "Already up to date").dimmed());
                        }
                        "dry-run" => {
                            println!(
                                "{} {name}  {}（{brief}，{} 处 / {} B）",
                                "·".cyan().bold(),
                                t("预演通过", "Dry-run OK").cyan(),
                                o.hunk_count,
                                o.bytes_modified
                            );
                        }
                        "deferred-pending" => {
                            any_pending = true;
                            println!("{} {name}  {}", "!".yellow().bold(), t("被独占占用，已排队等待下次重打", "Exclusively locked — queued as pending").yellow());
                        }
                        other => println!("· {name}  {other}"),
                    }
                    if !o.skipped_rules.is_empty() {
                        println!(
                            "  {} {}",
                            t("跳过规则：", "skipped: ").yellow(),
                            o.skipped_rules.join(", ")
                        );
                    }
                }
                println!();
                if dry_run {
                    println!(
                        "{} {}",
                        t("预演未修改任何文件。正式执行：", "No files modified. Apply with:").dimmed(),
                        "agy-unlock apply".cyan()
                    );
                } else if any_pending {
                    println!(
                        "{} {}",
                        t("关闭占用进程后运行：", "Close the locking process and run:").bold(),
                        "agy-unlock apply".cyan()
                    );
                } else if any_patched {
                    let p_on = plugin::status().map(|s| s.installed && s.enabled_in_config).unwrap_or(false);
                    let s_on = shim::status(None).map(|s| s.installed).unwrap_or(false);
                    if is_zh() {
                        if any_ide_restart {
                            println!("{} 补丁已热写入磁盘，手动重启 Antigravity 即可生效。", "下一步：".bold());
                        } else if any_cli_restart {
                            println!("{} 新开的 agy 终端立即生效，已打开的会话重开后生效。", "下一步：".bold());
                        } else if has_ide {
                            println!("{} 打开 Antigravity 即可生效。", "下一步：".bold());
                        } else {
                            println!("{} 直接运行 agy 即可生效。", "下一步：".bold());
                        }
                        if has_ide && !p_on {
                            println!("更新后自动在后台热续补：{}", "agy-unlock plugin install".cyan());
                        }
                        if has_cli && !s_on {
                            println!("每次运行 agy 前 <1ms 自动续补：{}", "agy-unlock shim install".cyan());
                        }
                        println!("{}", "还原原版：agy-unlock restore  ·  查看汇编详情：加 -v".dimmed());
                    } else {
                        if any_ide_restart {
                            println!("{} Patch written on disk — restart Antigravity manually to activate.", "Next:".bold());
                        } else if any_cli_restart {
                            println!("{} New `agy` sessions pick up the patch immediately (reopen existing ones).", "Next:".bold());
                        } else if has_ide {
                            println!("{} Open Antigravity to use the new limits.", "Next:".bold());
                        } else {
                            println!("{} Run `agy` directly to use the new limits.", "Next:".bold());
                        }
                        if has_ide && !p_on {
                            println!("Auto hot-patch on Desktop updates: {}", "agy-unlock plugin install".cyan());
                        }
                        if has_cli && !s_on {
                            println!("<1ms auto-heal before every `agy` run: {}", "agy-unlock shim install".cyan());
                        }
                        println!("{}", "Restore original: agy-unlock restore  ·  Details: pass -v".dimmed());
                    }
                }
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
                        println!("  skipped: {}", o.skipped_rules.join(", ").yellow());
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
                        println!("  sign:    re-signed ad-hoc via codesign (full backup preserved)");
                    } else if matches!(o.status.as_str(), "patched" | "repatched") {
                        println!("  sign:    vendor signature cleared (`agy-unlock restore` restores bit-exact)");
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
            } else if !verbose {
                for o in &outcomes {
                    let name = i18n::friendly_target_name(&o.target_path);
                    let msg = match o.status.as_str() {
                        "already-stock" => t("本来就是原版", "Already stock"),
                        "dry-run" => t("校验通过（未改动文件）", "Verified (dry-run)"),
                        _ => t("已还原为原版（官方签名已恢复）", "Restored bit-exact (signature valid)"),
                    };
                    let restart = if o.restart_required {
                        t("（重启后生效）", " (restart to activate)").yellow().to_string()
                    } else {
                        String::new()
                    };
                    println!("{} {name}  {}{restart}", "✓".green().bold(), msg.green());
                }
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

        Commands::Plugin { action } => {
            let st = match action {
                PluginAction::Install {
                    auto: _,
                    prompt,
                    toast,
                    no_badge,
                    cdp: cdp_flag,
                    no_cdp,
                } => {
                    let mode = if prompt { GuardMode::Prompt } else { GuardMode::Auto };
                    let cdp_opt = if cdp_flag {
                        Some(true)
                    } else if no_cdp {
                        Some(false)
                    } else {
                        None
                    };
                    plugin::install(mode, toast.into(), !no_badge, cdp_opt)?
                }
                PluginAction::Uninstall => plugin::uninstall()?,
                PluginAction::Status => plugin::status()?,
            };
            let cdp_stat = cdp::shortcut_status();
            if json {
                print_json(&serde_json::json!({
                    "ok": true,
                    "plugin": st,
                    "cdp": cdp_stat,
                }))?;
            } else if st.installed && st.enabled_in_config {
                let m = if st.mode == GuardMode::Auto {
                    t("全自动", "auto")
                } else {
                    t("应用内提醒", "in-app prompt")
                };
                let tp = match st.toast_policy {
                    ToastPolicy::OnChange => t("首次/变更时轻提示", "on-change"),
                    ToastPolicy::Always => t("每次启动轻提示", "always"),
                    ToastPolicy::Off => t("关闭轻提示", "off"),
                };
                let badge = if st.footer_badge {
                    t("开", "on")
                } else {
                    t("关", "off")
                };
                let cdp_lbl = if let Some(p) = cdp_stat.active_port {
                    format!("{} (127.0.0.1:{p})", t("已连接", "connected"))
                } else {
                    t("仅侧栏模式", "panel only").to_string()
                };
                if is_zh() {
                    println!(
                        "{} 应用内侧栏插件已开启（模式：{m} · 轻提示：{tp} · 底栏文字：{badge}）",
                        "✓".green().bold()
                    );
                    println!("  全部 UI 原生嵌入 Antigravity 右侧辅助栏，更新时在后台静默热补丁并提醒重启（不强关应用、零系统弹窗）。");
                    if let Some(ref sc) = st.cdp_shortcuts_updated {
                        println!(
                            "  {} 已为快捷方式配置本机 CDP（{sc}，仅 127.0.0.1 随机端口；撤回：agy-unlock cdp disable）。",
                            "·".dimmed()
                        );
                    } else if st.preserve_cdp {
                        println!(
                            "  {}",
                            "已启用本机 127.0.0.1 CDP 保留（兼容 agy-capsule；撤回：agy-unlock cdp disable）。".dimmed()
                        );
                    }
                    println!("  CDP 浮层状态：{cdp_lbl}");
                    println!("  {}", "卸载插件：agy-unlock plugin uninstall".dimmed());
                } else {
                    println!(
                        "{} In-app side panel plugin enabled (mode: {m} · toast: {tp} · footer: {badge}).",
                        "✓".green().bold()
                    );
                    println!("  Renders inside Antigravity's right pane and silently hot-patches updates on disk (never force-closes your app).");
                    if let Some(ref sc) = st.cdp_shortcuts_updated {
                        println!(
                            "  {} Configured loopback 127.0.0.1 CDP on shortcuts ({sc}; revert: `agy-unlock cdp disable`).",
                            "·".dimmed()
                        );
                    } else if st.preserve_cdp {
                        println!(
                            "  {}",
                            "Loopback 127.0.0.1 CDP enabled (revert: `agy-unlock cdp disable`).".dimmed()
                        );
                    }
                    println!("  CDP overlay: {cdp_lbl}");
                    println!("  {}", "Remove: agy-unlock plugin uninstall".dimmed());
                }
                if verbose {
                    println!("  dir: {}", st.plugin_dir);
                }
            } else {
                println!(
                    "{} {}",
                    "·".dimmed(),
                    t(
                        "应用内侧栏插件未安装（开启：agy-unlock plugin install）",
                        "In-app side panel plugin not installed (enable: agy-unlock plugin install)"
                    )
                );
            }
        }

        Commands::Cdp { action } => match action {
            CdpAction::Enable => {
                let updated = cdp::configure_shortcuts(true)?;
                let mut st = journal::load_state()?;
                st.preserve_cdp = true;
                journal::save_state(&st)?;
                if json {
                    print_json(&serde_json::json!({
                        "ok": true,
                        "enabled": true,
                        "shortcuts": updated,
                    }))?;
                } else if is_zh() {
                    println!("{} 已为 Antigravity 快捷方式开启本机 CDP（更新 {updated} 个快捷方式）。", "✓".green().bold());
                    println!("  仅监听 127.0.0.1 随机端口，手动重启 Antigravity 后启用窗口内轻提示与底栏状态文字。");
                    println!("  {}", "随时关闭：agy-unlock cdp disable".dimmed());
                } else {
                    println!("{} Loopback CDP enabled on Antigravity shortcuts ({updated} updated).", "✓".green().bold());
                    println!("  Bound strictly to 127.0.0.1 ephemeral port. Restart Antigravity manually to activate overlays.");
                    println!("  {}", "Revert: agy-unlock cdp disable".dimmed());
                }
            }
            CdpAction::Disable => {
                let updated = cdp::configure_shortcuts(false)?;
                cdp::cleanup_overlay();
                let mut st = journal::load_state()?;
                st.preserve_cdp = false;
                journal::save_state(&st)?;
                if json {
                    print_json(&serde_json::json!({
                        "ok": true,
                        "enabled": false,
                        "shortcuts": updated,
                    }))?;
                } else if is_zh() {
                    println!("{} 已移除快捷方式 CDP 启动参数（更新 {updated} 个快捷方式），原生右侧面板仍可正常使用。", "✓".green().bold());
                } else {
                    println!("{} Removed CDP flags from shortcuts ({updated} updated). Native side panel remains active.", "✓".green().bold());
                }
            }
            CdpAction::Status => {
                let cst = cdp::shortcut_status();
                if json {
                    print_json(&serde_json::json!({ "ok": true, "cdp": cst }))?;
                } else if let Some(p) = cst.active_port {
                    println!(
                        "{} {}",
                        "✓".green().bold(),
                        if is_zh() {
                            format!("CDP 已连接（127.0.0.1:{p}）— 窗口内轻提示与底栏胶囊可用")
                        } else {
                            format!("CDP connected (127.0.0.1:{p}) — in-app toast & footer pill ready")
                        }
                    );
                } else {
                    println!(
                        "{} {}",
                        "·".dimmed(),
                        t(
                            "仅侧栏模式（未检测到 DevToolsActivePort；原生右侧面板仍可用，运行 agy-unlock cdp enable 可选开启浮层）",
                            "Panel-only mode (no DevToolsActivePort; native panel works, run `agy-unlock cdp enable` for overlays)"
                        )
                    );
                }
            }
        },

        Commands::Shim { action } => {
            let st = match action {
                ShimAction::Install { profile } => shim::install(profile.as_deref())?,
                ShimAction::Uninstall { profile } => shim::uninstall(profile.as_deref())?,
                ShimAction::Status { profile } => shim::status(profile.as_deref())?,
            };
            if json {
                print_json(&serde_json::json!({ "ok": true, "shim": st }))?;
            } else if st.installed {
                if is_zh() {
                    println!("{} agy CLI 自动续补已开启（重开终端后生效）", "✓".green().bold());
                    println!("  以后每次运行 agy 前会做 <1ms 检测，发现更新自动先补再跑。");
                    println!("  {}", "卸载：agy-unlock shim uninstall".dimmed());
                } else {
                    println!("{} agy CLI shim installed (open a new terminal).", "✓".green().bold());
                    println!("  Checks for updates in <1ms before launching agy.");
                    println!("  {}", "Remove: agy-unlock shim uninstall".dimmed());
                }
                if verbose {
                    for p in &st.profiles {
                        println!("  profile: {p}");
                    }
                }
            } else {
                println!(
                    "{} {}",
                    "·".dimmed(),
                    t(
                        "agy CLI 自动续补未安装（开启：agy-unlock shim install）",
                        "agy CLI shim not installed (enable: agy-unlock shim install)"
                    )
                );
            }
        }

        Commands::Sidecar { preview_port } => {
            sidecar::run_sidecar(preview_port)?;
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
                    println!("{}", t("未发现可监听的目标。", "No targets found to watch."));
                } else {
                    for ev in &events {
                        let name = i18n::friendly_target_name(&ev.target_path);
                        println!("[{}] {name} — {}", ev.action, ev.detail);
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
            } else if st.installed {
                println!(
                    "{} {} ({}) — {}",
                    "✓".green().bold(),
                    st.name,
                    st.backend,
                    st.detail
                );
                println!(
                    "  {}",
                    t(
                        "提示：桌面端更推荐用 `agy-unlock plugin install` 直接捕获「更新并重启」。",
                        "Tip: for Desktop Update & Restart, `agy-unlock plugin install` is preferred."
                    )
                    .dimmed()
                );
            } else {
                println!("· {} ({}) — {}", st.name, st.backend, st.detail);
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
                        println!("{} {}", "✓".green().bold(), path.display());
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
                        "{} `{}` {} ({} rules)",
                        "✓".green().bold(),
                        path.display(),
                        t("规则校验通过", "is valid"),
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
    plugin: plugin::PluginStatus,
    shim: shim::ShimStatus,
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
    let pstat = plugin::status()?;
    let sstat = shim::status(None)?;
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
        issues.push("macOS `codesign` tool not found in PATH".into());
    }

    let targets_res = discovery::resolve_targets(explicit, only);
    let mut statuses = Vec::new();
    match targets_res {
        Ok(list) => {
            for t in list {
                match engine::inspect_status(&t.path, &t.label, t.kind.as_str(), t.version_hint) {
                    Ok(ts) => {
                        if ts.state == PatchState::UpdatedNeedsRepatch {
                            issues.push(format!("{} updated — run `agy-unlock apply`", ts.label));
                        }
                        if ts.restart_required {
                            issues.push(format!("{} patched on disk — restart app to activate", ts.label));
                        }
                        if !ts.blocking_processes.is_empty() {
                            issues.push(format!(
                                "{} currently running ({} process)",
                                ts.label,
                                ts.blocking_processes.len()
                            ));
                        }
                        if let Some(ref p) = ts.pending {
                            issues.push(format!("{} pending: {}", ts.label, p.reason));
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
        plugin: pstat,
        shim: sstat,
        service: svc,
        targets: statuses,
        issues,
    };

    if json {
        print_json(&report)?;
    } else {
        println!(
            "{} v{} ({}/{})",
            "agy-unlock".bold().cyan(),
            report.version,
            report.os,
            report.arch
        );
        println!(
            "  {} {}  ·  {} {}  ·  {} {}",
            t("重启插件:", "plugin:"),
            if report.plugin.installed && report.plugin.enabled_in_config {
                t("已开启", "on").green()
            } else {
                t("未开启", "off").dimmed()
            },
            t("CLI 续补:", "shim:"),
            if report.shim.installed {
                t("已开启", "on").green()
            } else {
                t("未开启", "off").dimmed()
            },
            t("定时任务:", "service:"),
            if report.service.installed {
                t("已开启", "on").green()
            } else {
                t("未开启", "off").dimmed()
            }
        );
        println!(
            "  {} {}  ·  {} {}",
            t("发现目标:", "targets:"),
            report.targets.len(),
            t("待补队列:", "pending:"),
            report.pending_count
        );
        if report.issues.is_empty() {
            println!("\n{} {}", "✓".green().bold(), t("一切正常。", "All checks clean."));
        } else {
            println!("\n{}", t("待处理项：", "Findings:").yellow().bold());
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
