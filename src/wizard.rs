use crate::discovery;
use crate::engine::{self, ApplyOptions, PatchState};
use crate::error::Result;
use crate::i18n::{self, is_zh, t};
use crate::journal;
use crate::plugin::{self, GuardMode};
use crate::relaunch::{self, RelaunchOptions};
use crate::rules::{self, PatchProfile, Preset};
use crate::shim;
use colored::Colorize;
use std::io::{self, Write};
use std::path::PathBuf;

/// Clean, guided zero-argument interactive menu for everyday users.
pub fn run_wizard() -> Result<()> {
    loop {
        println!(
            "\n{} {}",
            "agy-unlock".bold().cyan(),
            format!("v{}", env!("CARGO_PKG_VERSION")).dimmed()
        );
        print_summary();

        if is_zh() {
            println!("请选择操作：");
            println!("  {} 一键解锁 / 切换档位 {}", "[1]".cyan().bold(), "（推荐）".dimmed());
            println!("  {} 关闭 Antigravity、补丁并自动重开", "[2]".cyan());
            println!("  {} 开启「更新重启自动检测」插件 + CLI 自动续补", "[3]".cyan());
            println!("  {} 还原为官方原版", "[4]".cyan());
            println!("  {} 关闭自动检测插件 / CLI 续补", "[5]".cyan());
            println!("  {} 退出", "[0]".dimmed());
        } else {
            println!("Choose an action:");
            println!("  {} Unlock / switch preset {}", "[1]".cyan().bold(), "(recommended)".dimmed());
            println!("  {} Close Antigravity, patch, and reopen", "[2]".cyan());
            println!("  {} Enable Update & Restart plugin + CLI auto-heal", "[3]".cyan());
            println!("  {} Restore original signed binary", "[4]".cyan());
            println!("  {} Disable plugin / CLI auto-heal", "[5]".cyan());
            println!("  {} Exit", "[0]".dimmed());
        }

        let ans = prompt(t("\n输入编号 [默认 1]: ", "\nChoice [1]: "))?;
        match ans.as_str() {
            "" | "1" => do_unlock(false)?,
            "2" => do_unlock(true)?,
            "3" => do_enable_auto_heal()?,
            "4" => do_restore()?,
            "5" => do_disable_auto_heal()?,
            "0" | "q" | "quit" | "exit" => break,
            _ => println!("{}", t("请输入 0–5。", "Please enter 0–5.").yellow()),
        }
    }
    Ok(())
}

fn print_summary() {
    let targets = discovery::discover_all();
    if targets.is_empty() {
        println!(
            "  {} {}",
            "!".yellow().bold(),
            t(
                "未自动找到 Antigravity 或 agy（可用 --target 手动指定路径）",
                "No Antigravity Desktop or agy CLI detected (use --target <path>)."
            )
        );
    } else {
        for item in &targets {
            let name = i18n::friendly_target_name(&item.path.to_string_lossy());
            let ver = item
                .version_hint
                .as_deref()
                .map(|v| format!(" v{v}"))
                .unwrap_or_default();
            match engine::inspect_status(&item.path, &item.label, item.kind.as_str(), item.version_hint.clone()) {
                Ok(st) => {
                    let (icon, badge, detail) = match st.state {
                        PatchState::Patched => (
                            "✓".green().bold(),
                            t("已解锁", "Unlocked").green().bold(),
                            st.active_profile
                                .as_ref()
                                .map(i18n::fmt_profile_brief)
                                .unwrap_or_default(),
                        ),
                        PatchState::PatchedPartial => (
                            "!".yellow().bold(),
                            t("部分解锁", "Partial").yellow().bold(),
                            st.active_profile
                                .as_ref()
                                .map(i18n::fmt_profile_brief)
                                .unwrap_or_default(),
                        ),
                        PatchState::UpdatedNeedsRepatch => (
                            "↻".yellow().bold(),
                            t("已更新，需重打", "Updated — needs repatch").yellow().bold(),
                            String::new(),
                        ),
                        PatchState::Stock => (
                            "·".dimmed(),
                            t("原版未解锁", "Stock").dimmed(),
                            t("256K / 24 KB / 20K", "256K / 24 KB / 20K").to_string(),
                        ),
                        PatchState::ModifiedExternally => (
                            "!".red().bold(),
                            t("已被外部修改", "Modified").red().bold(),
                            String::new(),
                        ),
                    };
                    let lock = if st.blocking_processes.is_empty() {
                        String::new()
                    } else {
                        t(" [运行中]", " [running]").yellow().to_string()
                    };
                    if detail.is_empty() {
                        println!("  {icon} {name}{ver}  {badge}{lock}");
                    } else {
                        println!("  {icon} {name}{ver}  {badge}  {}{lock}", detail.dimmed());
                    }
                }
                Err(_) => println!("  {} {name}{ver}  {}", "!".red(), t("读取失败", "Unreadable").red()),
            }
        }
    }

    let p_on = plugin::status().map(|s| s.installed && s.enabled_in_config).unwrap_or(false);
    let s_on = shim::status(None).map(|s| s.installed).unwrap_or(false);
    if is_zh() {
        println!(
            "  {} 重启自检插件：{}  ·  CLI 自动续补：{}\n",
            "·".dimmed(),
            if p_on { "已开启".green() } else { "未开启".dimmed() },
            if s_on { "已开启".green() } else { "未开启".dimmed() }
        );
    } else {
        println!(
            "  {} Restart plugin: {}  ·  CLI shim: {}\n",
            "·".dimmed(),
            if p_on { "enabled".green() } else { "off".dimmed() },
            if s_on { "enabled".green() } else { "off".dimmed() }
        );
    }
}

fn pick_profile() -> Result<Option<PatchProfile>> {
    if is_zh() {
        println!("\n选择档位：");
        println!("  [1] extended（推荐） — 上下文 734K · 单规则 1 MiB · 规则预算 128K");
        println!("  [2] balanced         — 上下文 512K · 单规则 256 KiB · 规则预算 64K");
        println!("  [3] max              — 上下文 820K · 单规则 2 MiB · 规则预算 192K");
        println!("  [4] 自定义数值");
    } else {
        println!("\nChoose preset:");
        println!("  [1] extended (recommended) — 734K context · 1 MiB rule · 128K budget");
        println!("  [2] balanced               — 512K context · 256 KiB rule · 64K budget");
        println!("  [3] max                    — 820K context · 2 MiB rule · 192K budget");
        println!("  [4] Custom values");
    }
    let ans = prompt(t("档位 [默认 1]: ", "Preset [1]: "))?;
    let p = match ans.as_str() {
        "" | "1" => Preset::Extended.to_profile(),
        "2" => Preset::Balanced.to_profile(),
        "3" => Preset::Max.to_profile(),
        "4" => {
            let ctx = prompt_opt_u64(t("上下文上限 tokens [734000, off跳过]: ", "Context limit [734000, off]: "), Some(734_000))?;
            let rf = prompt_opt_u64(t("单规则文件字节 [1048576, off跳过]: ", "Rule file bytes [1048576, off]: "), Some(1_048_576))?;
            let rb = prompt_opt_u64(t("规则总预算 tokens [131072, off跳过]: ", "Rules budget [131072, off]: "), Some(131_072))?;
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
            println!("{}", t("已取消。", "Canceled.").dimmed());
            return Ok(None);
        }
    };
    if let Err(e) = p.validate() {
        println!("{} {e}", t("数值超出安全范围：", "Invalid value: ").red());
        return Ok(None);
    }
    Ok(Some(p))
}

fn do_unlock(force_relaunch: bool) -> Result<()> {
    let Some(profile) = pick_profile()? else {
        return Ok(());
    };
    let mut st = journal::load_state()?;
    st.saved_profile = Some(profile.clone());
    journal::save_state(&st)?;

    if force_relaunch {
        println!(
            "\n{}",
            t(
                "正在关闭 Antigravity、写入补丁并重新打开...",
                "Closing Antigravity, applying patch, and reopening..."
            )
            .cyan()
        );
        let out = relaunch::run_relaunch(&RelaunchOptions {
            profile: Some(profile.clone()),
            rules_override: None,
            allow_partial: false,
            full_backup: false,
            wait_ms: 400,
            enable_cdp: false,
            extra_args: vec![],
            worker: false,
            no_start: false,
            quiet: false,
            force: false,
            restore: false,
        })?;
        if out.mode == "detached" {
            println!(
                "{} {}",
                "✓".green().bold(),
                t(
                    "已交由后台执行，Antigravity 将在 3 秒内自动重启生效。",
                    "Detached worker started; Antigravity will restart in ~3s."
                )
            );
        } else {
            println!(
                "{} {}",
                "✓".green().bold(),
                if is_zh() {
                    format!("完成（{}），已重新打开 Antigravity。", i18n::fmt_profile_brief(&profile))
                } else {
                    format!("Done ({}), Antigravity reopened.", i18n::fmt_profile_brief(&profile))
                }
            );
        }
        return Ok(());
    }

    let targets: Vec<PathBuf> = discovery::discover_all().into_iter().map(|d| d.path).collect();
    if targets.is_empty() {
        let p = prompt(t("请输入可执行文件路径：", "Enter binary path: "))?;
        if p.is_empty() {
            return Ok(());
        }
        apply_list(&[PathBuf::from(p.trim_matches('"'))], &profile)?;
    } else {
        apply_list(&targets, &profile)?;
    }

    // Gentle one-time prompt if plugin isn't installed yet.
    let p_on = plugin::status().map(|s| s.installed && s.enabled_in_config).unwrap_or(false);
    if !p_on {
        let ans = prompt(t(
            "\n要顺便开启「更新重启自动检测」插件吗？（省得下次更新后失效）[Y/n]: ",
            "\nEnable the Update & Restart guard plugin now? [Y/n]: ",
        ))?;
        if ans.is_empty() || ans.eq_ignore_ascii_case("y") || ans.eq_ignore_ascii_case("yes") {
            do_enable_auto_heal()?;
        }
    }
    Ok(())
}

fn apply_list(paths: &[PathBuf], profile: &PatchProfile) -> Result<()> {
    let specs = rules::load_rules(None)?;
    let brief = i18n::fmt_profile_brief(profile);
    let mut hit_locked = false;

    println!();
    for p in paths {
        let name = i18n::friendly_target_name(&p.to_string_lossy());
        match engine::apply_patch(p, profile, &specs, &ApplyOptions::default()) {
            Ok(out) => match out.status.as_str() {
                "up-to-date" => println!("  {} {name}  {}", "·".dimmed(), t("已是最新档位，无需改动", "Already up to date").dimmed()),
                "restored-to-stock" => println!("  {} {name}  {}", "✓".green().bold(), t("已还原为原版", "Restored to stock").green()),
                _ => println!("  {} {name}  {}（{brief}）", "✓".green().bold(), t("已解锁", "Unlocked").green().bold()),
            },
            Err(crate::error::UnlockError::FileLocked(_)) => {
                hit_locked = true;
                println!("  {} {name}  {}", "!".yellow().bold(), t("正在运行，暂时无法直接修改", "Currently running (locked)").yellow());
            }
            Err(e) => println!("  {} {name}  {}: {e}", "✗".red().bold(), t("失败", "Failed").red()),
        }
    }

    if hit_locked {
        let go = prompt(t(
            "\n是否立即自动关闭 Antigravity、补丁并重新打开？[Y/n]: ",
            "\nClose Antigravity, apply patch, and reopen now? [Y/n]: ",
        ))?;
        if go.is_empty() || go.eq_ignore_ascii_case("y") || go.eq_ignore_ascii_case("yes") {
            let out = relaunch::run_relaunch(&RelaunchOptions {
                profile: Some(profile.clone()),
                rules_override: None,
                allow_partial: false,
                full_backup: false,
                wait_ms: 400,
                enable_cdp: false,
                extra_args: vec![],
                worker: false,
                no_start: false,
                quiet: false,
                force: false,
                restore: false,
            })?;
            println!(
                "  {} {}",
                "✓".green().bold(),
                if out.mode == "detached" {
                    t("已交由后台执行，Antigravity 将在 3 秒内自动重启。", "Restarting Antigravity in ~3s...")
                } else {
                    t("已完成并重新打开 Antigravity。", "Patched and reopened Antigravity.")
                }
            );
        }
    } else {
        println!(
            "\n{}",
            t(
                "下一步：重新打开 Antigravity 即可生效。",
                "Next: reopen Antigravity for changes to take effect."
            )
            .dimmed()
        );
    }
    Ok(())
}

fn do_enable_auto_heal() -> Result<()> {
    if is_zh() {
        println!("\n更新重启后的触发方式（全部在 Antigravity 窗口内展示，零系统弹窗）：");
        println!("  [1] 窗口内提醒（推荐） — 右侧面板 / 浮层提示「续补并重启」");
        println!("  [2] 全自动             — 每次更新重启后自动补完重开（同版本最多 1 次）");
    } else {
        println!("\nMode when Antigravity restarts after an update (in-app only, zero OS popups):");
        println!("  [1] In-app prompt (recommended) — side panel / bar with 1-click Patch & Restart");
        println!("  [2] Automatic                   — repatch & reopen once per new build");
    }
    let ans = prompt(t("模式 [默认 1]: ", "Mode [1]: "))?;
    let mode = if ans == "2" {
        GuardMode::Auto
    } else {
        GuardMode::Prompt
    };
    if is_zh() {
        println!("\n窗口内轻提示策略（开启 CDP 时在右下角自动淡出，不抢焦点）：");
        println!("  [1] 仅新解锁/更新后首次提示（推荐，不刷屏）");
        println!("  [2] 每次启动都轻提示");
        println!("  [3] 关闭轻提示");
    } else {
        println!("\nIn-app toast policy (when local CDP is enabled; auto-dismisses softly):");
        println!("  [1] On change only (recommended, no daily spam)");
        println!("  [2] Every launch");
        println!("  [3] Off");
    }
    let n_ans = prompt(t("轻提示 [默认 1]: ", "Toast [1]: "))?;
    let toast_policy = match n_ans.as_str() {
        "2" => plugin::ToastPolicy::Always,
        "3" => plugin::ToastPolicy::Off,
        _ => plugin::ToastPolicy::OnChange,
    };
    let ps = plugin::install(mode, toast_policy, true, None)?;
    println!(
        "\n  {} {}（{}）",
        "✓".green().bold(),
        t("Antigravity 应用内侧栏插件已开启", "In-app Antigravity side panel plugin installed").green(),
        if ps.mode == GuardMode::Auto {
            t("全自动", "auto")
        } else {
            t("应用内提醒", "in-app prompt")
        }
    );
    if ps.preserve_cdp {
        println!(
            "  {} {}",
            "·".dimmed(),
            t(
                "已自动保留 --remote-debugging-port=0（支持窗口内轻提示与底栏胶囊，兼容 agy-capsule）",
                "Auto-preserving --remote-debugging-port=0 (in-app toast & footer pill active)"
            )
            .dimmed()
        );
    } else {
        println!(
            "  {} {}",
            "·".dimmed(),
            t(
                "右侧原生面板开箱即用；如需底栏 734K 胶囊与右下角轻提示，运行 agy-unlock cdp enable",
                "Native side panel works immediately; run `agy-unlock cdp enable` for toast & footer pill"
            )
            .dimmed()
        );
    }

    if let Ok(ss) = shim::install(None) {
        if ss.installed {
            println!(
                "  {} {}",
                "✓".green().bold(),
                t(
                    "agy CLI 自动续补已开启（重开终端后生效）",
                    "agy CLI auto-heal shim installed (open a new terminal)"
                )
                .green()
            );
        }
    }
    Ok(())
}

fn do_disable_auto_heal() -> Result<()> {
    let _ = plugin::uninstall()?;
    let _ = shim::uninstall(None)?;
    println!(
        "\n  {} {}",
        "✓".green().bold(),
        t(
            "已关闭并清理重启自检插件与 CLI 自动续补。",
            "Removed startup plugin and CLI shim."
        )
    );
    Ok(())
}

fn do_restore() -> Result<()> {
    let targets = discovery::discover_all();
    println!();
    for d in targets {
        let name = i18n::friendly_target_name(&d.path.to_string_lossy());
        match engine::restore_binary(&d.path, false, false, false) {
            Ok(out) => {
                let msg = if out.status == "already-stock" {
                    t("本来就是原版", "Already stock")
                } else {
                    t("已还原为原版（签名已恢复）", "Restored to original (signature valid)")
                };
                println!("  {} {name}  {}", "✓".green().bold(), msg.green());
            }
            Err(crate::error::UnlockError::FileLocked(_)) => {
                println!(
                    "  {} {name}  {}",
                    "!".yellow().bold(),
                    t(
                        "正在运行，请先退出 Antigravity 后执行 agy-unlock restore",
                        "Running — close Antigravity first, then run `agy-unlock restore`"
                    )
                    .yellow()
                );
            }
            Err(e) => println!("  {} {name}  {}", "·".dimmed(), e.to_string().dimmed()),
        }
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
