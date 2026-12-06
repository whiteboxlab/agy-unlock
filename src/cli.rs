use crate::discovery::TargetKind;
use crate::i18n::Lang;
use crate::plugin::ToastPolicy;
use crate::rules::{PatchProfile, Preset};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "agy-unlock",
    version,
    about = "Simple context & rules budget tuner for Antigravity Desktop and agy CLI",
    long_about = "Context auto-compaction & rules budget tuner for Antigravity Desktop and agy CLI.\n\
                  Run `agy-unlock` with no arguments for the interactive guided menu.\n\
                  Add `-v` / `--verbose` for disassembly diffs, offsets, and SHA-256 details."
)]
pub struct Cli {
    /// Show detailed disassembly diffs, offsets, and SHA-256 hashes
    #[arg(long, short = 'v', global = true)]
    pub verbose: bool,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,

    /// Override display language (`zh` or `en`; auto-detected by default)
    #[arg(long, value_enum, global = true)]
    pub lang: Option<LangArg>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LangArg {
    Zh,
    En,
}

impl From<LangArg> for Lang {
    fn from(v: LangArg) -> Self {
        match v {
            LangArg::Zh => Lang::Zh,
            LangArg::En => Lang::En,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OnlyFilter {
    Ide,
    Cli,
}

impl From<OnlyFilter> for TargetKind {
    fn from(v: OnlyFilter) -> Self {
        match v {
            OnlyFilter::Ide => TargetKind::Ide,
            OnlyFilter::Cli => TargetKind::Cli,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PresetArg {
    Balanced,
    Extended,
    Max,
}

impl From<PresetArg> for Preset {
    fn from(v: PresetArg) -> Self {
        match v {
            PresetArg::Balanced => Preset::Balanced,
            PresetArg::Extended => Preset::Extended,
            PresetArg::Max => Preset::Max,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct TargetArgs {
    /// Explicit binary path (repeatable; skips auto-discovery when provided)
    #[arg(long = "target", short = 't')]
    pub targets: Vec<PathBuf>,

    /// Only touch Desktop (`ide`) or CLI (`cli`)
    #[arg(long, value_enum)]
    pub only: Option<OnlyFilter>,
}

#[derive(Debug, Clone, Args)]
pub struct ProfileArgs {
    /// Preset: `balanced` (512K/256KiB/64K), `extended` (734K/1MiB/128K), `max` (820K/2MiB/192K)
    #[arg(long, value_enum, default_value_t = PresetArg::Extended)]
    pub preset: PresetArg,

    /// Custom context auto-compaction ceiling (tokens, 64000..=1000000)
    #[arg(long)]
    pub context_limit: Option<u64>,

    /// Leave context auto-compaction threshold untouched
    #[arg(long)]
    pub no_context: bool,

    /// Keep remote checkpoint-variant experiment overrides active
    #[arg(long)]
    pub keep_remote_checkpoint_override: bool,

    /// Custom single rule file cap (bytes, 24000..=16777216)
    #[arg(long)]
    pub rule_file_bytes: Option<u64>,

    /// Leave single rule file cap untouched
    #[arg(long)]
    pub no_rule_file: bool,

    /// Custom aggregate rules token budget (tokens, 20000..=512000)
    #[arg(long)]
    pub rules_budget: Option<u64>,

    /// Leave aggregate rules token budget untouched
    #[arg(long)]
    pub no_rules_budget: bool,

    /// Keep remote rules/customizations budget overrides active (patch fallback only)
    #[arg(long)]
    pub keep_remote_budget_override: bool,

    /// Optional: custom workflow markdown cap (bytes, 24000..=16777216)
    #[arg(long)]
    pub workflow_file_bytes: Option<u64>,

    /// Optional: custom skills/workflows/MCP customizations token budget (tokens)
    #[arg(long)]
    pub customizations_budget: Option<u64>,
}

impl ProfileArgs {
    pub fn into_profile(self) -> PatchProfile {
        let mut p = Preset::from(self.preset).to_profile();
        let mut customized = false;

        if self.no_context {
            p.context_limit = None;
            customized = true;
        } else if let Some(v) = self.context_limit {
            p.context_limit = Some(v);
            customized = true;
        }
        if self.keep_remote_checkpoint_override {
            p.skip_remote_checkpoint_override = false;
            customized = true;
        }
        if self.no_rule_file {
            p.rule_file_bytes = None;
            customized = true;
        } else if let Some(v) = self.rule_file_bytes {
            p.rule_file_bytes = Some(v);
            customized = true;
        }
        if self.no_rules_budget {
            p.rules_budget = None;
            customized = true;
        } else if let Some(v) = self.rules_budget {
            p.rules_budget = Some(v);
            customized = true;
        }
        if self.keep_remote_budget_override {
            p.skip_remote_budget_override = false;
            customized = true;
        }
        if let Some(v) = self.workflow_file_bytes {
            p.workflow_file_bytes = Some(v);
            customized = true;
        }
        if let Some(v) = self.customizations_budget {
            p.customizations_budget = Some(v);
            customized = true;
        }
        if customized {
            p.preset_name = None;
        }
        p
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Show patch status for Antigravity Desktop, agy CLI, and auto-heal plugin
    Status {
        #[command(flatten)]
        target: TargetArgs,
    },

    /// Unlock / switch preset (add `-v` for full disassembly diff)
    Apply {
        #[command(flatten)]
        target: TargetArgs,

        #[command(flatten)]
        profile: ProfileArgs,

        /// Preview without writing any file
        #[arg(long)]
        dry_run: bool,

        /// Apply matched rules even if some rule drifted on a new build
        #[arg(long)]
        allow_partial: bool,

        /// Also save a full `.bak` copy alongside the KB-sized undo journal
        #[arg(long)]
        full_backup: bool,

        /// Queue as pending instead of failing when locked
        #[arg(long)]
        defer: bool,

        /// Stop non-ancestor locking processes before writing
        #[arg(long)]
        kill: bool,

        /// External TOML rule override pack
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Do not save this profile as default for auto-heal
        #[arg(long)]
        no_save_profile: bool,

        /// Recompute and re-apply even if journal already reports up-to-date
        #[arg(long)]
        force: bool,
    },

    /// Close Antigravity, apply patch, and reopen it automatically (~3s)
    Relaunch {
        /// Optional preset override (defaults to your saved profile)
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,

        /// External TOML rule override pack
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Allow partial patching if a rule drifted
        #[arg(long)]
        allow_partial: bool,

        /// Also save full `.bak` copies
        #[arg(long)]
        full_backup: bool,

        /// Delay before stopping Antigravity (ms)
        #[arg(long, default_value_t = 0)]
        wait_ms: u64,

        /// Pass `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1` on reopen
        #[arg(long)]
        cdp: bool,

        /// Extra argument forwarded when reopening Antigravity (repeatable)
        #[arg(long = "app-arg")]
        app_args: Vec<String>,

        /// Force re-applying even when journal matches
        #[arg(long)]
        force: bool,

        /// Restore original vendor-signed binaries instead of applying patches
        #[arg(long)]
        restore: bool,

        /// Patch and close without reopening Antigravity
        #[arg(long)]
        no_start: bool,

        /// Suppress routine output
        #[arg(long)]
        quiet: bool,

        /// Internal detached worker flag
        #[arg(long, hide = true)]
        worker: bool,
    },

    /// Restore original vendor-signed binary (bit-exact)
    Restore {
        #[command(flatten)]
        target: TargetArgs,

        /// Verify undo journal without writing files
        #[arg(long)]
        dry_run: bool,

        /// Force restoring from full `.bak` copy instead of undo journal
        #[arg(long)]
        use_full_backup: bool,

        /// Stop non-ancestor locking processes before restoring
        #[arg(long)]
        kill: bool,
    },

    /// Install/remove native in-app Antigravity sidecar panel + Update & Restart guard
    Plugin {
        #[command(subcommand)]
        action: PluginAction,
    },

    /// Configure optional local CDP port on Antigravity shortcuts for in-app toast & footer pill
    Cdp {
        #[command(subcommand)]
        action: CdpAction,
    },

    /// Install/remove lightweight `agy` shell shim (<1ms update check before CLI runs)
    Shim {
        #[command(subcommand)]
        action: ShimAction,
    },

    /// Run native Antigravity sidecar UI server (use `--preview-port` for browser preview)
    #[command(hide = true)]
    Sidecar {
        /// Standalone local HTTP preview port (bypasses host auth token; read-only actions)
        #[arg(long)]
        preview_port: Option<u16>,
    },

    /// Deep read-only binary inspection, constant probe, and annotated disassembly
    Inspect {
        #[command(flatten)]
        target: TargetArgs,

        #[command(flatten)]
        profile: ProfileArgs,

        #[arg(long)]
        rules: Option<PathBuf>,

        #[arg(long, default_value_t = 40)]
        probe_limit: usize,

        #[arg(long)]
        disasm: Option<String>,

        #[arg(long, default_value_t = 120)]
        disasm_lines: usize,
    },

    /// Watch binaries for updates and re-apply when idle (never force-kills)
    Watch {
        #[command(flatten)]
        target: TargetArgs,

        #[arg(long, value_enum)]
        preset: Option<PresetArg>,

        #[arg(long)]
        rules: Option<PathBuf>,

        #[arg(long, default_value_t = 30)]
        interval: u64,

        #[arg(long, default_value_t = 1500)]
        settle_ms: u64,

        #[arg(long)]
        once: bool,

        #[arg(long)]
        allow_partial: bool,

        #[arg(long)]
        full_backup: bool,

        #[arg(long)]
        include_stock: bool,

        #[arg(long)]
        quiet: bool,
    },

    /// Manage optional OS scheduled task (Task Scheduler / launchd / systemd --user)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },

    /// Export or validate external TOML rule override packs
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },

    /// Check environment health, binaries, locks, plugin, and shim status
    Doctor {
        #[command(flatten)]
        target: TargetArgs,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ToastArg {
    OnChange,
    Always,
    Off,
}

impl From<ToastArg> for ToastPolicy {
    fn from(v: ToastArg) -> Self {
        match v {
            ToastArg::OnChange => ToastPolicy::OnChange,
            ToastArg::Always => ToastPolicy::Always,
            ToastArg::Off => ToastPolicy::Off,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum PluginAction {
    /// Install native in-app side panel plugin (zero OS popups; survives updates)
    Install {
        /// Automatically restart and re-patch once per new build (default)
        #[arg(long, conflicts_with = "prompt")]
        auto: bool,

        /// Only show an in-app update reminder instead of automatically restarting
        #[arg(long, conflicts_with = "auto")]
        prompt: bool,

        /// Optional in-app CDP toast policy (`on-change` [default], `always`, `off`)
        #[arg(long, value_enum, default_value_t = ToastArg::OnChange)]
        toast: ToastArg,

        /// Hide the optional compact `734K` badge inside the Antigravity composer footer
        #[arg(long)]
        no_badge: bool,

        /// Enable `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1` on shortcuts (default)
        #[arg(long, conflicts_with = "no_cdp")]
        cdp: bool,

        /// Skip configuring loopback CDP (panel-only mode without in-app toast or footer text)
        #[arg(long, conflicts_with = "cdp")]
        no_cdp: bool,
    },
    /// Remove the plugin directory, clean ~/.gemini/config/config.json, and clear any overlay
    Uninstall,
    /// Show whether the in-app sidecar plugin and optional CDP overlay are active
    Status,
}

#[derive(Debug, Subcommand)]
pub enum CdpAction {
    /// Add `--remote-debugging-port=0 --remote-debugging-address=127.0.0.1` to shortcuts
    Enable,
    /// Remove the loopback debugging flags from Antigravity shortcuts
    Disable,
    /// Check whether Antigravity currently exposes loopback `DevToolsActivePort`
    Status,
}

#[derive(Debug, Subcommand)]
pub enum ShimAction {
    /// Add `<1ms` auto-heal wrapper function to your shell profile
    Install {
        /// Custom profile file path override
        #[arg(long)]
        profile: Option<PathBuf>,
    },
    /// Remove only the marked agy-unlock block from your shell profile
    Uninstall {
        #[arg(long)]
        profile: Option<PathBuf>,
    },
    /// Show whether the CLI shim is installed
    Status {
        #[arg(long)]
        profile: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ServiceAction {
    /// Install logon + periodic silent auto-heal task
    Install {
        #[arg(long, default_value_t = 5)]
        interval_minutes: u32,

        #[arg(long)]
        include_stock: bool,
    },
    /// Remove the scheduled task and helper script
    Uninstall,
    /// Show scheduled task status
    Status,
}

#[derive(Debug, Subcommand)]
pub enum RulesAction {
    /// Print (or write with -o) an editable TOML rule override template
    ExportTemplate {
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
    /// Validate syntax and safety policy of an external TOML rule pack
    Validate {
        path: PathBuf,
    },
}
