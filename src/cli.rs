use crate::discovery::TargetKind;
use crate::rules::{PatchProfile, Preset};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "agy-unlock",
    version,
    about = "Clean-room context window & rules budget patcher for Antigravity Desktop and agy CLI",
    long_about = "Clean-room Go pclntab + instruction-level patcher for Antigravity Desktop (language_server) \
                  and agy CLI (agy).\n\n\
                  Only adjusts local context auto-compaction clamp and rule/customization truncation thresholds. \
                  Never modifies authentication, billing, quotas, permissions, sandbox, or safety logic.\n\n\
                  Run with no arguments in an interactive terminal to launch the guided wizard."
)]
pub struct Cli {
    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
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
    /// Explicit binary path to operate on (repeatable; skips auto-discovery when provided)
    #[arg(long = "target", short = 't')]
    pub targets: Vec<PathBuf>,

    /// Restrict auto-discovery to only Desktop (`ide`) or CLI (`cli`)
    #[arg(long, value_enum)]
    pub only: Option<OnlyFilter>,
}

#[derive(Debug, Clone, Args)]
pub struct ProfileArgs {
    /// Built-in preset profile (`balanced`=512K/256KiB/64K, `extended`=734K/1MiB/128K, `max`=820K/2MiB/192K)
    #[arg(long, value_enum, default_value_t = PresetArg::Extended)]
    pub preset: PresetArg,

    /// Override context auto-compaction clamp ceiling (tokens, 64000..=1000000)
    #[arg(long)]
    pub context_limit: Option<u64>,

    /// Leave context auto-compaction threshold untouched
    #[arg(long)]
    pub no_context: bool,

    /// Keep remote checkpoint-variant experiment overrides active instead of pinning local ceiling
    #[arg(long)]
    pub keep_remote_checkpoint_override: bool,

    /// Override single rule file truncation cap (bytes, 24000..=16777216)
    #[arg(long)]
    pub rule_file_bytes: Option<u64>,

    /// Leave single rule file truncation cap untouched
    #[arg(long)]
    pub no_rule_file: bool,

    /// Override aggregate always-on/global rules token budget (tokens, 20000..=512000)
    #[arg(long)]
    pub rules_budget: Option<u64>,

    /// Leave aggregate rules token budget untouched
    #[arg(long)]
    pub no_rules_budget: bool,

    /// Keep remote Mendel rules/customizations budget overrides active (only patch 20000 fallback)
    #[arg(long)]
    pub keep_remote_budget_override: bool,

    /// Optional: also raise workflow markdown truncation cap (bytes, 24000..=16777216)
    #[arg(long)]
    pub workflow_file_bytes: Option<u64>,

    /// Optional: also raise skills/workflows/MCP customizations token budget (tokens, 20000..=512000)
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
    /// Show discovered binaries, patch status, active limits, pending queues, and locking PIDs
    Status {
        #[command(flatten)]
        target: TargetArgs,
    },

    /// Apply (or hot-switch) context & rules threshold patches atomically
    Apply {
        #[command(flatten)]
        target: TargetArgs,

        #[command(flatten)]
        profile: ProfileArgs,

        /// Preview exact disassembly diffs & byte offsets without writing any file
        #[arg(long)]
        dry_run: bool,

        /// Apply matched rules even if some rule drifted on a new build (default: strict all-or-nothing)
        #[arg(long)]
        allow_partial: bool,

        /// Also write a full untouched `.bak` copy in addition to the lossless KB-sized undo journal
        #[arg(long)]
        full_backup: bool,

        /// If a target binary is locked, queue it as `pending` instead of failing (exit 0)
        #[arg(long)]
        defer: bool,

        /// Explicitly terminate non-ancestor processes locking the target before writing
        #[arg(long)]
        kill: bool,

        /// Optional external TOML rule override pack
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Skip saving this profile as the default for `watch` auto-heal
        #[arg(long)]
        no_save_profile: bool,

        /// Always recompute and re-apply patch plan even if journal already reports up-to-date
        #[arg(long)]
        force: bool,
    },

    /// Bit-exact restore of original signed binary using the lossless undo journal
    Restore {
        #[command(flatten)]
        target: TargetArgs,

        /// Verify journal hunks & backup hashes without modifying files
        #[arg(long)]
        dry_run: bool,

        /// Force restoring from saved full `.bak` copy instead of undo journal
        #[arg(long)]
        use_full_backup: bool,

        /// Explicitly terminate non-ancestor processes locking the target before restoring
        #[arg(long)]
        kill: bool,
    },

    /// Deep read-only binary inspection, rule verification, constant probing, and optional disassembly
    Inspect {
        #[command(flatten)]
        target: TargetArgs,

        #[command(flatten)]
        profile: ProfileArgs,

        /// Optional external TOML rule override pack
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Max probed local size/budget constants per target (0 disables probing)
        #[arg(long, default_value_t = 40)]
        probe_limit: usize,

        /// Disassemble functions matching substring (or `suffix:<exact_suffix>`)
        #[arg(long)]
        disasm: Option<String>,

        /// Max instructions printed per disassembled function
        #[arg(long, default_value_t = 120)]
        disasm_lines: usize,
    },

    /// Watch binaries for auto-updates and re-apply saved profile when idle (never force-kills)
    Watch {
        #[command(flatten)]
        target: TargetArgs,

        /// Override saved profile with a preset for this run
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,

        /// Optional external TOML rule override pack
        #[arg(long)]
        rules: Option<PathBuf>,

        /// Poll interval in seconds (continuous mode)
        #[arg(long, default_value_t = 30)]
        interval: u64,

        /// Write-settle delay in ms when a freshly modified binary is detected
        #[arg(long, default_value_t = 1500)]
        settle_ms: u64,

        /// Run a single check-and-heal pass and exit (used by scheduled tasks / timers)
        #[arg(long)]
        once: bool,

        /// Allow partial patching when a rule drifts
        #[arg(long)]
        allow_partial: bool,

        /// Also capture full `.bak` copies when auto-healing
        #[arg(long)]
        full_backup: bool,

        /// Also patch stock binaries that have never been patched before
        #[arg(long)]
        include_stock: bool,

        /// Suppress routine output (ideal for background tasks)
        #[arg(long)]
        quiet: bool,
    },

    /// Manage the OS background auto-heal task (Task Scheduler / launchd / systemd --user)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },

    /// Export or validate external TOML rule override packs
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },

    /// Check environment health, targets, locks, undo journals, state dir, and auto-heal task
    Doctor {
        #[command(flatten)]
        target: TargetArgs,
    },
}

#[derive(Debug, Subcommand)]
pub enum ServiceAction {
    /// Install logon + periodic silent auto-heal task (never force-kills running sessions)
    Install {
        /// Check interval in minutes (1..=1440)
        #[arg(long, default_value_t = 5)]
        interval_minutes: u32,

        /// Also auto-patch stock targets not yet patched once
        #[arg(long)]
        include_stock: bool,
    },
    /// Remove the auto-heal task and helper files
    Uninstall,
    /// Show whether the auto-heal task is installed
    Status,
}

#[derive(Debug, Subcommand)]
pub enum RulesAction {
    /// Print (or write with --out) a full editable TOML rule pack template
    ExportTemplate {
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
    /// Validate syntax, schema version, and safety deny-list of an external TOML rule pack
    Validate {
        path: PathBuf,
    },
}
